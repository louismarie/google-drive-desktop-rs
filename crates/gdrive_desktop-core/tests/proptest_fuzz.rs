use gdrive_desktop_core::{
    md5_hex, parse_range_next_offset, plan_resumable_upload, sanitize_filename, ChangeListPage,
    DriveChange, DriveFile, DriveTree, Md5Hasher, RootMode, SharedDrive, ShortcutResolution, SimOp,
    SyncPlanConfig, SyncSimulator, TreeConfig, WorkspacePolicy, MIME_FOLDER, MIME_GOOGLE_DOC,
    MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES, MIME_OCTET_STREAM, MIME_SHORTCUT, MIN_CHUNK_GRANULARITY,
};
use proptest::prelude::*;
use std::collections::BTreeSet;

fn arb_filename() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("Report.pdf".to_string()),
        Just("Report (f2).pdf".to_string()),
        Just("Makefile".to_string()),
        Just(".env".to_string()),
        Just("CON.txt".to_string()),
        Just("NUL".to_string()),
        Just("Q1/Q2:bad*name?.pdf".to_string()),
        Just("trailing. ".to_string()),
        Just("..".to_string()),
        "[a-zA-Z0-9._/:*?\"<>| -]{0,20}",
    ]
}

fn arb_mime() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(MIME_OCTET_STREAM.to_string()),
        Just(MIME_FOLDER.to_string()),
        Just(MIME_GOOGLE_DOC.to_string()),
        Just(MIME_GOOGLE_SHEET.to_string()),
        Just(MIME_GOOGLE_SLIDES.to_string()),
        Just(MIME_SHORTCUT.to_string()),
    ]
}

fn arb_drive_id() -> impl Strategy<Value = Option<String>> {
    prop_oneof![
        Just(None),
        Just(Some("sd1".to_string())),
        Just(Some("sd2".to_string())),
    ]
}

/// Generates a randomized Drive API v3 multi-page change stream with arbitrary parents,
/// duplicate names, OS-illegal characters, Shared Drives, Workspace docs, and cyclic shortcuts.
fn arb_change_stream() -> impl Strategy<Value = Vec<ChangeListPage>> {
    prop::collection::vec(
        prop::collection::vec(
            (
                0usize..12,
                arb_filename(),
                arb_mime(),
                prop::option::of(0usize..12),
                arb_drive_id(),
                any::<bool>(),
                any::<bool>(),
                0usize..12,
            ),
            1..8,
        ),
        1..6,
    )
    .prop_map(|raw_pages| {
        let total = raw_pages.len();
        raw_pages
            .into_iter()
            .enumerate()
            .map(|(p_idx, raw_changes)| {
                let changes = raw_changes
                    .into_iter()
                    .enumerate()
                    .map(
                        |(
                            c_idx,
                            (id_num, name, mime, parent_num, drive_id, trashed, removed, sc_target),
                        )| {
                            let file_id = format!("f{id_num}");
                            if removed {
                                DriveChange {
                                    file_id,
                                    removed: true,
                                    drive_id,
                                    time: None,
                                    file: None,
                                }
                            } else {
                                let mut file = if mime == MIME_SHORTCUT {
                                    DriveFile::shortcut(
                                        &file_id,
                                        name,
                                        format!("f{sc_target}"),
                                        None,
                                    )
                                } else if mime == MIME_FOLDER {
                                    DriveFile::folder(&file_id, name)
                                } else {
                                    DriveFile::regular(
                                        &file_id,
                                        name,
                                        format!("h_{p_idx}_{c_idx}_{id_num}"),
                                    )
                                    .with_mime_type(mime)
                                };
                                file.trashed = trashed;
                                file.drive_id = drive_id.clone();
                                if let Some(pn) = parent_num {
                                    file.parents = vec![format!("f{pn}")];
                                }
                                DriveChange {
                                    file_id,
                                    removed: false,
                                    drive_id,
                                    time: None,
                                    file: Some(file),
                                }
                            }
                        },
                    )
                    .collect();
                ChangeListPage {
                    start_page_token: if p_idx == 0 {
                        Some("1".to_string())
                    } else {
                        None
                    },
                    next_page_token: if p_idx + 1 < total {
                        Some(format!("{}", p_idx + 2))
                    } else {
                        None
                    },
                    new_start_page_token: if p_idx + 1 == total {
                        Some(format!("{}", total + 1))
                    } else {
                        None
                    },
                    changes,
                }
            })
            .collect()
    })
}

/// Generates randomized multi-client operation traces including concurrent edits,
/// renames, moves, trashes, duplicate filenames, and mid-sync crashes.
fn arb_sim_trace() -> impl Strategy<Value = Vec<SimOp>> {
    let op_strat = prop_oneof![
        // Local create (often colliding filenames!)
        (0usize..2, 0usize..6, arb_filename(), 0u32..1000).prop_map(|(c, id, name, ver)| {
            SimOp::LocalCreate {
                client_id: if c == 0 { "c1".into() } else { "c2".into() },
                file: DriveFile::regular(
                    format!("f{id}"),
                    name,
                    format!("create_c{c}_f{id}_{ver}"),
                )
                .with_size(1024),
            }
        }),
        // Local edit
        (0usize..2, 0usize..6, 0u32..10000).prop_map(|(c, id, ver)| SimOp::LocalEdit {
            client_id: if c == 0 { "c1".into() } else { "c2".into() },
            file_id: format!("f{id}"),
            new_md5: format!("edit_c{c}_f{id}_{ver}"),
            new_size: 2048 + u64::from(ver),
        }),
        // Local rename
        (0usize..2, 0usize..6, arb_filename()).prop_map(|(c, id, name)| SimOp::LocalRename {
            client_id: if c == 0 { "c1".into() } else { "c2".into() },
            file_id: format!("f{id}"),
            new_name: name,
        }),
        // Local move across Shared Drives
        (0usize..2, 0usize..6, arb_drive_id()).prop_map(|(c, id, drive)| SimOp::LocalMove {
            client_id: if c == 0 { "c1".into() } else { "c2".into() },
            file_id: format!("f{id}"),
            new_parent: None,
            new_drive_id: drive,
        }),
        // Local trash
        (0usize..2, 0usize..6).prop_map(|(c, id)| SimOp::LocalTrash {
            client_id: if c == 0 { "c1".into() } else { "c2".into() },
            file_id: format!("f{id}"),
        }),
        // Sync client — frequently crashing mid-flight after 0, 1, or 2 actions!
        (
            0usize..2,
            prop_oneof![Just(None), Just(Some(0)), Just(Some(1)), Just(Some(2))]
        )
            .prop_map(|(c, crash)| SimOp::SyncClient {
                client_id: if c == 0 { "c1".into() } else { "c2".into() },
                crash_after_actions: crash,
            }),
    ];
    prop::collection::vec(op_strat, 3..24)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn fuzz_drive_v3_change_streams_unique_paths_and_cycle_termination(
        pages in arb_change_stream(),
        case_insensitive in any::<bool>(),
        export_office in any::<bool>(),
    ) {
        let mut tree = DriveTree::new();
        tree.register_shared_drive(SharedDrive { id: "sd1".into(), name: "Eng".into() });
        tree.register_shared_drive(SharedDrive { id: "sd2".into(), name: "Ops".into() });

        let summaries = tree.apply_change_pages(&pages).expect("valid change pages");
        prop_assert_eq!(summaries.len(), pages.len());

        let cfg = TreeConfig {
            workspace_policy: if export_office {
                WorkspacePolicy::office_export()
            } else {
                WorkspacePolicy::StubLink
            },
            root_mode: RootMode::Auto,
            case_insensitive,
        };

        let mat1 = tree.materialize(&cfg).expect("materialize succeeds");
        let mat2 = tree.materialize(&cfg).expect("re-scan materialize succeeds");

        // 1. Determinism across re-scans.
        prop_assert_eq!(&mat1, &mat2);
        // 2. Strict bijective local-path uniqueness.
        prop_assert!(mat1.is_bijective());
        prop_assert_eq!(mat1.entries.len(), mat1.path_to_id.len());
        // 3. If case-insensitive, lowercase paths are also strictly unique.
        if case_insensitive {
            let lower: BTreeSet<String> = mat1
                .sorted_paths()
                .into_iter()
                .map(|p| p.to_ascii_lowercase())
                .collect();
            prop_assert_eq!(lower.len(), mat1.entries.len());
        }
        // 4. Every shortcut terminated cleanly into Resolved, Broken, or Cycle.
        for (sc_id, res) in &mat1.shortcuts {
            prop_assert!(mat1.entries.contains_key(sc_id));
            if let ShortcutResolution::Cycle { chain } = res {
                prop_assert!(chain.len() >= 2);
                let repeated = chain.last().expect("cycle chain non-empty");
                prop_assert!(chain[..chain.len() - 1].contains(repeated));
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    #[test]
    fn fuzz_multiclient_crash_traces_converge_with_zero_silent_data_loss(
        trace in arb_sim_trace(),
        page_size in 1usize..5,
    ) {
        let mut sim = SyncSimulator::new(&["c1", "c2"], SyncPlanConfig::default())
            .with_page_size(page_size);
        sim.apply_op(&SimOp::RegisterSharedDrive {
            drive: SharedDrive { id: "sd1".into(), name: "SharedOne".into() },
        })
        .expect("register sd1");
        sim.apply_op(&SimOp::RegisterSharedDrive {
            drive: SharedDrive { id: "sd2".into(), name: "SharedTwo".into() },
        })
        .expect("register sd2");

        // Seed two baseline files synced to both clients so concurrent races happen frequently.
        sim.apply_op(&SimOp::RemoteUpsert {
            file: DriveFile::regular("f0", "Shared.md", "seed_0").with_size(128),
        })
        .expect("seed f0");
        sim.apply_op(&SimOp::RemoteUpsert {
            file: DriveFile::regular("f1", "Budget.xlsx", "seed_1").with_size(256),
        })
        .expect("seed f1");
        sim.sync_client("c1", None).expect("init c1");
        sim.sync_client("c2", None).expect("init c2");

        for op in &trace {
            sim.apply_op(op).expect("sim op succeeds");
        }

        let report = sim.run_to_convergence(16).expect("must converge after crashes");
        prop_assert!(report.converged);
        prop_assert!(report.all_paths_unique);
        prop_assert!(
            report.zero_silent_data_loss,
            "lost protected hashes: {:?}",
            report.missing_protected_hashes
        );
        prop_assert_eq!(
            report.client_materialized_paths.get("c1"),
            report.client_materialized_paths.get("c2")
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn fuzz_sanitize_filename_always_safe_and_nonempty(raw in ".*") {
        let safe = sanitize_filename(&raw);
        prop_assert!(!safe.is_empty());
        prop_assert_ne!(safe.as_str(), ".");
        prop_assert_ne!(safe.as_str(), "..");
        for ch in safe.chars() {
            prop_assert!(!matches!(ch, '/' | '\\' | '\0' | ':' | '*' | '?' | '"' | '<' | '>' | '|'));
            prop_assert!((ch as u32) >= 0x20);
        }
    }

    #[test]
    fn fuzz_resumable_upload_chunks_cover_exact_byte_range(
        total_bytes in 0u64..100_000_000,
        chunk_mult in 1u64..32,
    ) {
        let chunk_size = chunk_mult * MIN_CHUNK_GRANULARITY;
        let chunks = plan_resumable_upload(total_bytes, chunk_size).expect("valid chunk size");
        prop_assert!(!chunks.is_empty());
        let sum: u64 = chunks.iter().map(|c| c.length).sum();
        prop_assert_eq!(sum, total_bytes);
        prop_assert!(chunks.last().is_some_and(|c| c.is_final));
        for (idx, chunk) in chunks.iter().enumerate() {
            prop_assert_eq!(chunk.index, idx);
            if !chunk.is_final {
                prop_assert_eq!(chunk.length % MIN_CHUNK_GRANULARITY, 0);
            }
        }
    }

    #[test]
    fn fuzz_streaming_md5_equals_oneshot_for_arbitrary_splits(
        data in prop::collection::vec(any::<u8>(), 0..2048),
        split_points in prop::collection::vec(1usize..128, 1..24),
    ) {
        let expected = md5_hex(&data);
        let mut hasher = Md5Hasher::new();
        let mut pos = 0usize;
        for step in split_points {
            if pos >= data.len() {
                break;
            }
            let end = (pos + step).min(data.len());
            hasher.update(&data[pos..end]);
            pos = end;
        }
        if pos < data.len() {
            hasher.update(&data[pos..]);
        }
        prop_assert_eq!(hasher.finalize_hex(), expected);
    }

    #[test]
    fn fuzz_range_header_parser_never_panics_and_roundtrips_valid_ranges(
        last_byte in 0u64..(u64::MAX - 1),
        garbage in ".*",
    ) {
        let valid = format!("bytes=0-{last_byte}");
        let parsed = parse_range_next_offset(Some(&valid)).expect("valid Range header");
        prop_assert_eq!(parsed, last_byte + 1);
        // Arbitrary malformed input must never panic (only Ok or Err).
        let _ = parse_range_next_offset(Some(&garbage));
    }
}

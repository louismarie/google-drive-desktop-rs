use gdrive_desktop_core::{
    effective_capabilities, is_safe_relative_posix_path, is_transient_editor_filename, md5_hex,
    parse_range_next_offset, plan_resumable_upload, plan_sync_v3, sanitize_filename,
    ChangeListPage, CoalescedOp, CoalescerConfig, ConflictReason, DriveChange, DriveFile,
    DriveTree, EventCoalescer, FileCapabilities, FsEvent, FsEventKind, Md5Hasher, RootMode,
    SharedDrive, SharedDriveRole, ShortcutResolution, SimOp, SyncAction, SyncPlanConfig,
    SyncSimulator, SyncSnapshot, TreeConfig, WorkspacePolicy, MIME_FOLDER, MIME_GOOGLE_DOC,
    MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES, MIME_OCTET_STREAM, MIME_SHORTCUT, MIN_CHUNK_GRANULARITY,
};
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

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
        tree.register_shared_drive(SharedDrive::new("sd1", "Eng"));
        tree.register_shared_drive(SharedDrive::new("sd2", "Ops"));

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
            unicode_normalization_guard: true,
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
            drive: SharedDrive::new("sd1", "SharedOne"),
        })
        .expect("register sd1");
        sim.apply_op(&SimOp::RegisterSharedDrive {
            drive: SharedDrive::new("sd2", "SharedTwo"),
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

fn arb_adversarial_name() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("../../etc/passwd".to_string()),
        Just("..\\..\\Windows\\System32\\cmd.exe".to_string()),
        Just("bad\0null\u{202E}name.txt".to_string()),
        Just("CON".to_string()),
        Just("PRN.pdf".to_string()),
        Just("AUX .doc".to_string()),
        Just("NUL.txt".to_string()),
        Just("COM1".to_string()),
        Just("LPT9.xlsx".to_string()),
        Just("...".to_string()),
        Just("   ".to_string()),
        Just(format!("{}.bin", "x".repeat(310))),
        ".{0,40}",
    ]
}

fn arb_role() -> impl Strategy<Value = SharedDriveRole> {
    prop_oneof![
        Just(SharedDriveRole::Reader),
        Just(SharedDriveRole::Commenter),
        Just(SharedDriveRole::Writer),
        Just(SharedDriveRole::FileOrganizer),
        Just(SharedDriveRole::Organizer),
    ]
}

fn arb_capabilities() -> impl Strategy<Value = FileCapabilities> {
    (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(can_edit, can_delete, can_trash, can_rename, can_add_children, can_move)| {
                FileCapabilities {
                    can_edit,
                    can_delete,
                    can_trash,
                    can_rename,
                    can_add_children,
                    can_move_item_within_drive: can_move,
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn fuzz_adversarial_drive_v3_json_payloads_never_panic_and_stay_confined(
        raw_items in prop::collection::vec(
            (
                0usize..10,
                arb_adversarial_name(),
                arb_mime(),
                prop::collection::vec(0usize..10, 0..3),
                arb_drive_id(),
                any::<bool>(),
            ),
            1..12,
        ),
        raw_json in ".{0,80}",
    ) {
        // 1. Arbitrary malformed JSON must never panic when deserialized as DriveFile or ChangeListPage.
        let _ = serde_json::from_str::<DriveFile>(&raw_json);
        let _ = serde_json::from_str::<ChangeListPage>(&raw_json);

        // 2. Build adversarial JSON DriveFile payloads with path traversal, NULs, multi-parents, cycles.
        let mut files = Vec::new();
        for (idx, (id_num, name, mime, parent_nums, drive_id, trashed)) in raw_items.into_iter().enumerate() {
            let parents: Vec<String> = parent_nums.into_iter().map(|p| format!("f{p}")).collect();
            let payload = serde_json::json!({
                "id": format!("f{id_num}"),
                "name": name,
                "mimeType": mime,
                "parents": parents,
                "driveId": drive_id,
                "trashed": trashed,
                "md5Checksum": format!("m{idx}"),
            });
            let parsed: DriveFile = serde_json::from_value(payload).expect("valid adversarial json");
            files.push(parsed);
        }

        let sds = vec![
            SharedDrive::new("sd1", "../../EvilDrive"),
            SharedDrive::new("sd2", "CON"),
        ];
        let tree = DriveTree::from_files(&files, &sds);
        let mat = tree.materialize(&TreeConfig::default()).expect("materialize succeeds");
        prop_assert!(mat.is_bijective());

        // Every single materialized local path MUST be strictly confined (no .., /, \, NUL, reserved).
        for path in mat.sorted_paths() {
            prop_assert!(
                is_safe_relative_posix_path(&path),
                "unsafe materialized path leaked: {path:?}"
            );
        }
    }

    #[test]
    fn fuzz_shared_drive_capability_matrix_never_emits_unauthorized_remote_mutations(
        role in arb_role(),
        file_caps_opt in prop::option::of(arb_capabilities()),
        local_edit in any::<bool>(),
        local_rename in any::<bool>(),
        local_move in any::<bool>(),
        local_delete in any::<bool>(),
        local_create_new in any::<bool>(),
    ) {
        let sd = SharedDrive::new("sd_test", "TeamDrive").with_role(role);
        let mut sd_map = BTreeMap::new();
        sd_map.insert(sd.id.clone(), sd.clone());

        let folder_a = DriveFile::folder("dir_a", "FolderA")
            .with_drive("sd_test")
            .with_parent("sd_test");
        let folder_b = DriveFile::folder("dir_b", "FolderB")
            .with_drive("sd_test")
            .with_parent("sd_test");
        let mut base_file = DriveFile::regular("f1", "Spec.pdf", "md5_v1")
            .with_drive("sd_test")
            .with_parent("dir_a")
            .with_size(128);
        base_file.capabilities = file_caps_opt;

        let eff = effective_capabilities(&base_file, &sd_map);
        let dir_b_can_add = effective_capabilities(&folder_b, &sd_map).can_add_children;

        let baseline = vec![folder_a.clone(), folder_b.clone(), base_file.clone()];
        let remote = baseline.clone();
        let mut local = vec![folder_a.clone(), folder_b.clone()];

        if !local_delete {
            let mut l = base_file.clone();
            if local_edit {
                l.md5_checksum = Some("md5_local_dirty".into());
            }
            if local_rename {
                l.name = "Renamed.pdf".into();
            }
            if local_move {
                l.parents = vec!["dir_b".into()];
            }
            local.push(l);
        }
        if local_create_new {
            local.push(
                DriveFile::regular("loc_new", "Created.txt", "md5_new")
                    .with_drive("sd_test")
                    .with_parent("dir_a")
                    .with_size(64),
            );
        }

        let plan = plan_sync_v3(&SyncSnapshot {
            baseline,
            local,
            remote,
            shared_drives: vec![sd],
            config: SyncPlanConfig::default(),
        })
        .expect("plan succeeds");

        for action in &plan.actions {
            match action {
                SyncAction::UpdateRemote { file_id, .. } if file_id == "f1" => {
                    prop_assert!(eff.can_edit, "emitted UpdateRemote despite canEdit=false");
                }
                SyncAction::RenameRemote { file_id, .. } if file_id == "f1" => {
                    prop_assert!(eff.can_rename, "emitted RenameRemote despite canRename=false");
                }
                SyncAction::MoveRemote { file_id, .. } if file_id == "f1" => {
                    prop_assert!(
                        eff.can_move_item_within_drive && dir_b_can_add,
                        "emitted MoveRemote despite missing move/add capability"
                    );
                }
                SyncAction::TrashRemote { file_id, .. } if file_id == "f1" => {
                    prop_assert!(
                        eff.can_trash_or_delete(),
                        "emitted TrashRemote despite canTrash=false && canDelete=false"
                    );
                }
                SyncAction::Upload { file_id, .. } if file_id == "loc_new" => {
                    prop_assert!(
                        role.capabilities().can_add_children,
                        "emitted Upload into Shared Drive despite canAddChildren=false"
                    );
                }
                _ => {}
            }
        }

        // If user edited a read-only file, local edit MUST be preserved (zero data loss!).
        if !local_delete && local_edit && !eff.can_edit {
            let preserved = plan.actions.iter().any(|a| {
                matches!(
                    a,
                    SyncAction::PreserveConflictCopy {
                        file_id,
                        reason: ConflictReason::ReadOnlyLocalEdit,
                        ..
                    } if file_id == "f1"
                )
            });
            prop_assert!(preserved, "read-only local edit was not preserved");
        }
    }

    #[test]
    fn fuzz_expired_token_resync_reconciliation_preserves_dirty_local_edits(
        remote_deleted in any::<bool>(),
        remote_edited in any::<bool>(),
        local_dirty in any::<bool>(),
        new_remote_count in 0usize..5,
    ) {
        // Models a `410 Gone` full `files.list` re-enumeration reconciled against SQLite WAL baseline.
        let base_file = DriveFile::regular("f_base", "Doc.txt", "md5_v1").with_size(64);
        let baseline = vec![base_file.clone()];

        let mut local_file = base_file.clone();
        if local_dirty {
            local_file.md5_checksum = Some("md5_local_dirty".into());
        }
        let local = vec![local_file];

        let mut remote = Vec::new();
        if !remote_deleted {
            let mut rf = base_file;
            if remote_edited {
                rf.md5_checksum = Some("md5_remote_v2".into());
            }
            remote.push(rf);
        }
        for i in 0..new_remote_count {
            remote.push(DriveFile::regular(
                format!("f_new_{i}"),
                format!("Added_{i}.txt"),
                format!("md5_new_{i}"),
            ));
        }

        let plan = plan_sync_v3(&SyncSnapshot {
            baseline,
            local,
            remote,
            shared_drives: Vec::new(),
            config: SyncPlanConfig::default(),
        })
        .expect("410 resync reconciliation plan succeeds");

        // Local dirty edits must NEVER be silently overwritten or trashed during 410 full resync!
        if local_dirty {
            let uploaded = plan
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::UpdateRemote { file_id, .. } if file_id == "f_base"));
            let preserved = plan.actions.iter().any(|a| {
                matches!(a, SyncAction::PreserveConflictCopy { file_id, .. } if file_id == "f_base")
            });
            prop_assert!(
                uploaded || preserved,
                "dirty local edit was silently lost during 410 resync! actions={:?}",
                plan.actions
            );
            let trashed_locally = plan
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::TrashLocal { file_id, .. } if file_id == "f_base"));
            prop_assert!(
                !trashed_locally,
                "dirty local edit must never be trashed during 410 resync"
            );
        }

        // All new remote files discovered via files.list must be scheduled for Download.
        for i in 0..new_remote_count {
            let target = format!("f_new_{i}");
            let scheduled = plan
                .actions
                .iter()
                .any(|a| matches!(a, SyncAction::Download { file_id, .. } if file_id == &target));
            prop_assert!(scheduled, "new remote file {target} missing Download action");
        }
    }

    #[test]
    fn fuzz_watch_event_coalescer_debounce_atomic_saves_and_determinism(
        raw_steps in prop::collection::vec(
            (
                0u64..400,
                0usize..5,
                prop_oneof![
                    Just("real"),
                    Just("tmp"),
                    Just("swp"),
                    Just("jb"),
                    Just("atomic_save"),
                ],
                0usize..3,
            ),
            1..30,
        ),
        debounce_ms in 50u64..300,
    ) {
        let mut ts = 0u64;
        let mut events = Vec::new();
        let mut had_atomic_save_targets = BTreeSet::new();

        for (delta, idx, kind_tag, op_code) in raw_steps {
            ts = ts.saturating_add(delta);
            let real_name = format!("doc_{idx}.txt");
            match kind_tag {
                "tmp" => events.push(FsEvent {
                    timestamp_ms: ts,
                    rel_path: format!("{real_name}.tmp"),
                    kind: FsEventKind::Modify,
                }),
                "swp" => events.push(FsEvent {
                    timestamp_ms: ts,
                    rel_path: format!(".{real_name}.swp"),
                    kind: FsEventKind::Create,
                }),
                "jb" => events.push(FsEvent {
                    timestamp_ms: ts,
                    rel_path: format!("{real_name}___jb_tmp___"),
                    kind: FsEventKind::Create,
                }),
                "atomic_save" => {
                    let tmp_name = format!("{real_name}.tmp");
                    events.push(FsEvent {
                        timestamp_ms: ts,
                        rel_path: tmp_name.clone(),
                        kind: FsEventKind::Create,
                    });
                    events.push(FsEvent {
                        timestamp_ms: ts,
                        rel_path: real_name.clone(),
                        kind: FsEventKind::Rename {
                            from: tmp_name,
                            to: real_name.clone(),
                        },
                    });
                    had_atomic_save_targets.insert(real_name);
                }
                _ => {
                    let kind = match op_code {
                        0 => FsEventKind::Create,
                        1 => FsEventKind::Modify,
                        _ => FsEventKind::Remove,
                    };
                    events.push(FsEvent {
                        timestamp_ms: ts,
                        rel_path: real_name,
                        kind,
                    });
                }
            }
        }

        let cfg = CoalescerConfig {
            debounce_ms,
            max_batch_wait_ms: debounce_ms.saturating_mul(4).max(1),
            db_file_name: Some(".gdrive-sync.db".into()),
        };

        let run1 = EventCoalescer::replay_events(cfg.clone(), &events);
        let run2 = EventCoalescer::replay_events(cfg, &events);

        // 1. Strict determinism across replays.
        prop_assert_eq!(&run1, &run2);

        // 2. NO transient editor filename may EVER leak into any emitted batch!
        let mut emitted_paths = BTreeSet::new();
        for batch in &run1 {
            for (path, op) in &batch.ops {
                let fname = path.rsplit('/').next().unwrap_or(path);
                prop_assert!(
                    !is_transient_editor_filename(fname),
                    "transient editor path leaked from coalescer: {path:?}"
                );
                if *op == CoalescedOp::Upsert {
                    emitted_paths.insert(path.clone());
                }
            }
        }

        // 3. Every atomic save target was captured cleanly (unless later removed in the same batch).
        for target in &had_atomic_save_targets {
            let appeared = run1.iter().any(|b| b.ops.contains_key(target));
            let removed_later = events
                .iter()
                .rev()
                .any(|e| e.rel_path == *target && matches!(e.kind, FsEventKind::Remove));
            prop_assert!(
                appeared || removed_later,
                "atomic save target {target:?} missing from coalescer output"
            );
        }
    }

    #[test]
    fn fuzz_stream_files_lru_eviction_never_evicts_pinned_or_dirty(
        raw_items in prop::collection::vec(
            (
                0usize..40,
                1u64..100_000,
                0usize..3,
                0i64..10_000,
                any::<bool>(),
            ),
            1..30,
        ),
        limit_bytes in 0u64..500_000,
    ) {
        use gdrive_desktop_core::{plan_lru_eviction, DbItemRecord, FileResidency};

        let mut seen = BTreeSet::new();
        let mut items = Vec::new();
        for (idx, size, res_code, ts, dirty) in raw_items {
            let fid = format!("f_{idx:02}");
            if !seen.insert(fid.clone()) {
                continue;
            }
            let res = match res_code {
                0 => FileResidency::CloudStub,
                1 => FileResidency::Cached,
                _ => FileResidency::PinnedOffline,
            };
            let mut rec = DbItemRecord::from_drive_file(
                &DriveFile::regular(&fid, format!("{fid}.bin"), format!("m_{fid}")).with_size(size),
                Some(format!("{fid}.bin")),
                ts,
                None,
            );
            rec.residency = res;
            rec.cached_bytes = if res == FileResidency::CloudStub { 0 } else { size };
            rec.last_accessed_ns = ts;
            rec.locally_dirty = dirty;
            items.push(rec);
        }

        let plan1 = plan_lru_eviction(&items, limit_bytes);
        let plan2 = plan_lru_eviction(&items, limit_bytes);
        prop_assert_eq!(&plan1, &plan2);

        let evicted_set: BTreeSet<&str> = plan1.evicted_file_ids.iter().map(String::as_str).collect();
        for item in &items {
            if item.residency == FileResidency::PinnedOffline {
                prop_assert!(
                    !evicted_set.contains(item.file_id.as_str()),
                    "PinnedOffline item {} was evicted!",
                    item.file_id
                );
            }
            if item.locally_dirty {
                prop_assert!(
                    !evicted_set.contains(item.file_id.as_str()),
                    "Dirty item {} was evicted!",
                    item.file_id
                );
            }
            if item.residency == FileResidency::CloudStub {
                prop_assert!(
                    !evicted_set.contains(item.file_id.as_str()),
                    "Already-stub item {} was evicted!",
                    item.file_id
                );
            }
        }
        // If budget wasn't satisfied, zero evictable clean cached bytes may remain!
        if !plan1.budget_satisfied {
            prop_assert_eq!(plan1.final_evictable_cached_bytes, 0);
        }
    }

    #[test]
    fn fuzz_streaming_sha256_equals_oneshot_for_arbitrary_splits(
        data in prop::collection::vec(any::<u8>(), 0..2048),
        split_points in prop::collection::vec(1usize..128, 1..24),
    ) {
        use gdrive_desktop_core::{sha256_hex, Sha256Hasher};

        let expected = sha256_hex(&data);
        let mut hasher = Sha256Hasher::new();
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
    fn fuzz_content_range_parser_never_panics_and_roundtrips_valid_ranges(
        start in 0u64..10_000_000,
        span in 0u64..10_000_000,
        extra in 1u64..10_000_000,
        garbage in ".*",
    ) {
        use gdrive_desktop_core::parse_content_range_header;

        let end = start + span;
        let total = end + extra;
        let hdr = format!("bytes {start}-{end}/{total}");
        let parsed = parse_content_range_header(&hdr).expect("valid Content-Range");
        prop_assert_eq!(parsed, (start, end, total));
        let _ = parse_content_range_header(&garbage);
    }

    #[test]
    fn fuzz_workspace_stub_roundtrip_and_upload_conversion_matrix(
        doc_id in "[a-zA-Z0-9_-]{1,24}",
        kind_idx in 0usize..5,
        email in prop::option::of("[a-z]{3,8}@example\\.com"),
        stem in "[a-zA-Z0-9_-]{1,16}",
        ext in prop_oneof![
            Just("docx"),
            Just("md"),
            Just("xlsx"),
            Just("csv"),
            Just("ods"),
            Just("pptx"),
            Just("svg"),
            Just("png"),
            Just("bin"),
        ],
    ) {
        use gdrive_desktop_core::{
            parse_workspace_stub, render_workspace_stub_with_meta, resolve_upload_conversion,
            WorkspaceKind,
        };

        let kind = match kind_idx {
            0 => WorkspaceKind::Document,
            1 => WorkspaceKind::Spreadsheet,
            2 => WorkspaceKind::Presentation,
            3 => WorkspaceKind::Drawing,
            _ => WorkspaceKind::Form,
        };
        let rendered = render_workspace_stub_with_meta(&doc_id, kind, email.clone(), None)
            .expect("valid stub render");
        let parsed = parse_workspace_stub(&rendered).expect("valid stub parse");
        prop_assert_eq!(parsed.doc_id, doc_id);
        prop_assert_eq!(parsed.mime_type, kind.mime_type());
        prop_assert_eq!(parsed.email, email);

        let filename = format!("{stem}.{ext}");
        let conv = resolve_upload_conversion(&filename, true);
        if ext == "bin" {
            prop_assert!(conv.is_none());
        } else {
            let hint = conv.expect("supported conversion extension");
            prop_assert_eq!(hint.stripped_remote_name, stem);
            prop_assert!(hint.convert);
        }
    }

    #[test]
    fn fuzz_secret_redaction_never_leaks_tokens_or_debug_fields(
        access in "[a-zA-Z0-9._-]{12,40}",
        refresh in "[a-zA-Z0-9._-]{12,40}",
        client_secret in "[a-zA-Z0-9._-]{12,40}",
        prefix in "[a-zA-Z0-9 :_-]{0,20}",
    ) {
        use gdrive_desktop_core::{redact_secrets, OAuthRefreshConfig, OAuthTokenSet};

        let tokens = OAuthTokenSet::new(access.clone(), Some(refresh.clone()), 1_900_000_000);
        let cfg = OAuthRefreshConfig {
            token_endpoint: "https://oauth2.googleapis.com/token".into(),
            client_id: "cid".into(),
            client_secret: Some(client_secret.clone()),
            refresh_token: Some(refresh.clone()),
            token_store_path: None,
            account_id: None,
        };

        let dbg = format!("{tokens:?} {cfg:?}");
        prop_assert!(!dbg.contains(&access));
        prop_assert!(!dbg.contains(&refresh));
        prop_assert!(!dbg.contains(&client_secret));

        let raw_msg = format!(
            "{prefix} Authorization: Bearer {access} refresh_token={refresh} \"client_secret\":\"{client_secret}\""
        );
        let redacted = redact_secrets(&raw_msg, &[&access, &refresh, &client_secret]);
        prop_assert!(!redacted.contains(&access));
        prop_assert!(!redacted.contains(&refresh));
        prop_assert!(!redacted.contains(&client_secret));
    }

    #[test]
    fn fuzz_deterministic_jitter_backoff_stays_bounded_and_reproducible(
        attempt in 0usize..16,
        initial_ms in 1u64..1000,
        max_ms in 1u64..60_000,
        retry_after in prop::option::of(0u64..120),
        seed in any::<u64>(),
    ) {
        use gdrive_desktop_core::compute_backoff_duration_with_jitter;

        let cap = max_ms.max(initial_ms).max(1);
        let d1 = compute_backoff_duration_with_jitter(attempt, initial_ms, max_ms, retry_after, seed);
        let d2 = compute_backoff_duration_with_jitter(attempt, initial_ms, max_ms, retry_after, seed);
        prop_assert_eq!(d1, d2);
        prop_assert!(d1.as_millis() <= u128::from(cap));
    }

    #[test]
    fn fuzz_quota_and_permission_classifiers_mutually_exclusive(
        status in prop_oneof![Just(200u16), Just(400), Just(401), Just(403), Just(404), Just(410), Just(429), Just(500), Just(503)],
        reason in prop_oneof![
            Just("storageQuotaExceeded"),
            Just("teamDriveFileLimitExceeded"),
            Just("userRateLimitExceeded"),
            Just("rateLimitExceeded"),
            Just("insufficientFilePermissions"),
            Just("forbidden"),
            Just("invalidPageToken"),
        ],
        noise in "[a-zA-Z0-9 _:-]{0,32}",
    ) {
        use gdrive_desktop_core::{
            classify_quota_exceeded_error, is_permission_denied_error, is_quota_exceeded_error,
            is_retryable_status, GDriveError,
        };

        let body = format!("{{\"error\":{{\"reason\":\"{reason}\",\"detail\":\"{noise}\"}}}}");
        let is_quota = classify_quota_exceeded_error(status, &body).is_some();
        let is_retry = is_retryable_status(status, &body);
        let http_err = GDriveError::Http {
            status: Some(status),
            message: body,
        };
        let is_perm = is_permission_denied_error(&http_err);
        let err_quota = is_quota_exceeded_error(&http_err);

        prop_assert_eq!(is_quota, err_quota);
        // Quota errors MUST NEVER be retried in a loop OR misclassified as read-only permission errors!
        if is_quota {
            prop_assert!(!is_retry, "quota error must never be retried");
            prop_assert!(!is_perm, "quota error must never be misclassified as permission denied");
        }
        // Retryable rate limits MUST NEVER be misclassified as permission denied!
        if is_retry {
            prop_assert!(!is_perm);
        }
    }

    #[test]
    fn fuzz_revision_and_storage_quota_serde_string_or_int(
        limit in prop::option::of(0u64..100_000_000_000),
        usage in 0u64..100_000_000_000,
        trash in 0u64..10_000_000_000,
        rev_size in 0u64..10_000_000_000,
        keep_forever in any::<bool>(),
        as_string in any::<bool>(),
    ) {
        use gdrive_desktop_core::{AboutInfo, DriveRevision};

        let limit_val = match (limit, as_string) {
            (Some(l), true) => serde_json::Value::String(l.to_string()),
            (Some(l), false) => serde_json::Value::from(l),
            (None, _) => serde_json::Value::Null,
        };
        let usage_val = if as_string {
            serde_json::Value::String(usage.to_string())
        } else {
            serde_json::Value::from(usage)
        };
        let about_json = serde_json::json!({
            "storageQuota": {
                "limit": limit_val,
                "usage": usage_val,
                "usageInDrive": usage,
                "usageInDriveTrash": trash.to_string(),
            }
        });
        let about: AboutInfo = serde_json::from_value(about_json).expect("valid AboutInfo");
        prop_assert_eq!(about.storage_quota.limit, limit);
        prop_assert_eq!(about.storage_quota.usage, usage);
        prop_assert_eq!(about.storage_quota.usage_in_drive_trash, trash);
        prop_assert_eq!(
            about.storage_quota.is_exhausted(),
            limit.is_some_and(|l| usage >= l)
        );

        let rev_json = serde_json::json!({
            "id": "rev_1",
            "mimeType": "application/octet-stream",
            "modifiedTime": "2026-01-01T00:00:00Z",
            "keepForever": keep_forever,
            "size": if as_string { serde_json::Value::String(rev_size.to_string()) } else { serde_json::Value::from(rev_size) }
        });
        let rev: DriveRevision = serde_json::from_value(rev_json).expect("valid DriveRevision");
        prop_assert_eq!(rev.size, rev_size);
        prop_assert_eq!(rev.keep_forever, keep_forever);
    }

    #[test]
    fn fuzz_prometheus_label_escaping_never_breaks_line_format(
        raw_label in ".*",
        active_files in 0usize..5000,
        conflicts in 0usize..100,
    ) {
        use gdrive_desktop_core::{
            escape_prometheus_label, render_prometheus_metrics, CacheUsageSummary,
            DriveScopeStatus, MetricsCounters, SharedDriveStatus, SyncStatusReport,
        };

        let escaped = escape_prometheus_label(&raw_label);
        prop_assert!(!escaped.contains('\n'));
        prop_assert!(!escaped.contains('\r'));

        let status = SyncStatusReport {
            account_id: Some("fuzz@example.com".into()),
            local_root: "/tmp/fuzz".into(),
            db_path: "/tmp/fuzz.db".into(),
            journal_mode: "wal".into(),
            total_items: active_files,
            active_files,
            active_folders: 0,
            trashed_items: 0,
            my_drive: DriveScopeStatus {
                drive_key: "my_drive".into(),
                page_token: Some("1".into()),
                active_items: active_files,
                quota_paused: false,
                quota_pause_reason: None,
            },
            shared_drives: vec![SharedDriveStatus {
                drive_id: raw_label.clone(),
                name: "Drive".into(),
                role: None,
                page_token: None,
                active_items: 0,
                quota_paused: true,
                quota_pause_reason: Some("teamDriveFileLimitExceeded".into()),
            }],
            storage_quota: None,
            cache_residency: CacheUsageSummary::default(),
            pending_uploads: 0,
            pending_upload_sessions: 0,
            pending_downloads: 0,
            unresolved_conflicts: conflicts,
            conflicts: vec![],
            quota_pauses: vec![],
            audit_events_count: 0,
        };

        let text1 = render_prometheus_metrics(&status, &MetricsCounters::default());
        let text2 = render_prometheus_metrics(&status, &MetricsCounters::default());
        prop_assert_eq!(&text1, &text2);
        // Every non-comment line must contain a space separating metric+labels from its numeric value!
        for line in text1.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let (_, val) = line.rsplit_once(' ').expect("metric line has value");
            prop_assert!(val.parse::<u64>().is_ok(), "non-numeric metric value: {line}");
        }
    }

    #[test]
    fn fuzz_remote_untrash_never_re_trashes_restored_file(
        file_id in "[a-z0-9_]{2,12}",
        name in "[a-zA-Z0-9_-]{1,16}\\.txt",
        md5 in "[a-f0-9]{8,16}",
    ) {
        let base = DriveFile::regular(&file_id, &name, &md5).with_trashed(true);
        let remote = DriveFile::regular(&file_id, &name, &md5).with_trashed(false);
        let plan = plan_sync_v3(&SyncSnapshot {
            baseline: vec![base],
            local: vec![],
            remote: vec![remote],
            shared_drives: vec![],
            config: SyncPlanConfig::default(),
        })
        .expect("untrash sync plan");

        let has_download = plan
            .actions
            .iter()
            .any(|a| matches!(a, SyncAction::Download { file_id: fid, .. } if fid == &file_id));
        let has_trash_remote = plan
            .actions
            .iter()
            .any(|a| matches!(a, SyncAction::TrashRemote { .. }));
        prop_assert!(has_download);
        prop_assert!(!has_trash_remote);
    }

    #[test]
    fn prop_vfs_posix_model_checking(
        ops in prop::collection::vec(
            prop_oneof![
                // 0: Create file in root or subdir
                (0usize..4, 0usize..6).prop_map(|(d, f)| (0u8, d, f, 0usize, 0usize, Vec::new())),
                // 1: Write bytes at offset
                (0usize..4, 0usize..6, 0usize..16, prop::collection::vec(any::<u8>(), 0..16))
                    .prop_map(|(d, f, off, data)| (1u8, d, f, off, 0usize, data)),
                // 2: Truncate file
                (0usize..4, 0usize..6, 0usize..24)
                    .prop_map(|(d, f, sz)| (2u8, d, f, sz, 0usize, Vec::new())),
                // 3: Flush file
                (0usize..4, 0usize..6).prop_map(|(d, f)| (3u8, d, f, 0usize, 0usize, Vec::new())),
                // 4: Rename file within same dir or across dirs
                (0usize..4, 0usize..6, 0usize..4, 0usize..6)
                    .prop_map(|(d1, f1, d2, f2)| (4u8, d1, f1, d2, f2, Vec::new())),
                // 5: Unlink file
                (0usize..4, 0usize..6).prop_map(|(d, f)| (5u8, d, f, 0usize, 0usize, Vec::new())),
                // 6: Mkdir
                (0usize..4).prop_map(|d| (6u8, d, 0usize, 0usize, 0usize, Vec::new())),
                // 7: Rmdir
                (0usize..4).prop_map(|d| (7u8, d, 0usize, 0usize, 0usize, Vec::new())),
                // 8: Pin + GC(0)
                (0usize..4, 0usize..6).prop_map(|(d, f)| (8u8, d, f, 0usize, 0usize, Vec::new())),
            ],
            1..20
        )
    ) {
        use gdrive_desktop_core::{CasStore, DriveVfs, VfsConfig, VfsErrno, ROOT_INODE};

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cas = CasStore::open(&tmp.path().join("cas")).expect("cas");
        let mut vfs = DriveVfs::new(DriveTree::new(), VfsConfig::default(), cas).expect("vfs");

        // Ground-truth POSIX model: dirs (excluding root "") and files ("dir/name" or "name" -> bytes).
        let mut dirs: BTreeSet<String> = BTreeSet::new();
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();

        let dir_name = |d: usize| -> Option<String> {
            if d == 0 { None } else { Some(format!("d{d}")) }
        };
        let file_name = |f: usize| -> String { format!("f{f}.bin") };
        let full_path = |d: usize, f: usize| -> String {
            match dir_name(d) {
                Some(dn) => format!("{dn}/{}", file_name(f)),
                None => file_name(f),
            }
        };

        for (op, a, b, c, e, data) in ops {
            match op {
                0 => {
                    // Create
                    let parent_opt = dir_name(a);
                    let parent_ino = match &parent_opt {
                        None => ROOT_INODE,
                        Some(dn) => match vfs.lookup(ROOT_INODE, dn) {
                            Ok(attr) => attr.ino,
                            Err(_) => continue,
                        },
                    };
                    let fname = file_name(b);
                    let fp = full_path(a, b);
                    let exists = files.contains_key(&fp) || (a == 0 && dirs.contains(&fname));
                    let res = vfs.create(parent_ino, &fname, None);
                    if exists {
                        prop_assert_eq!(res.err().map(|er| er.errno), Some(VfsErrno::Eexist));
                    } else {
                        prop_assert!(res.is_ok(), "create failed: {:?}", res);
                        files.insert(fp, Vec::new());
                    }
                }
                1 => {
                    // Write
                    let fp = full_path(a, b);
                    if let Some(model_buf) = files.get_mut(&fp) {
                        let ino = vfs.resolve_path(&fp).expect("resolve existing file");
                        let written = vfs.write(ino, c as u64, &data).expect("write");
                        prop_assert_eq!(written, data.len());
                        let end = c + data.len();
                        if end > model_buf.len() {
                            model_buf.resize(end, 0);
                        }
                        model_buf[c..end].copy_from_slice(&data);
                    }
                }
                2 => {
                    // Truncate
                    let fp = full_path(a, b);
                    if let Some(model_buf) = files.get_mut(&fp) {
                        let ino = vfs.resolve_path(&fp).expect("resolve");
                        vfs.truncate(ino, c as u64).expect("truncate");
                        model_buf.resize(c, 0);
                    }
                }
                3 => {
                    // Flush
                    let fp = full_path(a, b);
                    if files.contains_key(&fp) {
                        let ino = vfs.resolve_path(&fp).expect("resolve");
                        let _ = vfs.flush(ino).expect("flush");
                    }
                }
                4 => {
                    // Rename file (skip if dest already exists to keep POSIX non-colliding bijection clean)
                    let src_fp = full_path(a, b);
                    let dst_fp = full_path(c, e);
                    if !files.contains_key(&src_fp) || files.contains_key(&dst_fp) {
                        continue;
                    }
                    let old_p = match dir_name(a) {
                        None => ROOT_INODE,
                        Some(dn) => match vfs.lookup(ROOT_INODE, &dn) {
                            Ok(at) => at.ino,
                            Err(_) => continue,
                        },
                    };
                    let new_p = match dir_name(c) {
                        None => ROOT_INODE,
                        Some(dn) => match vfs.lookup(ROOT_INODE, &dn) {
                            Ok(at) => at.ino,
                            Err(_) => continue,
                        },
                    };
                    let old_n = file_name(b);
                    let new_n = file_name(e);
                    if c == 0 && dirs.contains(&new_n) {
                        continue;
                    }
                    vfs.rename(old_p, &old_n, new_p, &new_n).expect("rename");
                    if let Some(buf) = files.remove(&src_fp) {
                        files.insert(dst_fp, buf);
                    }
                }
                5 => {
                    // Unlink
                    let fp = full_path(a, b);
                    if files.contains_key(&fp) {
                        let p_ino = match dir_name(a) {
                            None => ROOT_INODE,
                            Some(dn) => vfs.lookup(ROOT_INODE, &dn).expect("dir").ino,
                        };
                        vfs.unlink(p_ino, &file_name(b)).expect("unlink");
                        files.remove(&fp);
                    }
                }
                6 => {
                    // Mkdir
                    if let Some(dn) = dir_name(a) {
                        let res = vfs.mkdir(ROOT_INODE, &dn);
                        if dirs.contains(&dn) {
                            prop_assert_eq!(res.err().map(|er| er.errno), Some(VfsErrno::Eexist));
                        } else {
                            prop_assert!(res.is_ok());
                            dirs.insert(dn);
                        }
                    }
                }
                7 => {
                    // Rmdir
                    if let Some(dn) = dir_name(a) {
                        if dirs.contains(&dn) {
                            let prefix = format!("{dn}/");
                            let has_children = files.keys().any(|k| k.starts_with(&prefix));
                            let res = vfs.rmdir(ROOT_INODE, &dn);
                            if has_children {
                                prop_assert_eq!(res.err().map(|er| er.errno), Some(VfsErrno::Enotempty));
                            } else {
                                prop_assert!(res.is_ok());
                                dirs.remove(&dn);
                            }
                        }
                    }
                }
                8 => {
                    // Pin + GC(0) must NEVER lose dirty or pinned files!
                    let fp = full_path(a, b);
                    if files.contains_key(&fp) {
                        let ino = vfs.resolve_path(&fp).expect("resolve");
                        if vfs.cas().is_resident(vfs.getattr(ino).expect("attr").file_id.as_deref().unwrap_or("")) {
                            let _ = vfs.pin_offline(ino);
                        }
                    }
                    // GC(None) reclaims only unreferenced blobs so clean flushed files remain readable offline.
                    let _ = vfs.gc_cache(None).expect("gc");
                }
                _ => {}
            }
        }

        // Post-trace full model equivalence verification!
        prop_assert!(vfs.materialized().is_bijective());
        prop_assert!(vfs.cas().verify_integrity().is_ok());
        for (path, expected_bytes) in &files {
            let ino = vfs.resolve_path(path).expect("model file must exist in VFS");
            let actual = vfs.read(ino, 0, expected_bytes.len() + 16).expect("read");
            prop_assert_eq!(&actual, expected_bytes, "byte mismatch for {}", path);
        }
        let root_names: BTreeSet<String> = vfs
            .readdir(ROOT_INODE)
            .expect("readdir root")
            .into_iter()
            .map(|e| e.name)
            .collect();
        let mut expected_root: BTreeSet<String> = dirs.clone();
        for fp in files.keys() {
            if !fp.contains('/') {
                expected_root.insert(fp.clone());
            }
        }
        prop_assert_eq!(root_names, expected_root);
    }

    #[test]
    fn prop_cas_dedup_cow_and_gc_invariants(
        ops in prop::collection::vec(
            prop_oneof![
                // Put shared/unique blob
                (0usize..5, 0usize..3).prop_map(|(fid, b)| (0u8, fid, b, 0u64, Vec::new())),
                // COW write
                (0usize..5, 0u64..8, prop::collection::vec(any::<u8>(), 1..12))
                    .prop_map(|(fid, off, data)| (1u8, fid, 0, off, data)),
                // Commit COW
                (0usize..5).prop_map(|fid| (2u8, fid, 0, 0, Vec::new())),
                // Pin offline
                (0usize..5).prop_map(|fid| (3u8, fid, 0, 0, Vec::new())),
                // GC with budget
                (0u64..128).prop_map(|lim| (4u8, 0, 0, lim, Vec::new())),
            ],
            2..20
        )
    ) {
        use gdrive_desktop_core::{CasStore, FileResidency};

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let mut cas = CasStore::open(&tmp.path().join("cas")).expect("cas");
        let payloads: [&[u8]; 3] = [
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            b"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            b"cccccccccccccccccccccccccccccccc",
        ];
        let mut expected_bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut pinned: BTreeSet<String> = BTreeSet::new();
        let mut dirty: BTreeSet<String> = BTreeSet::new();
        let mut ts: i64 = 100;

        for (op, fid_idx, p_idx, arg, data) in ops {
            ts += 10;
            let fid = format!("f{fid_idx}");
            match op {
                0 => {
                    if !dirty.contains(&fid) {
                        let bytes = payloads[p_idx];
                        let res = if pinned.contains(&fid) {
                            FileResidency::PinnedOffline
                        } else {
                            FileResidency::Cached
                        };
                        cas.put_and_attach(&fid, bytes, res, ts).expect("put");
                        expected_bytes.insert(fid, bytes.to_vec());
                    }
                }
                1 => {
                    if let Some(cur) = expected_bytes.get_mut(&fid) {
                        cas.write_cow_at(&fid, arg, &data, ts).expect("cow write");
                        let off = arg as usize;
                        let end = off + data.len();
                        if end > cur.len() {
                            cur.resize(end, 0);
                        }
                        cur[off..end].copy_from_slice(&data);
                        dirty.insert(fid);
                    }
                }
                2 => {
                    if dirty.remove(&fid) {
                        cas.commit_cow(&fid, ts).expect("commit cow");
                    }
                }
                3 => {
                    if cas.binding(&fid).is_some() {
                        cas.set_residency(&fid, FileResidency::PinnedOffline).expect("pin");
                        pinned.insert(fid);
                    }
                }
                4 => {
                    let report = cas.gc(Some(arg)).expect("gc");
                    for ev in &report.evicted_file_ids {
                        prop_assert!(!pinned.contains(ev), "evicted pinned file {ev}!");
                        prop_assert!(!dirty.contains(ev), "evicted dirty file {ev}!");
                        expected_bytes.remove(ev);
                    }
                }
                _ => {}
            }
        }

        // Every surviving expected file (including all pinned & dirty files!) MUST match byte-for-byte!
        prop_assert!(cas.verify_integrity().is_ok());
        for (fid, exp) in &expected_bytes {
            let actual = cas.read_bytes(fid, ts + 1).expect("read").expect("must be resident");
            prop_assert_eq!(&actual, exp, "COW/GC corruption on {}", fid);
        }
    }

    #[test]
    fn prop_drive_properties_validation_and_diff_roundtrip(
        cur_pairs in prop::collection::vec(("[a-z]{1,10}", "[a-z0-9]{0,20}"), 0..12),
        des_pairs in prop::collection::vec(("[a-z]{1,10}", "[a-z0-9]{0,20}"), 0..12),
    ) {
        use gdrive_desktop_core::{diff_properties, validate_drive_properties};

        let cur: BTreeMap<String, String> = cur_pairs.into_iter().collect();
        let des: BTreeMap<String, String> = des_pairs.into_iter().collect();
        prop_assert!(validate_drive_properties(&cur, &des).is_ok());

        let patch = diff_properties(&cur, &des);
        let mut applied = cur.clone();
        for (k, v) in patch {
            match v {
                Some(val) => {
                    applied.insert(k, val);
                }
                None => {
                    applied.remove(&k);
                }
            }
        }
        prop_assert_eq!(applied, des);
    }

    #[test]
    fn prop_cross_drive_shortcuts_termination_and_capabilities(
        roles in prop::collection::vec(0u8..5, 2..=2),
        sc_targets in prop::collection::vec(0usize..6, 1..6),
        trashed_flags in prop::collection::vec(any::<bool>(), 6..=6),
    ) {
        use gdrive_desktop_core::{
            CasStore, CrossDriveShortcutResolution, DriveVfs, VfsConfig, VfsErrno,
        };

        let role_from = |r: u8| match r {
            0 => SharedDriveRole::Reader,
            1 => SharedDriveRole::Commenter,
            2 => SharedDriveRole::Writer,
            3 => SharedDriveRole::FileOrganizer,
            _ => SharedDriveRole::Organizer,
        };
        let sds = vec![
            SharedDrive::new("sd1", "Drive1").with_role(role_from(roles[0])),
            SharedDrive::new("sd2", "Drive2").with_role(role_from(roles[1])),
        ];
        let mut files = vec![
            DriveFile::regular("t0", "A.bin", "m0")
                .with_drive("sd1")
                .with_trashed(trashed_flags[0]),
            DriveFile::regular("t1", "B.bin", "m1")
                .with_drive("sd2")
                .with_trashed(trashed_flags[1]),
        ];
        for (idx, &target_num) in sc_targets.iter().enumerate() {
            let sid = format!("sc{idx}");
            let tid = if target_num < 2 {
                format!("t{target_num}")
            } else {
                format!("sc{}", (target_num - 2) % sc_targets.len())
            };
            let mut sc = DriveFile::shortcut(&sid, format!("Link{idx}"), tid, None);
            if idx % 2 == 1 {
                sc.drive_id = Some("sd1".into());
            }
            sc.trashed = trashed_flags[(idx + 2) % trashed_flags.len()];
            files.push(sc);
        }

        let tree = DriveTree::from_files(&files, &sds);
        let mat = tree.materialize(&TreeConfig::default()).expect("materialize");
        let resolved = tree.resolve_all_cross_drive_shortcuts(&mat);

        let tmp = tempfile::TempDir::new().expect("tempdir");
        let cas = CasStore::open(&tmp.path().join("cas")).expect("cas");
        let mut vfs = DriveVfs::new(tree.clone(), VfsConfig::default(), cas).expect("vfs");

        for (sid, res) in &resolved {
            match res {
                CrossDriveShortcutResolution::Resolved(info) => {
                    let target_file = tree.files.get(&info.target_id).expect("target exists");
                    let expected_caps = effective_capabilities(target_file, &tree.shared_drives);
                    prop_assert_eq!(info.target_capabilities, expected_caps);
                    if !expected_caps.can_edit {
                        if let Some(entry) = mat.entries.get(sid) {
                            let ino = vfs.resolve_path(&entry.local_path).expect("resolve sc");
                            let err = vfs.write(ino, 0, b"x").err().map(|e| e.errno);
                            prop_assert_eq!(err, Some(VfsErrno::Eacces));
                        }
                    }
                }
                CrossDriveShortcutResolution::Cycle { .. } => {
                    if let Some(entry) = mat.entries.get(sid) {
                        let ino = vfs.resolve_path(&entry.local_path).expect("resolve cyc");
                        prop_assert_eq!(vfs.read(ino, 0, 8).err().map(|e| e.errno), Some(VfsErrno::Eloop));
                    }
                }
                CrossDriveShortcutResolution::Broken { .. } => {
                    if let Some(entry) = mat.entries.get(sid) {
                        let ino = vfs.resolve_path(&entry.local_path).expect("resolve broken");
                        prop_assert_eq!(vfs.read(ino, 0, 8).err().map(|e| e.errno), Some(VfsErrno::Enoent));
                    }
                }
            }
        }
    }

    #[test]
    fn prop_comments_export_deterministic_and_filtered(
        specs in prop::collection::vec((0usize..20, any::<bool>(), any::<bool>(), "[a-zA-Z0-9 ]{1,16}"), 0..12)
    ) {
        use gdrive_desktop_core::{
            render_comments_json, render_comments_markdown, CommentAuthor, CommentExportOptions,
            DriveComment,
        };

        let mut comments: Vec<DriveComment> = specs
            .into_iter()
            .enumerate()
            .map(|(idx, (ts, resolved, deleted, content))| DriveComment {
                id: format!("c_{idx:02}"),
                created_time: format!("2026-06-01T00:00:{:02}Z", ts),
                modified_time: format!("2026-06-01T00:00:{:02}Z", ts),
                author: CommentAuthor {
                    display_name: "Reviewer".into(),
                    email_address: None,
                    me: false,
                },
                content,
                html_content: None,
                resolved,
                deleted,
                quoted_file_content: None,
                anchor: None,
                replies: Vec::new(),
            })
            .collect();

        let opts = CommentExportOptions {
            include_resolved: false,
            include_deleted: false,
        };
        let md1 = render_comments_markdown("Doc", "f1", &comments, &opts);
        let js1 = render_comments_json("f1", &comments, &opts).expect("json1");
        comments.reverse();
        let md2 = render_comments_markdown("Doc", "f1", &comments, &opts);
        let js2 = render_comments_json("f1", &comments, &opts).expect("json2");

        // Permutation invariance!
        prop_assert_eq!(&md1, &md2);
        prop_assert_eq!(&js1, &js2);
        prop_assert!(!md1.contains("[RESOLVED]"));
    }

    #[test]
    fn fuzz_drive_v3_query_arbitrary_strings_never_panic_or_inject_sql(
        raw_q in prop_oneof![
            ".{0,120}",
            "[a-zA-Z0-9_'\"=()!<>{};\\-%* ]{0,100}",
            Just("name = 'x''; DROP TABLE items; --'".to_string()),
            Just("((((((((((((((((trashed = false))))))))))))))))".to_string()),
        ]
    ) {
        use gdrive_desktop_core::{parse_drive_query, DbItemRecord, SyncDb};

        let mut db = SyncDb::open_in_memory().expect("in-mem db");
        let seed = DbItemRecord::from_drive_file(
            &DriveFile::regular("f_seed", "Seed.txt", "abc")
                .with_modified_time("2026-05-01T00:00:00Z")
                .with_starred(true),
            Some("Seed.txt".into()),
            0,
            None,
        );
        db.upsert_item(&seed).expect("upsert");

        // Must NEVER panic on any arbitrary input string and MUST NEVER corrupt SQLite tables!
        let _ = parse_drive_query(&raw_q);
        let _ = db.search_query(&raw_q);
        prop_assert_eq!(db.list_items().expect("items intact").len(), 1);
    }

    #[test]
    fn prop_drive_v3_query_sqlite_equals_ast_oracle(
        file_specs in prop::collection::vec(
            (
                "[a-zA-Z0-9_% -]{1,12}",
                prop_oneof![Just("application/pdf"), Just("text/plain"), Just(MIME_GOOGLE_DOC)],
                prop_oneof![Just("d0"), Just("d1"), Just("d2")],
                any::<bool>(),
                any::<bool>(),
                any::<bool>(),
                prop_oneof![Just("alice@example.com"), Just("bob@example.com")],
                prop_oneof![Just("prod"), Just("staging")],
                prop_oneof![
                    Just("2026-01-10T00:00:00Z"),
                    Just("2026-05-15T12:00:00Z"),
                    Just("2026-09-20T18:00:00Z"),
                    Just("")
                ],
            ),
            1..10
        ),
        pred_kind in 0usize..10,
        needle in "[a-zA-Z0-9_%]{1,4}",
        negate in any::<bool>(),
    ) {
        use gdrive_desktop_core::{eval_query_on_record, parse_drive_query, DbItemRecord, SyncDb};

        let mut db = SyncDb::open_in_memory().expect("db");
        let records: Vec<DbItemRecord> = file_specs
            .into_iter()
            .enumerate()
            .map(|(i, (name, mime, parent, trashed, starred, shared, owner, env, mtime))| {
                let mut f = DriveFile::regular(format!("f_{i:02}"), name, format!("m{i}"))
                    .with_mime_type(mime)
                    .with_parent(parent)
                    .with_trashed(trashed)
                    .with_starred(starred)
                    .with_shared_with_me(shared)
                    .with_owners(vec![owner.to_string()])
                    .with_app_property("env", env)
                    .with_full_text(format!("body_{i}_{env}"));
                f.modified_time = mtime.to_string();
                DbItemRecord::from_drive_file(&f, Some(f.name.clone()), 0, None)
            })
            .collect();
        db.upsert_items_tx(&records).expect("upsert");

        let base_q = match pred_kind {
            0 => format!("name contains '{needle}' and trashed = false"),
            1 => format!("fullText contains '{needle}' or starred = true"),
            2 => "'d1' in parents and trashed = false".to_string(),
            3 => "'alice@example.com' in owners and sharedWithMe = true".to_string(),
            4 => "appProperties has { key='env' and value='prod' }".to_string(),
            5 => "modifiedTime >= '2026-05-15T12:00:00Z'".to_string(),
            6 => "modifiedTime < '2026-06-01T00:00:00Z'".to_string(),
            7 => "mimeType = 'application/pdf' and not (trashed = true)".to_string(),
            8 => "('d0' in parents or 'd2' in parents) and appProperties has { key='env' and value='staging' }".to_string(),
            _ => "starred = true and not sharedWithMe".to_string(),
        };
        let q = if negate { format!("not ({base_q})") } else { base_q };

        let sql_ids: Vec<String> = db
            .search_query(&q)
            .expect("valid compiled query")
            .into_iter()
            .map(|r| r.file_id)
            .collect();
        let ast = parse_drive_query(&q).expect("valid ast");
        let mut ast_ids: Vec<String> = records
            .iter()
            .filter(|r| eval_query_on_record(&ast, r))
            .map(|r| r.file_id.clone())
            .collect();
        ast_ids.sort();

        prop_assert_eq!(sql_ids, ast_ids);
    }

    #[test]
    fn prop_mass_delete_breaker_exact_rational_threshold(
        baseline_count in 1usize..100,
        del_local in 0usize..60,
        del_remote in 0usize..60,
        max_pct in 0u8..=100,
        allow_override in any::<bool>(),
    ) {
        use gdrive_desktop_core::evaluate_mass_delete_breaker;

        let baseline: Vec<DriveFile> = (0..baseline_count)
            .map(|i| DriveFile::regular(format!("f{i}"), format!("F{i}.txt"), "h"))
            .collect();
        let mut actions = Vec::new();
        for i in 0..del_local {
            actions.push(SyncAction::TrashLocal {
                file_id: format!("fl_{i}"),
                local_path: format!("fl_{i}.txt"),
                name: format!("fl_{i}.txt"),
            });
        }
        for i in 0..del_remote {
            actions.push(SyncAction::TrashRemote {
                file_id: format!("fr_{i}"),
                name: format!("fr_{i}.txt"),
            });
        }

        let rep = evaluate_mass_delete_breaker(&baseline, &actions, Some(max_pct), allow_override)
            .expect("valid pct")
            .expect("breaker present");
        let total = del_local + del_remote;
        let expected_exceeds =
            total > 0 && (total as u128) * 100 > u128::from(max_pct) * (baseline_count as u128);
        prop_assert_eq!(rep.tripped, expected_exceeds && !allow_override);
        prop_assert_eq!(rep.allowed_override, expected_exceeds && allow_override);
        prop_assert_eq!(rep.total_delete_count, total);
    }

    #[test]
    fn prop_fastcdc_bounds_determinism_and_streaming_equivalence(
        data in prop::collection::vec(any::<u8>(), 0..24_576),
        min_pow in 6u32..=9u32,
        avg_delta in 1u32..=2u32,
        norm_level in 0u8..=3u8,
        buf_cap in 128usize..2048usize,
    ) {
        use gdrive_desktop_core::{
            fastcdc_chunk_bytes, fastcdc_chunk_reader, fastcdc_cut_boundaries, md5_hex, sha256_hex,
            FastCdcConfig,
        };
        use std::io::{BufReader, Cursor};

        let min_size = 1usize << min_pow;
        let avg_size = 1usize << (min_pow + avg_delta);
        let max_size = avg_size * 4;
        let cfg = FastCdcConfig {
            min_size,
            avg_size,
            max_size,
            normalization_level: norm_level,
        };

        let bounds = fastcdc_cut_boundaries(&data, &cfg).expect("valid config");
        let spans = fastcdc_chunk_bytes(&data, &cfg).expect("chunk bytes");
        prop_assert_eq!(bounds.len(), spans.len());

        let mut reconstructed = Vec::with_capacity(data.len());
        let mut cursor_off = 0usize;
        for (idx, span) in spans.iter().enumerate() {
            prop_assert_eq!(span.offset as usize, cursor_off);
            let is_last = idx + 1 == spans.len();
            if !is_last {
                prop_assert!(span.length >= cfg.min_size && span.length <= cfg.max_size);
            } else {
                prop_assert!(span.length > 0 && span.length <= cfg.max_size);
            }
            let slice = &data[cursor_off..cursor_off + span.length];
            prop_assert_eq!(&span.sha256_hex, &sha256_hex(slice));
            prop_assert_eq!(&span.md5_hex, &md5_hex(slice));
            reconstructed.extend_from_slice(slice);
            cursor_off += span.length;
        }
        prop_assert_eq!(cursor_off, data.len());
        prop_assert_eq!(&reconstructed, &data);

        // Streaming reader MUST produce identical chunk boundaries, MD5, and SHA-256!
        let mut reader = BufReader::with_capacity(buf_cap, Cursor::new(&data));
        let (stream_spans, total_len, s_md5, s_sha) =
            fastcdc_chunk_reader(&mut reader, &cfg).expect("stream chunk");
        prop_assert_eq!(total_len as usize, data.len());
        prop_assert_eq!(s_md5, md5_hex(&data));
        prop_assert_eq!(s_sha, sha256_hex(&data));
        prop_assert_eq!(stream_spans, spans);
    }

    #[test]
    fn prop_fastcdc_shift_invariance_under_arbitrary_insert(
        seed in any::<u64>(),
        insert_frac in 0usize..100usize,
        insert_len in 1usize..=2048usize,
        fill_byte in any::<u8>(),
    ) {
        use gdrive_desktop_core::{fastcdc_chunk_bytes, fastcdc_compare_chunks, FastCdcConfig};

        let size = 256 * 1024usize;
        let mut orig = Vec::with_capacity(size);
        let mut st = seed ^ 0x517c_c1b7_2722_0a95;
        while orig.len() < size {
            st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = st;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            orig.extend_from_slice(&z.to_le_bytes());
        }
        let pos = (size * insert_frac) / 100;
        let mut edited = Vec::with_capacity(size + insert_len);
        edited.extend_from_slice(&orig[..pos]);
        edited.extend(std::iter::repeat_n(fill_byte, insert_len));
        edited.extend_from_slice(&orig[pos..]);

        let cfg = FastCdcConfig::new(512, 2048, 8192).expect("valid cfg");
        let s1 = fastcdc_chunk_bytes(&orig, &cfg).expect("orig");
        let s2 = fastcdc_chunk_bytes(&edited, &cfg).expect("edited");
        let delta = fastcdc_compare_chunks(&s1, &s2);
        // FastCDC re-synchronizes quickly under arbitrary byte-shifted inserts across all 2,000 seeds.
        prop_assert!(
            delta.byte_reuse_bps >= 8000,
            "byte_reuse_bps={} too low for insert_len={} at pos={}",
            delta.byte_reuse_bps,
            insert_len,
            pos
        );
    }

    #[test]
    fn prop_unicode_nfc_nfd_idempotence_and_bijective_pingpong_guard(
        tokens in prop::collection::vec(
            prop_oneof![
                Just("caf\u{00e9}"),
                Just("cafe\u{0301}"),
                Just("r\u{00e9}sum\u{00e9}"),
                Just("re\u{0301}sume\u{0301}"),
                Just("\u{1ec7}"),
                Just("e\u{0302}\u{0323}"),
                Just("e\u{0323}\u{0302}"),
                Just("\u{d55c}\u{ae00}"),
                Just("\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}"),
                Just("\u{304c}\u{30d1}"),
                Just("\u{304b}\u{3099}\u{30cf}\u{309a}"),
                Just("plain"),
            ],
            1..=5,
        ),
        case_insensitive in any::<bool>(),
    ) {
        use gdrive_desktop_core::{
            plan_sync_v3, to_nfc, to_nfd, unicode_canonical_eq, DriveFile, DriveTree,
            SyncPlanConfig, SyncSnapshot, TreeConfig,
        };

        let raw = format!("{}.txt", tokens.join("_"));
        let nfc = to_nfc(&raw);
        let nfd = to_nfd(&raw);

        // Idempotence & canonical equivalence invariants.
        prop_assert_eq!(to_nfc(&nfc), nfc.clone());
        prop_assert_eq!(to_nfd(&nfd), nfd.clone());
        prop_assert_eq!(to_nfc(&nfd), nfc.clone());
        prop_assert_eq!(to_nfd(&nfc), nfd.clone());
        prop_assert!(unicode_canonical_eq(&raw, &nfc));
        prop_assert!(unicode_canonical_eq(&nfc, &nfd));

        // Sibling NFC + NFD files with distinct IDs MUST always materialize bijectively
        // with zero macOS APFS NFD path collisions!
        let files = vec![
            DriveFile::regular("id_nfc", nfc.clone(), "m1"),
            DriveFile::regular("id_nfd", nfd.clone(), "m2"),
        ];
        let cfg = TreeConfig {
            case_insensitive,
            unicode_normalization_guard: true,
            ..TreeConfig::default()
        };
        let mat = DriveTree::from_files(&files, &[])
            .materialize(&cfg)
            .expect("materialize");
        prop_assert!(mat.is_bijective());
        prop_assert_eq!(mat.entries.len(), 2);
        let p1 = to_nfd(&mat.entries["id_nfc"].local_path);
        let p2 = to_nfd(&mat.entries["id_nfd"].local_path);
        if case_insensitive {
            prop_assert_ne!(p1.to_lowercase(), p2.to_lowercase());
        } else {
            prop_assert_ne!(p1, p2);
        }

        // Same fileId differing only between NFC and NFD across baseline/local/remote
        // MUST emit ZERO sync actions (zero ping-pong)!
        let plan = plan_sync_v3(&SyncSnapshot {
            baseline: vec![DriveFile::regular("same_id", nfc.clone(), "h1")],
            local: vec![DriveFile::regular("same_id", nfd, "h1")],
            remote: vec![DriveFile::regular("same_id", nfc, "h1")],
            shared_drives: Vec::new(),
            config: SyncPlanConfig {
                tree_config: cfg,
                ..SyncPlanConfig::default()
            },
        })
        .expect("plan");
        prop_assert!(plan.actions.is_empty());
    }

    #[test]
    fn prop_multi_account_toml_roundtrip_and_isolation(
        count in 1usize..=5usize,
        max_conc in 1usize..=8usize,
        kinds in prop::collection::vec(any::<bool>(), 5),
        stream_flags in prop::collection::vec(any::<bool>(), 5),
    ) {
        use gdrive_desktop_core::{
            parse_accounts_toml, render_accounts_toml, validate_multi_account_isolation,
            AccountConfig, AccountKind, MultiAccountConfig, OrchestratorConfig,
        };

        let mut accounts = Vec::with_capacity(count);
        for i in 0..count {
            let kind = if kinds[i] {
                AccountKind::Workspace
            } else {
                AccountKind::Personal
            };
            let mut acct = AccountConfig::new(
                format!("acct-{i}"),
                kind,
                format!("http://127.0.0.1:{}", 18000 + i),
                format!("/tmp/gd_prop_root_{i}"),
            );
            acct.stream_files = stream_flags[i];
            acct.max_delete_percent = Some((i as u8 * 15).min(100));
            accounts.push(acct);
        }

        let cfg = MultiAccountConfig {
            orchestrator: OrchestratorConfig {
                max_concurrent_accounts: max_conc,
                state_dir: Some("/tmp/gd_prop_state".into()),
            },
            accounts,
        };

        let rendered = render_accounts_toml(&cfg);
        let parsed = parse_accounts_toml(&rendered).expect("valid toml roundtrip");
        prop_assert_eq!(&parsed, &cfg);
        prop_assert_eq!(
            validate_multi_account_isolation(&parsed)
                .expect("isolated")
                .len(),
            count
        );

        // If we overlap any two accounts' roots, isolation MUST reject!
        if count >= 2 {
            let mut bad = cfg.clone();
            bad.accounts[1].local_root = bad.accounts[0].local_root.join("nested");
            prop_assert!(validate_multi_account_isolation(&bad).is_err());
        }
    }

    #[test]
    fn prop_json_3way_disjoint_merge_commutative_and_lossless(
        base_vals in prop::collection::vec(0i64..1000, 6),
        local_val in 1000i64..2000,
        remote_val in 2000i64..3000,
        local_extra in "[a-z]{1,8}",
        remote_extra in "[a-z]{1,8}",
    ) {
        use gdrive_desktop_core::{merge_json_3way, MergeOutcome};

        let base = serde_json::json!({
            "a": base_vals[0],
            "b": base_vals[1],
            "nested": {
                "x": base_vals[2],
                "y": base_vals[3],
                "z": base_vals[4]
            },
            "keep": base_vals[5]
        });
        let mut local = base.clone();
        local["a"] = serde_json::json!(local_val);
        local["nested"]["x"] = serde_json::json!(local_val + 1);
        local["local_added"] = serde_json::json!(local_extra);

        let mut remote = base.clone();
        remote["b"] = serde_json::json!(remote_val);
        remote["nested"]["y"] = serde_json::json!(remote_val + 1);
        remote["remote_added"] = serde_json::json!(remote_extra);

        let b_bytes = serde_json::to_vec(&base).unwrap();
        let l_bytes = serde_json::to_vec(&local).unwrap();
        let r_bytes = serde_json::to_vec(&remote).unwrap();

        let lr = merge_json_3way(&b_bytes, &l_bytes, &r_bytes);
        let rl = merge_json_3way(&b_bytes, &r_bytes, &l_bytes);
        prop_assert_eq!(lr.outcome, MergeOutcome::CleanMerge);
        prop_assert_eq!(rl.outcome, MergeOutcome::CleanMerge);
        prop_assert_eq!(&lr.merged_bytes, &rl.merged_bytes);

        let merged: serde_json::Value =
            serde_json::from_slice(lr.merged_bytes.as_ref().unwrap()).unwrap();
        prop_assert_eq!(&merged["a"], &serde_json::json!(local_val));
        prop_assert_eq!(&merged["b"], &serde_json::json!(remote_val));
        prop_assert_eq!(&merged["nested"]["x"], &serde_json::json!(local_val + 1));
        prop_assert_eq!(&merged["nested"]["y"], &serde_json::json!(remote_val + 1));
        prop_assert_eq!(&merged["nested"]["z"], &serde_json::json!(base_vals[4]));
        prop_assert_eq!(&merged["keep"], &serde_json::json!(base_vals[5]));
    }

    #[test]
    fn prop_json_3way_arbitrary_never_panics_and_obeys_identities(
        b_raw in ".*",
        l_raw in ".*",
        r_raw in ".*",
    ) {
        use gdrive_desktop_core::{merge_json_3way, MergeOutcome};

        let _ = merge_json_3way(b_raw.as_bytes(), l_raw.as_bytes(), r_raw.as_bytes());
        let valid = serde_json::json!({"k": b_raw, "v": l_raw});
        let vb = serde_json::to_vec(&valid).unwrap();
        let id = merge_json_3way(&vb, &vb, &vb);
        prop_assert_eq!(id.outcome, MergeOutcome::CleanMerge);
    }

    #[test]
    fn prop_csv_rfc4180_roundtrip_and_disjoint_merge(
        cell_a in "[a-zA-Z0-9,\" \n]{0,24}",
        cell_b in "[a-zA-Z0-9,\" \n]{0,24}",
        cell_c in "[a-zA-Z0-9,\" \n]{0,24}",
    ) {
        use gdrive_desktop_core::{merge_csv_3way, CsvMergeConfig, MergeOutcome};

        fn q(s: &str) -> String {
            if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
                format!("\"{}\"", s.replace('"', "\"\""))
            } else {
                s.to_string()
            }
        }

        let base = format!("id,c1,c2\n1,{},{}\n2,orig1,orig2\n", q(&cell_a), q(&cell_b));
        let local = format!("id,c1,c2\n1,{},{}\n2,orig1,orig2\n", q(&cell_c), q(&cell_b));
        let remote = format!("id,c1,c2\n1,{},{}\n2,orig1,{}\n", q(&cell_a), q(&cell_b), q(&cell_c));

        let lr = merge_csv_3way(
            base.as_bytes(),
            local.as_bytes(),
            remote.as_bytes(),
            &CsvMergeConfig::default(),
        );
        let rl = merge_csv_3way(
            base.as_bytes(),
            remote.as_bytes(),
            local.as_bytes(),
            &CsvMergeConfig::default(),
        );
        prop_assert_eq!(lr.outcome, MergeOutcome::CleanMerge);
        prop_assert_eq!(rl.outcome, MergeOutcome::CleanMerge);
        prop_assert_eq!(&lr.merged_bytes, &rl.merged_bytes);
    }

    #[test]
    fn prop_text_lcs_3way_identities_and_no_panic(
        base_lines in prop::collection::vec("[a-z0-9 ]{0,12}", 0..16),
        local_lines in prop::collection::vec("[a-z0-9 ]{0,12}", 0..16),
        remote_lines in prop::collection::vec("[a-z0-9 ]{0,12}", 0..16),
    ) {
        use gdrive_desktop_core::{merge_text_3way, ConflictFallbackPolicy, MergeOutcome};

        let b = base_lines.join("\n");
        let l = local_lines.join("\n");
        let r = remote_lines.join("\n");

        // Identity laws: merge(B, B, R) == R, merge(B, L, B) == L, merge(B, X, X) == X.
        let m1 = merge_text_3way(b.as_bytes(), b.as_bytes(), r.as_bytes(), ConflictFallbackPolicy::ConflictCopy);
        prop_assert_eq!(m1.outcome, MergeOutcome::CleanMerge);
        prop_assert_eq!(m1.merged_bytes.as_deref(), Some(r.as_bytes()));

        let m2 = merge_text_3way(b.as_bytes(), l.as_bytes(), b.as_bytes(), ConflictFallbackPolicy::ConflictCopy);
        prop_assert_eq!(m2.outcome, MergeOutcome::CleanMerge);
        prop_assert_eq!(m2.merged_bytes.as_deref(), Some(l.as_bytes()));

        let m3 = merge_text_3way(b.as_bytes(), l.as_bytes(), l.as_bytes(), ConflictFallbackPolicy::ConflictCopy);
        prop_assert_eq!(m3.outcome, MergeOutcome::CleanMerge);
        prop_assert_eq!(m3.merged_bytes.as_deref(), Some(l.as_bytes()));

        // Arbitrary 3-way merge never panics under either policy.
        let _ = merge_text_3way(b.as_bytes(), l.as_bytes(), r.as_bytes(), ConflictFallbackPolicy::InlineMarkers);
    }

    #[test]
    fn prop_gdriveignore_never_panics_and_enforces_exact_max_size(
        raw_rules in "[a-z0-9/*?!#_.\\-\n ]{0,80}",
        rel_path in "[a-z0-9][a-z0-9_.-]{0,7}(/[a-z0-9][a-z0-9_.-]{0,7}){0,4}",
        max_sz in 0u64..100_000u64,
        file_sz in 0u64..200_000u64,
    ) {
        use gdrive_desktop_core::IgnoreMatcher;

        if let Ok(mut matcher) = IgnoreMatcher::parse(&raw_rules) {
            let _ = matcher.evaluate(&rel_path, false, Some(file_sz));
            let _ = matcher.evaluate(&rel_path, true, None);
            matcher.set_max_size_bytes(Some(max_sz));
            let dec = matcher.evaluate(&rel_path, false, Some(file_sz));
            if file_sz > max_sz {
                prop_assert!(dec.ignored);
            }
        }
    }

    #[test]
    fn prop_migrate_mode_never_dehydrates_pinned_or_dirty(
        file_count in 1usize..=4usize,
        pin_mask in any::<u8>(),
        dirty_mask in any::<u8>(),
        budget in 0u64..8_192u64,
    ) {
        use gdrive_desktop_core::{
            md5_hex, migrate_sync_mode, parse_cloud_stub, sha256_hex, DbItemRecord, DriveFile,
            FileResidency, MigrateModeOptions, SyncDb,
        };
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("mig_prop");
        std::fs::create_dir_all(&root).unwrap();
        let mut db = SyncDb::open_in_memory().unwrap();

        let mut opts = MigrateModeOptions::to_stream().with_evict_lru_bytes(budget);
        let mut expected_pinned = Vec::new();
        let mut expected_dirty = Vec::new();

        for i in 0..file_count {
            let fid = format!("f_{i}");
            let rel = format!("dir_{i}/file_{i}.dat");
            let data = vec![b'a' + (i as u8 % 26); 512 * (i + 1)];
            let full = root.join(&rel);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, &data).unwrap();

            let mut df = DriveFile::regular(&fid, format!("file_{i}.dat"), md5_hex(&data))
                .with_size(data.len() as u64);
            df.sha256_checksum = Some(sha256_hex(&data));
            let mut rec = DbItemRecord::from_drive_file(&df, Some(rel.clone()), (i as i64 + 1) * 100, None);
            rec.residency = FileResidency::Cached;
            rec.cached_bytes = data.len() as u64;
            rec.last_accessed_ns = (i as i64 + 1) * 100;

            let is_pin = ((pin_mask >> (i % 8)) & 1) == 1;
            let is_dirty = ((dirty_mask >> (i % 8)) & 1) == 1;
            if is_dirty {
                rec.locally_dirty = true;
                expected_dirty.push((fid.clone(), rel.clone(), data.clone()));
            } else if is_pin {
                opts.pin_paths.push(format!("dir_{i}"));
                expected_pinned.push((fid.clone(), rel.clone(), data.clone()));
            }
            db.upsert_item(&rec).unwrap();
        }

        let report = migrate_sync_mode(&root, &mut db, None, &opts).unwrap();
        prop_assert!(report.completed);

        // Invariant: EVERY pinned file and EVERY dirty file MUST remain materialized & byte-exact!
        for (fid, rel, data) in expected_pinned.iter().chain(expected_dirty.iter()) {
            let on_disk = std::fs::read(root.join(rel)).unwrap();
            prop_assert!(parse_cloud_stub(&on_disk).is_none());
            prop_assert_eq!(&on_disk, data);
            prop_assert!(!report.dehydrated_file_ids.contains(fid));
        }
    }

    #[test]
    fn prop_crypt_aead_roundtrip_and_single_bit_flip_always_rejected(
        key in prop::array::uniform32(any::<u8>()),
        nonce in prop::array::uniform12(any::<u8>()),
        aad in prop::collection::vec(any::<u8>(), 0..64),
        pt in prop::collection::vec(any::<u8>(), 0..512),
        flip_pos in any::<usize>(),
        flip_bit in 0u8..8u8,
    ) {
        use gdrive_desktop_core::{aead_chacha20_poly1305_open, aead_chacha20_poly1305_seal};

        let (ct, tag) = aead_chacha20_poly1305_seal(&key, &nonce, &aad, &pt).unwrap();
        prop_assert_eq!(ct.len(), pt.len());
        let opened = aead_chacha20_poly1305_open(&key, &nonce, &aad, &ct, &tag).unwrap();
        prop_assert_eq!(opened, pt);

        // Single-bit flip in tag ALWAYS fails authentication!
        let mut bad_tag = tag;
        bad_tag[flip_pos % 16] ^= 1u8 << flip_bit;
        prop_assert!(aead_chacha20_poly1305_open(&key, &nonce, &aad, &ct, &bad_tag).is_err());

        // Single-bit flip in non-empty ciphertext ALWAYS fails authentication!
        if !ct.is_empty() {
            let mut bad_ct = ct.clone();
            let idx = flip_pos % bad_ct.len();
            bad_ct[idx] ^= 1u8 << flip_bit;
            prop_assert!(aead_chacha20_poly1305_open(&key, &nonce, &aad, &bad_ct, &tag).is_err());
        }
    }

    #[test]
    fn prop_crypt_filename_base32_and_hex_deterministic_and_tamper_proof(
        name in "[a-zA-Z0-9 _.,()\\-]{1,48}",
        use_hex in any::<bool>(),
        flip_idx in any::<usize>(),
    ) {
        use gdrive_desktop_core::{
            EncryptedVault, FilenameEncoding, VaultChunkingMode, VaultInitOptions,
        };
        use std::sync::OnceLock;

        static VAULT_B32: OnceLock<EncryptedVault> = OnceLock::new();
        static VAULT_HEX: OnceLock<EncryptedVault> = OnceLock::new();
        let vault = if use_hex {
            VAULT_HEX.get_or_init(|| {
                let opts = VaultInitOptions {
                    filename_encoding: FilenameEncoding::Hex,
                    chunking_mode: VaultChunkingMode::Fixed,
                    chunk_size_bytes: 256,
                    kdf_iterations: 1_000,
                    fastcdc_config: None,
                    explicit_salt: Some([0x33u8; 32]),
                    vault_id: Some("prop_hex".into()),
                };
                EncryptedVault::init_new("Vault", "prop-pass-hex", &opts).unwrap().0
            })
        } else {
            VAULT_B32.get_or_init(|| {
                let opts = VaultInitOptions {
                    filename_encoding: FilenameEncoding::Base32,
                    chunking_mode: VaultChunkingMode::Fixed,
                    chunk_size_bytes: 256,
                    kdf_iterations: 1_000,
                    fastcdc_config: None,
                    explicit_salt: Some([0x44u8; 32]),
                    vault_id: Some("prop_b32".into()),
                };
                EncryptedVault::init_new("Vault", "prop-pass-b32", &opts).unwrap().0
            })
        };

        prop_assume!(name != "." && name != "..");
        let e1 = vault.encrypt_filename(&name).unwrap();
        let e2 = vault.encrypt_filename(&name).unwrap();
        prop_assert_eq!(&e1, &e2);
        prop_assert!(e1.starts_with("gdv1_"));
        prop_assert_eq!(vault.decrypt_filename(&e1).unwrap(), name);

        // Mutating any payload char strictly rejects decryption.
        let mut chars: Vec<char> = e1.chars().collect();
        let pos = 5 + (flip_idx % (chars.len() - 5));
        chars[pos] = if chars[pos] == 'a' { 'b' } else { 'a' };
        let tampered: String = chars.into_iter().collect();
        prop_assert!(vault.decrypt_filename(&tampered).is_err());
    }

    #[test]
    fn prop_crypt_chunked_fastcdc_and_fixed_stream_roundtrip_and_truncation_rejected(
        pt in prop::collection::vec(any::<u8>(), 0..3_000),
        use_fastcdc in any::<bool>(),
        cut_ratio in 0usize..100usize,
    ) {
        use gdrive_desktop_core::{
            EncryptedVault, FastCdcConfig, FilenameEncoding, VaultChunkingMode, VaultInitOptions,
        };
        use std::sync::OnceLock;

        static VAULT_CDC: OnceLock<EncryptedVault> = OnceLock::new();
        static VAULT_FIX: OnceLock<EncryptedVault> = OnceLock::new();
        let vault = if use_fastcdc {
            VAULT_CDC.get_or_init(|| {
                let opts = VaultInitOptions {
                    filename_encoding: FilenameEncoding::Base32,
                    chunking_mode: VaultChunkingMode::FastCdc,
                    chunk_size_bytes: 256,
                    kdf_iterations: 1_000,
                    fastcdc_config: Some(FastCdcConfig {
                        min_size: 128,
                        avg_size: 512,
                        max_size: 1024,
                        normalization_level: 1,
                    }),
                    explicit_salt: Some([0x55u8; 32]),
                    vault_id: Some("prop_cdc".into()),
                };
                EncryptedVault::init_new("Vault", "prop-cdc-pass", &opts).unwrap().0
            })
        } else {
            VAULT_FIX.get_or_init(|| {
                let opts = VaultInitOptions {
                    filename_encoding: FilenameEncoding::Base32,
                    chunking_mode: VaultChunkingMode::Fixed,
                    chunk_size_bytes: 256,
                    kdf_iterations: 1_000,
                    fastcdc_config: None,
                    explicit_salt: Some([0x66u8; 32]),
                    vault_id: Some("prop_fix".into()),
                };
                EncryptedVault::init_new("Vault", "prop-fix-pass", &opts).unwrap().0
            })
        };

        let (ct, _) = vault.encrypt_bytes(&pt).unwrap();
        let (dec, _) = vault.decrypt_bytes(&ct).unwrap();
        prop_assert_eq!(dec, pt);

        // Any strict truncation of ciphertext MUST fail!
        let cut_len = (ct.len() - 1) * cut_ratio / 100;
        prop_assert!(vault.decrypt_bytes(&ct[..cut_len]).is_err());

        // Appending a trailing byte MUST fail!
        let mut extended = ct;
        extended.push(0x42);
        prop_assert!(vault.decrypt_bytes(&extended).is_err());
    }

    #[test]
    fn prop_shared_drive_acl_role_hierarchy_monotonic_and_readonly_never_allows_mutations(
        op_idx in 0usize..7usize,
        role_idx in 0usize..5usize,
    ) {
        use gdrive_desktop_core::{
            capability_allows_op, SharedDriveOperation, WorkspaceSharedDriveRole,
        };

        let ops = [
            SharedDriveOperation::EditContent,
            SharedDriveOperation::CreateChild,
            SharedDriveOperation::Rename,
            SharedDriveOperation::MoveWithinDrive,
            SharedDriveOperation::MoveCrossDrive,
            SharedDriveOperation::Trash,
            SharedDriveOperation::PermanentDelete,
        ];
        let roles = WorkspaceSharedDriveRole::all();
        let op = ops[op_idx];
        let role = roles[role_idx];

        // Viewer & Commenter MUST NEVER permit any mutation!
        if role.is_read_only() {
            prop_assert!(!capability_allows_op(role.capabilities(), op));
        }
        // Privilege monotonicity: if role[i] allows op, every role[j >= i] MUST allow op!
        if capability_allows_op(role.capabilities(), op) {
            for higher in &roles[role_idx..] {
                prop_assert!(capability_allows_op(higher.capabilities(), op));
            }
        }
        // Organizer MUST permit every mutation!
        prop_assert!(capability_allows_op(
            WorkspaceSharedDriveRole::Organizer.capabilities(),
            op
        ));
    }

    #[test]
    fn prop_throttle_utc_clock_valid_and_window_limits_non_panicking(
        epoch_secs in 0u64..4_000_000_000u64,
        utc_offset in -720i16..=840i16,
        daytime_bps in prop::option::of(1u64..10_000_000u64),
        offpeak_bps in prop::option::of(1u64..100_000_000u64),
    ) {
        use gdrive_desktop_core::{utc_epoch_to_local_weekday_minute, ThrottleScheduleConfig};

        let (_wd, minute) = utc_epoch_to_local_weekday_minute(epoch_secs, utc_offset);
        prop_assert!(minute < 1_440);
        let cfg = ThrottleScheduleConfig::daytime_workhours_preset(
            daytime_bps,
            daytime_bps,
            offpeak_bps,
            offpeak_bps,
            utc_offset,
        )
        .unwrap();
        let lim = cfg.effective_limits_at(epoch_secs);
        prop_assert!(lim.minute_of_day < 1_440);
        prop_assert!(lim.active_window.is_some());
    }

    #[test]
    fn prop_throttle_token_bucket_monotonic_wait_and_pause_invariant(
        rate_bps in 1_000u64..1_000_000u64,
        req_small in 0u64..50_000u64,
        req_extra in 0u64..50_000u64,
        paused in any::<bool>(),
    ) {
        use gdrive_desktop_core::{
            ScheduledThrottler, ThrottleScheduleConfig, TransferDirection,
        };

        let cfg = ThrottleScheduleConfig {
            default_upload_bps: Some(rate_bps),
            default_download_bps: Some(rate_bps),
            ..ThrottleScheduleConfig::default()
        };
        let t1 = ScheduledThrottler::new(cfg.clone()).unwrap();
        let t2 = ScheduledThrottler::new(cfg).unwrap();
        if paused {
            t1.pause_all(Some("prop".into()), 1000, None);
            prop_assert!(t1.reserve_at(TransferDirection::Upload, req_small, 0, 1000).is_paused());
            prop_assert!(t1.reserve_at(TransferDirection::Download, req_small, 0, 1000).is_paused());
        } else {
            let w_small = t1
                .reserve_at(TransferDirection::Upload, req_small, 0, 1000)
                .wait_duration()
                .unwrap();
            let w_large = t2
                .reserve_at(TransferDirection::Upload, req_small + req_extra, 0, 1000)
                .wait_duration()
                .unwrap();
            prop_assert!(w_large >= w_small);
        }
    }

    #[test]
    fn prop_metrics_prometheus_exposition_always_valid_and_dedup_ratio_bounded(
        uploaded in any::<u64>(),
        downloaded in any::<u64>(),
        conflicts in any::<u64>(),
        logical in any::<u64>(),
        physical in any::<u64>(),
        errors in any::<u64>(),
        label_str in "[a-zA-Z0-9_\"\\\\\n :/-]{1,24}",
    ) {
        use gdrive_desktop_core::{
            compute_cas_dedup_ratio, render_sync_prometheus_metrics,
            validate_prometheus_text_format, SyncTelemetryState,
        };

        let ratio = compute_cas_dedup_ratio(logical, physical);
        prop_assert!(ratio.is_finite() && (0.0..=1.0).contains(&ratio));

        let mut st = SyncTelemetryState {
            bytes_uploaded_total: uploaded,
            bytes_downloaded_total: downloaded,
            conflicts_resolved_total: conflicts,
            sync_errors_total: errors,
            cas_logical_bytes: logical,
            cas_physical_bytes: physical,
            ..SyncTelemetryState::default()
        };
        st.sync_errors_by_kind.insert(label_str.clone(), 1);
        st.conflicts_resolved_by_strategy.insert(label_str, 1);

        let prom1 = render_sync_prometheus_metrics(&st);
        let prom2 = render_sync_prometheus_metrics(&st);
        prop_assert_eq!(&prom1, &prom2);
        prop_assert!(validate_prometheus_text_format(&prom1).is_ok());
        prop_assert!(prom1.contains("gdrive_sync_bytes_uploaded_total"));
        prop_assert!(prom1.contains("gdrive_sync_conflicts_resolved_total"));
        prop_assert!(prom1.contains("gdrive_cas_dedup_ratio"));
        prop_assert!(prom1.contains("gdrive_sync_errors_total"));
    }

    // ========================================================================
    // Pass 11 Proptest Suites: Authenticated LAN Sync & Hash-Chained Audit Log
    // ========================================================================

    #[test]
    fn prop_lan_frame_codec_roundtrip_and_arbitrary_bytes_no_panic(
        ft_idx in 0usize..12usize,
        payload in prop::collection::vec(any::<u8>(), 0..512),
        garbage in prop::collection::vec(any::<u8>(), 0..64),
    ) {
        use gdrive_desktop_core::{encode_lan_frame, read_lan_frame, LanFrameType};

        let types = [
            LanFrameType::ClientHello,
            LanFrameType::ServerChallenge,
            LanFrameType::ClientAuth,
            LanFrameType::AuthOk,
            LanFrameType::ListManifestsReq,
            LanFrameType::ListManifestsResp,
            LanFrameType::HaveWantReq,
            LanFrameType::HaveWantSummary,
            LanFrameType::ChunkData,
            LanFrameType::TransferComplete,
            LanFrameType::Bye,
            LanFrameType::Error,
        ];
        let ft = types[ft_idx];
        let wire = encode_lan_frame(ft, &payload).unwrap();
        let mut cur = std::io::Cursor::new(wire);
        let (dec_ft, dec_payload) = read_lan_frame(&mut cur).unwrap();
        prop_assert_eq!(dec_ft, ft);
        prop_assert_eq!(dec_payload, payload);

        // Arbitrary malformed wire bytes must never panic.
        let mut gcur = std::io::Cursor::new(garbage);
        let _ = read_lan_frame(&mut gcur);
    }

    #[test]
    fn prop_lan_hmac_domain_separation_and_key_sensitivity(
        ws_a in "[a-z0-9_-]{1,16}",
        ws_b in "[a-z0-9_-]{1,16}",
        psk_a in "[a-zA-Z0-9!@#$%^&*]{1,24}",
        psk_b in "[a-zA-Z0-9!@#$%^&*]{1,24}",
        client_nonce in prop::array::uniform32(any::<u8>()),
        server_nonce in prop::array::uniform32(any::<u8>()),
        flip_idx in 0usize..32usize,
    ) {
        use gdrive_desktop_core::{
            compute_client_response_mac, compute_server_challenge_mac, derive_workspace_auth_key,
        };

        let key_a = derive_workspace_auth_key(&ws_a, &psk_a);
        let key_b = derive_workspace_auth_key(&ws_b, &psk_b);
        if ws_a != ws_b || psk_a != psk_b {
            prop_assert_ne!(key_a, key_b);
        } else {
            prop_assert_eq!(key_a, key_b);
        }

        // Server and client auth tags are strictly domain-separated (anti-reflection).
        let smac = compute_server_challenge_mac(&key_a, &ws_a, "srv", "cli", &client_nonce, &server_nonce);
        let cmac = compute_client_response_mac(&key_a, &ws_a, "cli", "srv", &server_nonce, &client_nonce);
        prop_assert_ne!(smac, cmac);

        // Flipping 1 bit in server_nonce changes client response MAC.
        let mut bad_sn = server_nonce;
        bad_sn[flip_idx] ^= 0x01;
        let cmac_bad = compute_client_response_mac(&key_a, &ws_a, "cli", "srv", &bad_sn, &client_nonce);
        prop_assert_ne!(cmac, cmac_bad);
    }

    #[test]
    fn prop_cdc_verified_chunk_rejects_any_1bit_flip_and_bad_digest(
        chunk in prop::collection::vec(any::<u8>(), 1..1024),
        flip_pos_raw in any::<usize>(),
        flip_bit in 0u8..8u8,
        bad_digest in "[a-zA-Z0-9./\\\\_-]{1,70}",
    ) {
        use gdrive_desktop_core::{
            is_valid_sha256_hex, sha256_hex, CdcChunkStore, FastCdcConfig, GDriveError,
        };
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let mut store = CdcChunkStore::open(tmp.path(), FastCdcConfig::compact()).unwrap();
        let digest = sha256_hex(&chunk);
        prop_assert!(is_valid_sha256_hex(&digest));

        // Corrupt chunk (1-bit flip) MUST be rejected before touching CAS.
        let mut corrupt = chunk.clone();
        let pos = flip_pos_raw % corrupt.len();
        corrupt[pos] ^= 1u8 << flip_bit;
        let err = store.put_verified_chunk(&digest, &corrupt).unwrap_err();
        let is_checksum_mismatch = matches!(err, GDriveError::ChecksumMismatch { .. });
        prop_assert!(is_checksum_mismatch, "expected ChecksumMismatch, got {err:?}");
        prop_assert!(!store.has_chunk(&digest));

        // Exact chunk accepted and deduplicated on second put.
        prop_assert_eq!(store.put_verified_chunk(&digest, &chunk).unwrap(), true);
        prop_assert_eq!(store.put_verified_chunk(&digest, &chunk).unwrap(), false);
        let read_back = store.read_verified_chunk(&digest).unwrap();
        prop_assert_eq!(read_back.as_deref(), Some(chunk.as_slice()));

        // Non-canonical digest rejected as PathTraversal.
        if !is_valid_sha256_hex(&bad_digest) {
            let bad_res = store.put_verified_chunk(&bad_digest, &chunk);
            let is_traversal = matches!(bad_res, Err(GDriveError::PathTraversal { .. }));
            prop_assert!(is_traversal, "expected PathTraversal for {bad_digest:?}, got {bad_res:?}");
        }
    }

    #[test]
    fn prop_audit_iso8601_utc_bijective_roundtrip(
        // Years 1970..=2500 UTC seconds.
        epoch_secs in 0i64..=16_725_225_600i64,
    ) {
        use gdrive_desktop_core::{format_utc_iso8601, parse_utc_iso8601};

        let formatted = format_utc_iso8601(epoch_secs);
        prop_assert!(formatted.ends_with('Z'));
        let parsed = parse_utc_iso8601(&formatted).unwrap();
        prop_assert_eq!(parsed, epoch_secs);
    }

    #[test]
    fn prop_audit_chain_any_mutation_deletion_or_swap_detected(
        specs in prop::collection::vec(
            (
                0usize..10usize,
                "[a-z0-9@._-]{1,16}",
                "[a-zA-Z0-9/._-]{1,24}",
                "[0-9a-f]{8,16}",
                "[a-zA-Z0-9 _:-]{0,20}",
                0i64..=2_000_000_000i64,
            ),
            2..=10,
        ),
        target_idx_raw in any::<usize>(),
        tamper_mode in 0u8..5u8,
    ) {
        use gdrive_desktop_core::{
            compute_audit_entry_hash, format_utc_iso8601, verify_raw_audit_rows, AuditAction,
            RawComplianceAuditRow, AUDIT_GENESIS_PREV_HASH,
        };

        let actions = AuditAction::all();
        let mut rows = Vec::with_capacity(specs.len());
        let mut prev_hash = AUDIT_GENESIS_PREV_HASH.to_string();

        for (i, (act_idx, actor, path, chash, detail, ts)) in specs.into_iter().enumerate() {
            let seq = (i + 1) as u64;
            let action = actions[act_idx].as_str().to_string();
            let timestamp = format_utc_iso8601(ts);
            let entry_hash = compute_audit_entry_hash(
                &prev_hash, seq, &timestamp, &actor, &action, &path, &chash, &detail,
            );
            rows.push(RawComplianceAuditRow {
                seq: seq as i64,
                timestamp,
                timestamp_epoch_secs: ts,
                actor,
                action,
                path,
                content_hash: chash,
                detail,
                prev_hash: prev_hash.clone(),
                entry_hash: entry_hash.clone(),
            });
            prev_hash = entry_hash;
        }

        // Untampered chain MUST verify 100% valid.
        let clean = verify_raw_audit_rows(&rows, None);
        prop_assert!(clean.valid, "clean chain failed: {:?}", clean.violations);

        let idx = target_idx_raw % rows.len();
        let mut tampered = rows.clone();
        match tamper_mode {
            0 => {
                // Modify path on any row.
                tampered[idx].path.push_str("_tampered");
            }
            1 => {
                // Modify actor on any row.
                tampered[idx].actor.push('!');
            }
            2 => {
                // Delete a non-tail row (or first row) -> MUST fail without anchor.
                let del_idx = if rows.len() > 1 && idx == rows.len() - 1 {
                    0
                } else {
                    idx
                };
                tampered.remove(del_idx);
            }
            3 => {
                // Swap two rows (reordering attack).
                let other = (idx + 1) % tampered.len();
                tampered.swap(idx, other);
            }
            _ => {
                // Modify content_hash on any row.
                tampered[idx].content_hash.push('f');
            }
        }
        let report = verify_raw_audit_rows(&tampered, None);
        prop_assert!(
            !report.valid && !report.violations.is_empty(),
            "tamper mode {tamper_mode} at idx {idx} was NOT detected!"
        );
    }

    #[test]
    fn prop_audit_csv_export_always_formula_injection_safe(
        raw_actor in "[=+\\-@\\t\\r\\n ,\"a-zA-Z0-9()/:|']{0,32}",
        raw_path in "[=+\\-@\\t\\r\\n ,\"a-zA-Z0-9()/:|']{0,32}",
        raw_detail in "[=+\\-@\\t\\r\\n ,\"a-zA-Z0-9()/:|']{0,32}",
    ) {
        use gdrive_desktop_core::{
            export_audit_entries, is_rendered_csv_cell_formula_safe, sanitize_csv_formula_cell,
            AuditAction, AuditExportFormat, ComplianceAuditEntry, AUDIT_GENESIS_PREV_HASH,
        };

        for cell in [&raw_actor, &raw_path, &raw_detail] {
            let rendered = sanitize_csv_formula_cell(cell);
            prop_assert!(
                is_rendered_csv_cell_formula_safe(&rendered),
                "formula-unsafe CSV rendering for {cell:?}: {rendered:?}"
            );
        }

        let entry = ComplianceAuditEntry {
            seq: 1,
            timestamp: "2026-12-10T10:00:00Z".into(),
            timestamp_epoch_secs: 1_796_896_800,
            actor: raw_actor,
            action: AuditAction::Upload,
            path: raw_path,
            content_hash: "deadbeef".into(),
            detail: raw_detail,
            prev_hash: AUDIT_GENESIS_PREV_HASH.into(),
            entry_hash: "cafebabe".into(),
        };
        let csv = export_audit_entries(&[entry], AuditExportFormat::Csv).unwrap();
        prop_assert!(csv.starts_with("seq,timestamp,actor,action,path,content_hash,detail,prev_hash,entry_hash\n"));
    }

    // ========================================================================
    // Pass 12 Proptest Suites: 5-Device Chaos Convergence & Storage Forensics
    // ========================================================================

    #[test]
    fn prop_chaos5_random_seed_converges_linearizable_zero_loss_valid_audit(
        seed in any::<u64>(),
        op_count in 8usize..18usize,
        part_pct in 0u8..35u8,
        ro_pct in 5u8..30u8,
    ) {
        use gdrive_desktop_core::{run_seeded_five_device_chaos, ChaosScheduleConfig};

        let cfg = ChaosScheduleConfig {
            op_count,
            partition_probability_pct: part_pct,
            midsync_drop_probability_pct: 20,
            readonly_attempt_probability_pct: ro_pct,
            semantic_edit_probability_pct: 25,
            unicode_rename_probability_pct: 15,
            max_convergence_rounds: 24,
            ..ChaosScheduleConfig::default()
        };
        let (_h, report) = run_seeded_five_device_chaos(seed, &cfg).unwrap();
        prop_assert!(report.converged, "seed={seed} failed convergence");
        prop_assert!(!report.rename_ping_pong_detected);
        prop_assert_eq!(report.quiescent_actions_emitted, 0);
        prop_assert!(report.all_writable_hashes_identical);
        prop_assert!(report.readonly_viewer_hashes_identical);
        prop_assert!(report.all_trees_bijective);
        prop_assert!(report.stream_pinned_invariants_ok);
        prop_assert!(report.zero_silent_data_loss);
        prop_assert!(report.all_audit_chains_valid);
        prop_assert!(report.linearizability.linearizable);
        prop_assert_eq!(report.linearizability.unauthorized_readonly_commits, 0);
    }

    #[test]
    fn prop_chaos5_unicode_nfd_and_case_renames_zero_pingpong(
        variant_a in 0usize..6usize,
        variant_b in 0usize..6usize,
        payload_a in prop::collection::vec(any::<u8>(), 1..64),
        payload_b in prop::collection::vec(any::<u8>(), 1..64),
    ) {
        use gdrive_desktop_core::{ChaosOp, DriveFile, MultiDeviceChaosHarness};

        let names = [
            "caf\u{00e9}.txt",
            "cafe\u{0301}.txt",
            "Report.txt",
            "report.txt",
            "vi\u{1ec7}t.md",
            "vie\u{0302}\u{0323}t.md",
        ];
        let mut h = MultiDeviceChaosHarness::default_five_devices("sd_team", "TeamEng").unwrap();
        h.seed_server_file(DriveFile::folder("d_u", "U"), Vec::new());
        h.initial_sync_all().unwrap();

        h.apply_op(&ChaosOp::CreateFile {
            device_id: "macos_nfd".into(),
            file_id: "fa".into(),
            name: names[variant_a].into(),
            parent_id: Some("d_u".into()),
            drive_id: None,
            mime_type: "text/plain".into(),
            content: payload_a,
        })
        .unwrap();
        h.apply_op(&ChaosOp::CreateFile {
            device_id: "windows_ntfs".into(),
            file_id: "fb".into(),
            name: names[variant_b].into(),
            parent_id: Some("d_u".into()),
            drive_id: None,
            mime_type: "text/plain".into(),
            content: payload_b,
        })
        .unwrap();

        let rep = h.verify_convergence(10).unwrap();
        prop_assert!(rep.converged);
        prop_assert!(!rep.rename_ping_pong_detected);
        prop_assert_eq!(rep.quiescent_actions_emitted, 0);
        prop_assert!(rep.all_trees_bijective);
        prop_assert!(rep.zero_silent_data_loss);
        prop_assert!(rep.all_audit_chains_valid);
    }

    #[test]
    fn prop_forensics_exact_duplicate_reclaimable_bytes_exact_and_no_double_count(
        specs in prop::collection::vec((1u64..50_000u64, 0u8..6u8, any::<bool>()), 1..25),
    ) {
        use gdrive_desktop_core::{
            analyze_storage_forensics, DbItemRecord, DriveFile, ForensicsOptions, SyncDb,
        };
        use std::collections::BTreeMap;

        let mut db = SyncDb::open_in_memory().unwrap();
        let mut expected_total = 0u64;
        let mut by_key: BTreeMap<(u64, String), usize> = BTreeMap::new();
        let mut items = Vec::with_capacity(specs.len());

        for (i, (size, digest_bucket, is_conflict)) in specs.iter().enumerate() {
            let md5 = format!("md5_{digest_bucket:02}");
            let name = if *is_conflict {
                format!("doc_{i}.txt.conflict")
            } else {
                format!("doc_{i}.txt")
            };
            expected_total = expected_total.saturating_add(*size);
            *by_key.entry((*size, md5.clone())).or_insert(0) += 1;
            items.push(DbItemRecord::from_drive_file(
                &DriveFile::regular(format!("f_{i:03}"), &name, md5)
                    .with_size(*size)
                    .with_modified_time("2025-01-01T00:00:00Z"),
                Some(format!("My Drive/Sub/{name}")),
                0,
                None,
            ));
        }
        db.upsert_items_tx(&items).unwrap();

        let expected_dup_reclaim: u64 = by_key
            .iter()
            .filter(|(_, &cnt)| cnt >= 2)
            .map(|((sz, _), &cnt)| sz.saturating_mul((cnt - 1) as u64))
            .sum();

        let opts = ForensicsOptions {
            stale_days: Some(90),
            now_epoch_secs: Some(1_796_860_800),
            ..ForensicsOptions::default()
        };
        let rep = analyze_storage_forensics(&db, None, &opts).unwrap();
        prop_assert_eq!(rep.total_logical_bytes, expected_total);
        prop_assert_eq!(rep.exact_duplicate_reclaimable_bytes, expected_dup_reclaim);
        for c in &rep.exact_duplicate_clusters {
            prop_assert_eq!(c.members.iter().filter(|m| m.is_keeper).count(), 1);
            prop_assert_eq!(
                c.reclaimable_bytes,
                c.file_size_bytes.saturating_mul((c.file_count - 1) as u64)
            );
        }
        let plan = rep.reclaim_plan.as_ref().unwrap();
        // Zero double-counting invariant: reclaimable bytes NEVER exceed total logical bytes!
        prop_assert!(plan.total_reclaimable_bytes <= expected_total);
        prop_assert!(plan.safe_auto_reclaim_bytes <= plan.total_reclaimable_bytes);
    }

    #[test]
    fn prop_forensics_stale_cutoff_monotonicity(
        ages_days in prop::collection::vec(0u64..400u64, 1..20),
        d1 in 1u64..200u64,
        delta in 0u64..200u64,
    ) {
        use gdrive_desktop_core::{
            analyze_storage_forensics, format_utc_iso8601, DbItemRecord, DriveFile,
            ForensicsOptions, SyncDb,
        };

        let now = 1_796_860_800i64;
        let mut db = SyncDb::open_in_memory().unwrap();
        let items: Vec<DbItemRecord> = ages_days
            .iter()
            .enumerate()
            .map(|(i, &age)| {
                let ts = now - (age as i64) * 86_400;
                DbItemRecord::from_drive_file(
                    &DriveFile::regular(format!("f_{i}"), format!("f_{i}.bin"), format!("m{i}"))
                        .with_size(1_000 + (i as u64) * 100)
                        .with_modified_time(format_utc_iso8601(ts)),
                    Some(format!("My Drive/f_{i}.bin")),
                    0,
                    None,
                )
            })
            .collect();
        db.upsert_items_tx(&items).unwrap();

        let r_small = analyze_storage_forensics(
            &db,
            None,
            &ForensicsOptions {
                stale_days: Some(d1),
                now_epoch_secs: Some(now),
                include_duplicates: false,
                include_conflicts: false,
                build_reclaim_plan: false,
                ..ForensicsOptions::default()
            },
        )
        .unwrap();
        let r_large = analyze_storage_forensics(
            &db,
            None,
            &ForensicsOptions {
                stale_days: Some(d1 + delta),
                now_epoch_secs: Some(now),
                include_duplicates: false,
                include_conflicts: false,
                build_reclaim_plan: false,
                ..ForensicsOptions::default()
            },
        )
        .unwrap();
        prop_assert!(r_large.stale_file_count <= r_small.stale_file_count);
        prop_assert!(r_large.stale_total_bytes <= r_small.stale_total_bytes);
    }

    #[test]
    fn prop_forensics_fastcdc_near_duplicate_bounds_and_order_invariance(
        seed in any::<u64>(),
        insert_offset_pct in 10usize..90usize,
    ) {
        use gdrive_desktop_core::{
            analyze_fastcdc_near_duplicates, fastcdc_chunk_bytes, md5_hex, sha256_hex,
            CdcChunkManifest, FastCdcConfig,
        };
        use std::collections::BTreeMap;

        let cfg = FastCdcConfig {
            min_size: 256,
            avg_size: 1024,
            max_size: 4096,
            normalization_level: 1,
        };
        let mut data = Vec::with_capacity(16 * 1024);
        let mut s = seed ^ 0x55aa_55aa_1234_5678;
        while data.len() < 16 * 1024 {
            s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = s;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z ^= z >> 31;
            data.extend_from_slice(&z.to_le_bytes());
        }
        let pos = (data.len() * insert_offset_pct) / 100;
        let mut edited = Vec::with_capacity(data.len() + 64);
        edited.extend_from_slice(&data[..pos]);
        edited.extend_from_slice(&[0x33u8; 64]);
        edited.extend_from_slice(&data[pos..]);

        let m1 = CdcChunkManifest {
            file_id: "m1".into(),
            total_size: data.len() as u64,
            file_md5_hex: md5_hex(&data),
            file_sha256_hex: sha256_hex(&data),
            config: cfg,
            chunks: fastcdc_chunk_bytes(&data, &cfg).unwrap(),
        };
        let m2 = CdcChunkManifest {
            file_id: "m2".into(),
            total_size: edited.len() as u64,
            file_md5_hex: md5_hex(&edited),
            file_sha256_hex: sha256_hex(&edited),
            config: cfg,
            chunks: fastcdc_chunk_bytes(&edited, &cfg).unwrap(),
        };
        let paths = BTreeMap::new();
        let c_ab = analyze_fastcdc_near_duplicates(&[m1.clone(), m2.clone()], &paths, 3_000);
        let c_ba = analyze_fastcdc_near_duplicates(&[m2, m1], &paths, 3_000);
        prop_assert_eq!(&c_ab, &c_ba);
        for c in &c_ab {
            prop_assert!(c.jaccard_overlap_bps <= 10_000);
            prop_assert!(c.max_containment_bps <= 10_000);
            prop_assert!(c.reclaimable_delta_bytes < c.total_logical_bytes);
        }
    }

    #[test]
    fn prop_forensics_reclaim_csv_always_formula_injection_safe(
        raw_path in "[=+\\-@\\t\\r\\n ,\"a-zA-Z0-9()/:|'.]{0,36}",
        raw_reason in "[=+\\-@\\t\\r\\n ,\"a-zA-Z0-9()/:|'.]{0,36}",
    ) {
        use gdrive_desktop_core::{
            is_rendered_csv_cell_formula_safe, render_reclaim_plan_csv, sanitize_csv_formula_cell,
            ReclaimAction, ReclaimActionKind, ReclaimPlan,
        };

        prop_assert!(is_rendered_csv_cell_formula_safe(&sanitize_csv_formula_cell(
            &raw_path
        )));
        prop_assert!(is_rendered_csv_cell_formula_safe(&sanitize_csv_formula_cell(
            &raw_reason
        )));

        let plan = ReclaimPlan {
            total_reclaimable_bytes: 100,
            safe_auto_reclaim_bytes: 100,
            exact_duplicate_reclaimable_bytes: 100,
            orphan_conflict_reclaimable_bytes: 0,
            stale_reclaimable_bytes: 0,
            near_duplicate_delta_bytes: 0,
            action_count: 1,
            truncated: false,
            actions: vec![ReclaimAction {
                priority: 1,
                action: ReclaimActionKind::TrashDuplicate,
                file_id: "f1".into(),
                path: raw_path,
                size_bytes: 100,
                reclaimable_bytes: 100,
                safe_auto_reclaim: true,
                keep_file_id: Some("f0".into()),
                keep_path: Some("My Drive/keep.bin".into()),
                cluster_id: Some("dup_0001".into()),
                stale_days: None,
                reason: raw_reason,
                tags: vec!["exact_duplicate".into()],
            }],
        };
        let csv = render_reclaim_plan_csv(&plan);
        prop_assert!(csv.starts_with(
            "priority,action,safe_auto_reclaim,file_id,path,size_bytes,reclaimable_bytes,keep_file_id,keep_path,cluster_id,stale_days,tags,reason\n"
        ));
    }
}

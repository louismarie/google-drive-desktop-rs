use gdrive_desktop_core::{
    apply_workspace_extension, build_workspace_placeholder, compute_backoff_duration,
    confine_relative_path, conflict_copy_name, disambiguate_local_names, effective_capabilities,
    is_expired_page_token_error, is_retryable_status, is_safe_relative_posix_path,
    is_transient_editor_filename, md5_hex, parse_range_next_offset, percent_encode,
    plan_drive_sync, plan_resumable_upload, plan_sync_v3, render_workspace_stub,
    safe_walk_disk_entries, sanitize_filename, BrokenShortcutReason, ChangeListPage, CoalescedOp,
    CoalescerConfig, ConflictReason, DbItemRecord, DriveChange, DriveFile, DriveHttpClient,
    DriveHttpConfig, DriveItem, DriveTree, EventCoalescer, ExportFormat, FileCapabilities, FsEvent,
    FsEventKind, GDriveError, Md5Hasher, ResumableUploadSession, RootMode, SharedDrive,
    SharedDriveRole, ShortcutResolution, SimOp, SyncAction, SyncDb, SyncPlanConfig, SyncSimulator,
    SyncSnapshot, TreeConfig, WorkspaceKind, WorkspacePolicy, WorkspaceStub, DEFAULT_CHUNK_SIZE,
    MIME_GOOGLE_DOC, MIME_GOOGLE_DRAWING, MIME_GOOGLE_FORM, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES,
    MIME_OCTET_STREAM, MIME_SHORTCUT, MIN_CHUNK_GRANULARITY, MY_DRIVE_TOKEN_KEY,
};
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn test_md5_rfc1321_vectors() {
    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        md5_hex(b"message digest"),
        "f96b697d7cb7938d525a2f31aaf161d0"
    );
    assert_eq!(
        md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
        "c3fcd3d76192e4007dfb496cca67e13b"
    );
    assert_eq!(
        md5_hex(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
        "d174ab98d277d9f5a5611c2c9f419d9f"
    );
}

#[test]
fn test_sanitize_illegal_chars() {
    assert_eq!(sanitize_filename("Q1/Q2:Report*.pdf"), "Q1_Q2_Report_.pdf");
    assert_eq!(
        sanitize_filename("bad\0name\\test?.txt"),
        "bad_name_test_.txt"
    );
    assert_eq!(sanitize_filename("a<b>c|d\"e.md"), "a_b_c_d_e.md");
    assert_eq!(sanitize_filename("ctrl\x01\x1fname.bin"), "ctrl__name.bin");
}

#[test]
fn test_sanitize_windows_reserved_names_and_dots() {
    assert_eq!(sanitize_filename("CON"), "_CON");
    assert_eq!(sanitize_filename("con.txt"), "_con.txt");
    assert_eq!(sanitize_filename("NUL.pdf"), "_NUL.pdf");
    assert_eq!(sanitize_filename("COM1.log"), "_COM1.log");
    assert_eq!(sanitize_filename("LPT9"), "_LPT9");
    assert_eq!(sanitize_filename("."), "_");
    assert_eq!(sanitize_filename(".."), "__");
    assert_eq!(sanitize_filename(""), "_");
    assert_eq!(sanitize_filename("trailing. "), "trailing");
}

#[test]
fn test_duplicate_sibling_disambiguation_two_and_three() {
    let files = vec![
        DriveFile::regular("f3", "Report.pdf", "m3"),
        DriveFile::regular("f1", "Report.pdf", "m1"),
        DriveFile::regular("f2", "Report.pdf", "m2"),
    ];
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert!(mat.is_bijective());
    assert_eq!(mat.entries["f1"].local_path, "Report.pdf");
    assert_eq!(mat.entries["f2"].local_path, "Report (f2).pdf");
    assert_eq!(mat.entries["f3"].local_path, "Report (f3).pdf");
}

#[test]
fn test_duplicate_extensionless_and_dotfiles() {
    let files = vec![
        DriveFile::regular("id1", "Makefile", "a"),
        DriveFile::regular("id2", "Makefile", "b"),
        DriveFile::regular("id3", ".env", "c"),
        DriveFile::regular("id4", ".env", "d"),
    ];
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert!(mat.is_bijective());
    assert_eq!(mat.entries["id1"].local_path, "Makefile");
    assert_eq!(mat.entries["id2"].local_path, "Makefile (id2)");
    assert_eq!(mat.entries["id3"].local_path, ".env");
    assert_eq!(mat.entries["id4"].local_path, ".env (id4)");
}

#[test]
fn test_adversarial_collision_with_preexisting_disambiguated_name() {
    let files = vec![
        DriveFile::regular("f1", "Report.pdf", "a"),
        DriveFile::regular("f2", "Report.pdf", "b"),
        DriveFile::regular("f3", "Report (f2).pdf", "c"),
    ];
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert!(mat.is_bijective());
    assert_eq!(mat.entries.len(), 3);
    assert_eq!(mat.path_to_id.len(), 3);
    assert_eq!(mat.entries["f3"].local_path, "Report (f2).pdf");
    assert_eq!(mat.entries["f1"].local_path, "Report.pdf");
    assert_eq!(mat.entries["f2"].local_path, "Report (f2)_2.pdf");
}

#[test]
fn test_case_insensitive_disambiguation_mode() {
    let files = vec![
        DriveFile::regular("f1", "README.md", "a"),
        DriveFile::regular("f2", "readme.md", "b"),
    ];
    let cfg = TreeConfig {
        case_insensitive: true,
        ..TreeConfig::default()
    };
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&cfg)
        .unwrap();
    assert!(mat.is_bijective());
    let lower: BTreeSet<String> = mat
        .sorted_paths()
        .into_iter()
        .map(|p| p.to_ascii_lowercase())
        .collect();
    assert_eq!(lower.len(), 2);
}

#[test]
fn test_disambiguation_stability_across_input_permutations() {
    let f1 = DriveFile::regular("f1", "Notes.txt", "1");
    let f2 = DriveFile::regular("f2", "Notes.txt", "2");
    let f3 = DriveFile::regular("f3", "Notes.txt", "3");

    let m1 = DriveTree::from_files(&[f1.clone(), f2.clone(), f3.clone()], &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    let m2 = DriveTree::from_files(&[f3, f1, f2], &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert_eq!(m1, m2);
}

#[test]
fn test_workspace_stub_link_all_five_kinds() {
    let kinds = [
        ("d1", "Design", MIME_GOOGLE_DOC, "Design.gdoc", "document"),
        (
            "s1",
            "Budget",
            MIME_GOOGLE_SHEET,
            "Budget.gsheet",
            "spreadsheets",
        ),
        (
            "p1",
            "Roadmap",
            MIME_GOOGLE_SLIDES,
            "Roadmap.gslides",
            "presentation",
        ),
        (
            "r1",
            "Diagram",
            MIME_GOOGLE_DRAWING,
            "Diagram.gdraw",
            "drawings",
        ),
        ("f1", "Survey", MIME_GOOGLE_FORM, "Survey.gform", "forms"),
    ];
    for (id, name, mime, expected_name, url_part) in kinds {
        let ext_name = apply_workspace_extension(name, mime, &WorkspacePolicy::StubLink);
        assert_eq!(ext_name, expected_name);
        let ph = build_workspace_placeholder(id, mime, &WorkspacePolicy::StubLink)
            .unwrap()
            .unwrap();
        assert!(ph.export_mime_type.is_none());
        let stub_json = ph.stub_json.unwrap();
        let parsed: WorkspaceStub = serde_json::from_str(&stub_json).unwrap();
        assert_eq!(parsed.doc_id, id);
        assert!(parsed.url.contains(url_part));
        assert!(parsed.url.contains(id));
    }
}

#[test]
fn test_workspace_office_export_policy() {
    let policy = WorkspacePolicy::office_export();
    assert_eq!(
        apply_workspace_extension("Spec", MIME_GOOGLE_DOC, &policy),
        "Spec.docx"
    );
    assert_eq!(
        apply_workspace_extension("Spec.docx", MIME_GOOGLE_DOC, &policy),
        "Spec.docx"
    );
    assert_eq!(
        apply_workspace_extension("Model", MIME_GOOGLE_SHEET, &policy),
        "Model.xlsx"
    );
    assert_eq!(
        apply_workspace_extension("Deck", MIME_GOOGLE_SLIDES, &policy),
        "Deck.pptx"
    );
    let ph = build_workspace_placeholder("doc42", MIME_GOOGLE_DOC, &policy)
        .unwrap()
        .unwrap();
    assert_eq!(ph.extension, "docx");
    assert_eq!(
        ph.export_mime_type.as_deref(),
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document")
    );
    assert!(ph.stub_json.is_none());
}

#[test]
fn test_workspace_custom_partial_export_falls_back_to_stub() {
    let mut formats = BTreeMap::new();
    formats.insert(
        WorkspaceKind::Document,
        ExportFormat {
            extension: "pdf".into(),
            mime_type: "application/pdf".into(),
        },
    );
    let policy = WorkspacePolicy::Export { formats };
    let doc_ph = build_workspace_placeholder("d1", MIME_GOOGLE_DOC, &policy)
        .unwrap()
        .unwrap();
    assert_eq!(doc_ph.extension, "pdf");
    assert!(doc_ph.stub_json.is_none());

    let sheet_ph = build_workspace_placeholder("s1", MIME_GOOGLE_SHEET, &policy)
        .unwrap()
        .unwrap();
    assert_eq!(sheet_ph.extension, "gsheet");
    assert!(sheet_ph.stub_json.is_some());
}

#[test]
fn test_render_workspace_stub_is_valid_json() {
    let raw = render_workspace_stub("abc123", WorkspaceKind::Spreadsheet).unwrap();
    let parsed: WorkspaceStub = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed.doc_id, "abc123");
    assert_eq!(
        parsed.url,
        "https://docs.google.com/spreadsheets/d/abc123/edit"
    );
    assert_eq!(parsed.mime_type, MIME_GOOGLE_SHEET);
}

#[test]
fn test_shared_drives_isolation_and_same_names() {
    let sds = vec![
        SharedDrive::new("sd_eng", "Engineering"),
        SharedDrive::new("sd_fin", "Finance"),
    ];
    let files = vec![
        DriveFile::regular("my1", "Budget.pdf", "m1"),
        DriveFile::regular("eng1", "Budget.pdf", "m2")
            .with_drive("sd_eng")
            .with_parent("sd_eng"),
        DriveFile::regular("fin1", "Budget.pdf", "m3")
            .with_drive("sd_fin")
            .with_parent("sd_fin"),
    ];
    let mat = DriveTree::from_files(&files, &sds)
        .materialize(&TreeConfig::default())
        .unwrap();
    assert!(mat.is_bijective());
    assert_eq!(mat.entries["my1"].local_path, "My Drive/Budget.pdf");
    assert_eq!(
        mat.entries["eng1"].local_path,
        "Shared Drives/Engineering/Budget.pdf"
    );
    assert_eq!(
        mat.entries["fin1"].local_path,
        "Shared Drives/Finance/Budget.pdf"
    );
}

#[test]
fn test_duplicate_shared_drive_names_disambiguated() {
    let sds = vec![
        SharedDrive::new("sd_1", "Team"),
        SharedDrive::new("sd_2", "Team"),
    ];
    let files = vec![
        DriveFile::regular("f1", "Doc.txt", "a").with_drive("sd_1"),
        DriveFile::regular("f2", "Doc.txt", "b").with_drive("sd_2"),
    ];
    let mat = DriveTree::from_files(&files, &sds)
        .materialize(&TreeConfig::default())
        .unwrap();
    assert!(mat.is_bijective());
    assert_eq!(mat.entries["f1"].local_path, "Shared Drives/Team/Doc.txt");
    assert_eq!(
        mat.entries["f2"].local_path,
        "Shared Drives/Team (sd_2)/Doc.txt"
    );
}

#[test]
fn test_cross_drive_parent_link_isolated_as_orphan() {
    let sds = vec![SharedDrive::new("sd1", "Alpha")];
    let files = vec![
        DriveFile::folder("dir_my", "Personal"),
        DriveFile::regular("f_sd", "Report.pdf", "x")
            .with_drive("sd1")
            .with_parent("dir_my"),
    ];
    let mat = DriveTree::from_files(&files, &sds)
        .materialize(&TreeConfig::default())
        .unwrap();
    assert!(mat.is_bijective());
    assert!(mat.orphaned_ids.contains("f_sd"));
    assert_eq!(
        mat.entries["f_sd"].local_path,
        "Shared Drives/Alpha/Report.pdf"
    );
}

#[test]
fn test_shortcut_single_and_multihop_resolution() {
    let files = vec![
        DriveFile::folder("dir1", "Docs"),
        DriveFile::regular("target1", "Manual.pdf", "abc").with_parent("dir1"),
        DriveFile::shortcut(
            "sc1",
            "Manual Link",
            "target1",
            Some(MIME_OCTET_STREAM.into()),
        ),
        DriveFile::shortcut("sc2", "Chained Link", "sc1", Some(MIME_SHORTCUT.into())),
    ];
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert_eq!(
        mat.shortcuts.get("sc1"),
        Some(&ShortcutResolution::Resolved {
            target_id: "target1".into(),
            target_path: "Docs/Manual.pdf".into(),
            target_mime_type: MIME_OCTET_STREAM.into(),
            hops: 1,
        })
    );
    assert_eq!(
        mat.shortcuts.get("sc2"),
        Some(&ShortcutResolution::Resolved {
            target_id: "target1".into(),
            target_path: "Docs/Manual.pdf".into(),
            target_mime_type: MIME_OCTET_STREAM.into(),
            hops: 2,
        })
    );
}

#[test]
fn test_shortcut_self_loop_and_3_cycle_termination() {
    let files = vec![
        DriveFile::shortcut("self1", "SelfLoop", "self1", Some(MIME_SHORTCUT.into())),
        DriveFile::shortcut("a", "LinkA", "b", Some(MIME_SHORTCUT.into())),
        DriveFile::shortcut("b", "LinkB", "c", Some(MIME_SHORTCUT.into())),
        DriveFile::shortcut("c", "LinkC", "a", Some(MIME_SHORTCUT.into())),
    ];
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert_eq!(
        mat.shortcuts.get("self1"),
        Some(&ShortcutResolution::Cycle {
            chain: vec!["self1".into(), "self1".into()],
        })
    );
    assert_eq!(
        mat.shortcuts.get("a"),
        Some(&ShortcutResolution::Cycle {
            chain: vec!["a".into(), "b".into(), "c".into(), "a".into()],
        })
    );
}

#[test]
fn test_shortcut_broken_missing_and_trashed_targets() {
    let files = vec![
        DriveFile::regular("dead", "Old.pdf", "x").with_trashed(true),
        DriveFile::shortcut("sc_trashed", "ToTrashed", "dead", None),
        DriveFile::shortcut("sc_missing", "ToMissing", "nonexistent", None),
    ];
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert_eq!(
        mat.shortcuts.get("sc_trashed"),
        Some(&ShortcutResolution::Broken {
            target_id: "dead".into(),
            reason: BrokenShortcutReason::TargetTrashed,
        })
    );
    assert_eq!(
        mat.shortcuts.get("sc_missing"),
        Some(&ShortcutResolution::Broken {
            target_id: "nonexistent".into(),
            reason: BrokenShortcutReason::MissingTarget,
        })
    );
}

#[test]
fn test_parent_folder_cycle_and_trashed_ancestor() {
    let files = vec![
        DriveFile::folder("d_a", "FolderA").with_parent("d_b"),
        DriveFile::folder("d_b", "FolderB").with_parent("d_a"),
        DriveFile::regular("child_in_cycle", "Inside.txt", "m1").with_parent("d_b"),
        DriveFile::folder("d_trash", "DeletedDir").with_trashed(true),
        DriveFile::regular("child_trashed", "Hidden.txt", "m2").with_parent("d_trash"),
    ];
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert!(mat.is_bijective());
    assert_eq!(mat.parent_cycles, vec![vec!["d_a", "d_b", "d_a"]]);
    assert_eq!(mat.entries["d_a"].local_path, "FolderA");
    assert_eq!(mat.entries["d_b"].local_path, "FolderA/FolderB");
    assert_eq!(
        mat.entries["child_in_cycle"].local_path,
        "FolderA/FolderB/Inside.txt"
    );
    assert!(!mat.entries.contains_key("child_trashed"));
}

#[test]
fn test_changes_list_multipage_token_advancement_and_removal() {
    let mut tree = DriveTree::new();
    let page1 = ChangeListPage {
        start_page_token: Some("100".into()),
        next_page_token: Some("101".into()),
        new_start_page_token: None,
        changes: vec![
            DriveChange {
                file_id: "f1".into(),
                removed: false,
                drive_id: None,
                time: None,
                file: Some(DriveFile::regular("f1", "Alpha.txt", "m1")),
            },
            DriveChange {
                file_id: "f2".into(),
                removed: false,
                drive_id: None,
                time: None,
                file: Some(DriveFile::regular("f2", "Beta.txt", "m2")),
            },
        ],
    };
    let page2 = ChangeListPage {
        start_page_token: None,
        next_page_token: None,
        new_start_page_token: Some("105".into()),
        changes: vec![
            DriveChange {
                file_id: "f1".into(),
                removed: false,
                drive_id: None,
                time: None,
                file: Some(DriveFile::regular("f1", "Alpha_Renamed.txt", "m1_v2")),
            },
            DriveChange {
                file_id: "f2".into(),
                removed: true,
                drive_id: None,
                time: None,
                file: None,
            },
        ],
    };

    let summaries = tree.apply_change_pages(&[page1, page2]).unwrap();
    assert!(summaries[0].has_more_pages);
    assert_eq!(summaries[0].page_token.as_deref(), Some("101"));
    assert!(!summaries[1].has_more_pages);
    assert_eq!(summaries[1].page_token.as_deref(), Some("105"));
    assert_eq!(tree.page_token.as_deref(), Some("105"));
    assert!(!tree.files.contains_key("f2"));
    assert_eq!(tree.files["f1"].name, "Alpha_Renamed.txt");
    assert_eq!(tree.files["f1"].md5_checksum.as_deref(), Some("m1_v2"));
}

#[test]
fn test_changes_list_rejects_empty_file_id_and_empty_token() {
    let mut tree = DriveTree::new();
    let bad_tok = ChangeListPage {
        start_page_token: Some("".into()),
        ..ChangeListPage::default()
    };
    assert!(matches!(
        tree.apply_change_page(&bad_tok),
        Err(GDriveError::InvalidChangeToken)
    ));

    let bad_id = ChangeListPage {
        changes: vec![DriveChange {
            file_id: "   ".into(),
            removed: true,
            drive_id: None,
            time: None,
            file: None,
        }],
        ..ChangeListPage::default()
    };
    assert!(matches!(
        tree.apply_change_page(&bad_id),
        Err(GDriveError::InvalidFileId(_))
    ));
}

#[test]
fn test_resumable_upload_chunk_planner_exact_and_remainder() {
    let empty = plan_resumable_upload(0, DEFAULT_CHUNK_SIZE).unwrap();
    assert_eq!(empty.len(), 1);
    assert_eq!(empty[0].content_range, "bytes */0");
    assert!(empty[0].is_final);

    let total = 20 * 1024 * 1024; // 20 MiB
    let chunks = plan_resumable_upload(total, DEFAULT_CHUNK_SIZE).unwrap();
    assert_eq!(chunks.len(), 3);
    assert_eq!(chunks[0].length, 8 * 1024 * 1024);
    assert_eq!(chunks[1].length, 8 * 1024 * 1024);
    assert_eq!(chunks[2].length, 4 * 1024 * 1024);
    assert!(!chunks[0].is_final);
    assert!(!chunks[1].is_final);
    assert!(chunks[2].is_final);
    assert_eq!(
        chunks[2].content_range,
        format!("bytes {}-{}/{}", 16 * 1024 * 1024, total - 1, total)
    );
}

#[test]
fn test_resumable_upload_rejects_non_256k_chunk_size() {
    assert!(matches!(
        plan_resumable_upload(1024, 0),
        Err(GDriveError::InvalidChunkSize(0))
    ));
    assert!(matches!(
        plan_resumable_upload(1024, 100_000),
        Err(GDriveError::InvalidChunkSize(100_000))
    ));
    assert!(plan_resumable_upload(1024, MIN_CHUNK_GRANULARITY).is_ok());
}

#[test]
fn test_three_way_remote_trash_vs_local_edit_never_deletes() {
    let base = vec![
        DriveFile::regular("f1", "Spec.md", "v1"),
        DriveFile::regular("f2", "Clean.md", "c1"),
    ];
    let local = vec![
        DriveFile::regular("f1", "Spec.md", "v2_local"),
        DriveFile::regular("f2", "Clean.md", "c1"),
    ];
    let remote = vec![
        DriveFile::regular("f1", "Spec.md", "v1").with_trashed(true),
        DriveFile::regular("f2", "Clean.md", "c1").with_trashed(true),
    ];
    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: base,
        local,
        remote,
        ..SyncSnapshot::default()
    })
    .unwrap();

    assert_eq!(
        plan.actions,
        vec![
            SyncAction::PreserveConflictCopy {
                file_id: "f1".into(),
                original_name: "Spec.md".into(),
                conflict_copy_name: "Spec (conflict copy f1).md".into(),
                reason: ConflictReason::RemoteTrashedVsLocalEdit,
            },
            SyncAction::TrashLocal {
                file_id: "f2".into(),
                local_path: "Clean.md".into(),
                name: "Clean.md".into(),
            },
        ]
    );
}

#[test]
fn test_three_way_local_trash_vs_remote_edit_preserves_remote() {
    let base = vec![DriveFile::regular("f1", "Plan.txt", "v1")];
    let local = vec![DriveFile::regular("f1", "Plan.txt", "v1").with_trashed(true)];
    let remote = vec![DriveFile::regular("f1", "Plan.txt", "v2_remote")];

    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: base,
        local,
        remote,
        ..SyncSnapshot::default()
    })
    .unwrap();

    assert!(matches!(
        &plan.actions[0],
        SyncAction::PreserveConflictCopy {
            reason: ConflictReason::LocalTrashedVsRemoteEdit,
            ..
        }
    ));
    assert!(matches!(&plan.actions[1], SyncAction::Download { file_id, .. } if file_id == "f1"));
}

#[test]
fn test_three_way_edit_edit_conflict_preserves_both() {
    let base = vec![DriveFile::regular("f1", "Notes.md", "v1")];
    let local = vec![DriveFile::regular("f1", "Notes.md", "v2_local")];
    let remote = vec![DriveFile::regular("f1", "Notes.md", "v2_remote")];

    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: base,
        local,
        remote,
        ..SyncSnapshot::default()
    })
    .unwrap();

    assert_eq!(plan.actions.len(), 2);
    assert_eq!(
        plan.actions[0],
        SyncAction::PreserveConflictCopy {
            file_id: "f1".into(),
            original_name: "Notes.md".into(),
            conflict_copy_name: "Notes (conflict copy f1).md".into(),
            reason: ConflictReason::EditEdit,
        }
    );
    assert_eq!(
        plan.actions[1],
        SyncAction::UpdateLocal {
            file_id: "f1".into(),
            local_path: "Notes.md".into(),
            remote_name: "Notes.md".into(),
            workspace: None,
        }
    );
}

#[test]
fn test_three_way_rename_and_move_tracked_by_file_id() {
    let dir_a = DriveFile::folder("dirA", "Archive");
    let dir_b = DriveFile::folder("dirB", "Active");
    let base = vec![
        dir_a.clone(),
        dir_b.clone(),
        DriveFile::regular("f_rem_ren", "Old.txt", "h1").with_parent("dirA"),
        DriveFile::regular("f_loc_ren", "Draft.txt", "h2").with_parent("dirA"),
        DriveFile::regular("f_rem_mov", "MoveMe.txt", "h3").with_parent("dirA"),
        DriveFile::regular("f_loc_mov", "PushMe.txt", "h4").with_parent("dirA"),
    ];
    let local = vec![
        dir_a.clone(),
        dir_b.clone(),
        DriveFile::regular("f_rem_ren", "Old.txt", "h1").with_parent("dirA"),
        DriveFile::regular("f_loc_ren", "Final.txt", "h2").with_parent("dirA"),
        DriveFile::regular("f_rem_mov", "MoveMe.txt", "h3").with_parent("dirA"),
        DriveFile::regular("f_loc_mov", "PushMe.txt", "h4").with_parent("dirB"),
    ];
    let remote = vec![
        dir_a,
        dir_b,
        DriveFile::regular("f_rem_ren", "RenamedRemote.txt", "h1").with_parent("dirA"),
        DriveFile::regular("f_loc_ren", "Draft.txt", "h2").with_parent("dirA"),
        DriveFile::regular("f_rem_mov", "MoveMe.txt", "h3").with_parent("dirB"),
        DriveFile::regular("f_loc_mov", "PushMe.txt", "h4").with_parent("dirA"),
    ];

    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: base,
        local,
        remote,
        ..SyncSnapshot::default()
    })
    .unwrap();

    assert!(plan.actions.contains(&SyncAction::MoveRemote {
        file_id: "f_loc_mov".into(),
        from_parent: Some("dirA".into()),
        to_parent: Some("dirB".into()),
        from_drive: None,
        to_drive: None,
    }));
    assert!(plan.actions.contains(&SyncAction::RenameRemote {
        file_id: "f_loc_ren".into(),
        from_name: "Draft.txt".into(),
        to_name: "Final.txt".into(),
    }));
    assert!(plan.actions.contains(&SyncAction::MoveLocal {
        file_id: "f_rem_mov".into(),
        from_parent: Some("dirA".into()),
        to_parent: Some("dirB".into()),
        from_drive: None,
        to_drive: None,
        local_path: "Active/MoveMe.txt".into(),
    }));
    assert!(plan.actions.contains(&SyncAction::RenameLocal {
        file_id: "f_rem_ren".into(),
        from_name: "Old.txt".into(),
        to_name: "RenamedRemote.txt".into(),
        local_path: "Archive/RenamedRemote.txt".into(),
    }));
}

#[test]
fn test_three_way_cross_shared_drive_move() {
    let sds = vec![
        SharedDrive::new("sd1", "Alpha"),
        SharedDrive::new("sd2", "Beta"),
    ];
    let base = vec![DriveFile::regular("f1", "Asset.bin", "h1").with_drive("sd1")];
    let local = base.clone();
    let remote = vec![DriveFile::regular("f1", "Asset.bin", "h1").with_drive("sd2")];

    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: base,
        local,
        remote,
        shared_drives: sds,
        ..SyncSnapshot::default()
    })
    .unwrap();

    assert_eq!(
        plan.actions,
        vec![SyncAction::MoveLocal {
            file_id: "f1".into(),
            from_parent: None,
            to_parent: None,
            from_drive: Some("sd1".into()),
            to_drive: Some("sd2".into()),
            local_path: "Shared Drives/Beta/Asset.bin".into(),
        }]
    );
}

#[test]
fn test_three_way_upload_and_download_new_items_with_workspace_and_shortcut() {
    let local = vec![DriveFile::regular("loc1", "Upload.bin", "u1").with_size(1_048_576)];
    let remote = vec![
        DriveFile::regular("doc1", "Specs", "w1").with_mime_type(MIME_GOOGLE_DOC),
        DriveFile::shortcut("sc1", "SpecsLink", "doc1", Some(MIME_GOOGLE_DOC.into())),
    ];
    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: vec![],
        local,
        remote,
        ..SyncSnapshot::default()
    })
    .unwrap();

    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::Download {
            file_id,
            local_path,
            workspace: Some(_),
            ..
        } if file_id == "doc1" && local_path == "Specs.gdoc"
    )));
    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::Upload { file_id, chunks, .. } if file_id == "loc1" && chunks.len() == 1
    )));
    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::ResolveShortcut {
            file_id,
            resolution: ShortcutResolution::Resolved { target_id, .. },
            ..
        } if file_id == "sc1" && target_id == "doc1"
    )));
}

#[test]
fn test_three_way_remote_permanent_removal_protects_local_edit() {
    let base = vec![
        DriveFile::regular("f1", "Edited.txt", "v1"),
        DriveFile::regular("f2", "Untouched.txt", "v1"),
    ];
    let local = vec![
        DriveFile::regular("f1", "Edited.txt", "v2_local"),
        DriveFile::regular("f2", "Untouched.txt", "v1"),
    ];
    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: base,
        local,
        remote: vec![],
        ..SyncSnapshot::default()
    })
    .unwrap();

    assert_eq!(plan.actions.len(), 2);
    assert!(matches!(
        &plan.actions[0],
        SyncAction::PreserveConflictCopy {
            file_id,
            reason: ConflictReason::RemoteTrashedVsLocalEdit,
            ..
        } if file_id == "f1"
    ));
    assert!(matches!(
        &plan.actions[1],
        SyncAction::TrashLocal { file_id, .. } if file_id == "f2"
    ));
}

#[test]
fn test_legacy_v01_api_compatibility() {
    let items = vec![
        DriveItem {
            id: "f1".into(),
            name: "Report.pdf".into(),
            md5: "aaa".into(),
            trashed: false,
        },
        DriveItem {
            id: "f2".into(),
            name: "Report.pdf".into(),
            md5: "bbb".into(),
            trashed: false,
        },
    ];
    assert_eq!(
        disambiguate_local_names(&items),
        vec!["Report.pdf", "Report (f2).pdf"]
    );

    let b = vec![DriveItem {
        id: "f1".into(),
        name: "Spec.md".into(),
        md5: "v1".into(),
        trashed: false,
    }];
    let l = vec![DriveItem {
        id: "f1".into(),
        name: "Spec.md".into(),
        md5: "v2_local".into(),
        trashed: false,
    }];
    let r = vec![DriveItem {
        id: "f1".into(),
        name: "Spec.md".into(),
        md5: "v1".into(),
        trashed: true,
    }];
    assert_eq!(
        plan_drive_sync(&b, &l, &r),
        vec!["restore_or_conflict:Spec.md"]
    );
}

#[test]
fn test_conflict_copy_name_formatting() {
    assert_eq!(
        conflict_copy_name("Report.pdf", "f1"),
        "Report (conflict copy f1).pdf"
    );
    assert_eq!(
        conflict_copy_name("Makefile", "f2"),
        "Makefile (conflict copy f2)"
    );
    assert_eq!(
        conflict_copy_name("bad/name:1.txt", "id/9"),
        "bad_name_1 (conflict copy id_9).txt"
    );
}

#[test]
fn test_multiclient_crash_recovery_edit_edit_and_trash_race() {
    let mut sim =
        SyncSimulator::new(&["alice", "bob"], SyncPlanConfig::default()).with_page_size(2);

    // Seed initial file on server and sync both clients cleanly.
    sim.apply_op(&SimOp::RemoteUpsert {
        file: DriveFile::regular("f1", "Design.md", "v1").with_size(128),
    })
    .unwrap();
    sim.apply_op(&SimOp::RemoteUpsert {
        file: DriveFile::regular("f2", "Notes.md", "n1").with_size(64),
    })
    .unwrap();
    sim.sync_client("alice", None).unwrap();
    sim.sync_client("bob", None).unwrap();

    // Concurrent edits on f1 + trash-vs-edit race on f2.
    sim.apply_op(&SimOp::LocalEdit {
        client_id: "alice".into(),
        file_id: "f1".into(),
        new_md5: "v2_alice".into(),
        new_size: 200,
    })
    .unwrap();
    sim.apply_op(&SimOp::LocalTrash {
        client_id: "alice".into(),
        file_id: "f2".into(),
    })
    .unwrap();
    sim.apply_op(&SimOp::LocalEdit {
        client_id: "bob".into(),
        file_id: "f1".into(),
        new_md5: "v2_bob".into(),
        new_size: 210,
    })
    .unwrap();
    sim.apply_op(&SimOp::LocalEdit {
        client_id: "bob".into(),
        file_id: "f2".into(),
        new_md5: "n2_bob".into(),
        new_size: 90,
    })
    .unwrap();

    // Alice crashes after 1 action, then finishes; Bob crashes mid-conflict after 1 action!
    let r1 = sim.sync_client("alice", Some(1)).unwrap();
    assert!(r1.crashed);
    sim.sync_client("alice", None).unwrap();

    let r2 = sim.sync_client("bob", Some(1)).unwrap();
    assert!(r2.crashed);

    // Run clean recovery to convergence.
    let report = sim.run_to_convergence(12).unwrap();
    assert!(report.converged);
    assert!(report.all_paths_unique);
    assert!(report.zero_silent_data_loss);
    assert_eq!(report.total_crashes_recovered, 2);
    assert_eq!(
        report.client_materialized_paths["alice"],
        report.client_materialized_paths["bob"]
    );

    // Verify all 3 competing edits survived (v2_alice, v2_bob, n2_bob).
    let final_hashes: BTreeSet<String> = sim
        .server
        .files
        .values()
        .filter(|f| !f.trashed)
        .filter_map(|f| f.md5_checksum.clone())
        .collect();
    assert!(final_hashes.contains("v2_alice"));
    assert!(final_hashes.contains("v2_bob"));
    assert!(final_hashes.contains("n2_bob"));
}

#[test]
fn test_scale_5000_item_tree_materialization_bijective_and_deterministic() {
    let mut files = Vec::with_capacity(5000);
    let sds = vec![
        SharedDrive::new("sd_eng", "Engineering"),
        SharedDrive::new("sd_ops", "Operations"),
    ];
    for d in 0..50usize {
        let drive = match d % 3 {
            1 => Some("sd_eng"),
            2 => Some("sd_ops"),
            _ => None,
        };
        let mut folder = DriveFile::folder(format!("dir_{d:03}"), format!("Folder_{}", d % 10));
        if let Some(sd) = drive {
            folder.drive_id = Some(sd.into());
            folder.parents = vec![sd.into()];
        }
        files.push(folder);
    }
    for i in 0..4950usize {
        let dir_idx = i % 50;
        let drive = match dir_idx % 3 {
            1 => Some("sd_eng"),
            2 => Some("sd_ops"),
            _ => None,
        };
        let mut f = if i % 15 == 0 {
            DriveFile::regular(
                format!("f_{i:05}"),
                format!("Spec_{}", i % 20),
                format!("md5_{i}"),
            )
            .with_mime_type(MIME_GOOGLE_DOC)
        } else if i % 25 == 0 {
            DriveFile::shortcut(
                format!("f_{i:05}"),
                format!("Link_{}", i % 10),
                format!("f_{:05}", i.saturating_sub(1)),
                None,
            )
        } else {
            DriveFile::regular(
                format!("f_{i:05}"),
                format!("Report_{}.pdf", i % 15),
                format!("md5_{i}"),
            )
        };
        f.parents = vec![format!("dir_{dir_idx:03}")];
        if let Some(sd) = drive {
            f.drive_id = Some(sd.into());
        }
        files.push(f);
    }

    let cfg = TreeConfig {
        root_mode: RootMode::Auto,
        ..TreeConfig::default()
    };
    let tree = DriveTree::from_files(&files, &sds);
    let mat1 = tree.materialize(&cfg).unwrap();
    let mat2 = tree.materialize(&cfg).unwrap();
    assert_eq!(mat1.entries.len(), 5000);
    assert!(mat1.is_bijective());
    assert_eq!(mat1.path_to_id.len(), 5000);
    assert_eq!(mat1, mat2);
}

#[test]
fn test_drive_file_serde_accepts_v3_camel_case_and_snake_case() {
    let json = r#"{
        "fileId": "abc_1",
        "name": "Q4 Plan",
        "mimeType": "application/vnd.google-apps.document",
        "parents": ["dir_9"],
        "md5Checksum": "deadbeef",
        "size": 4096,
        "modifiedTime": "2026-01-10T12:00:00Z",
        "trashed": false,
        "driveId": "0AP_sd1"
    }"#;
    let parsed: DriveFile = serde_json::from_str(json).unwrap();
    assert_eq!(parsed.id, "abc_1");
    assert_eq!(parsed.mime_type, MIME_GOOGLE_DOC);
    assert_eq!(parsed.parents, vec!["dir_9"]);
    assert_eq!(parsed.md5_checksum.as_deref(), Some("deadbeef"));
    assert_eq!(parsed.drive_id.as_deref(), Some("0AP_sd1"));
}

#[test]
fn test_sync_plan_zero_actions_when_converged() {
    let files = vec![
        DriveFile::folder("d1", "Work"),
        DriveFile::regular("f1", "Spec.pdf", "h1").with_parent("d1"),
    ];
    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: files.clone(),
        local: files.clone(),
        remote: files,
        ..SyncSnapshot::default()
    })
    .unwrap();
    assert!(plan.actions.is_empty());
}

#[test]
fn test_root_mode_always_prefixed_without_shared_drives() {
    let files = vec![DriveFile::regular("f1", "Solo.txt", "m1")];
    let cfg = TreeConfig {
        root_mode: RootMode::AlwaysPrefixed,
        ..TreeConfig::default()
    };
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&cfg)
        .unwrap();
    assert_eq!(mat.entries["f1"].local_path, "My Drive/Solo.txt");
}

#[test]
fn test_folder_rename_propagates_to_descendant_materialized_paths() {
    let mut tree = DriveTree::from_files(
        &[
            DriveFile::folder("d1", "OldDir"),
            DriveFile::regular("f1", "Doc.pdf", "m1").with_parent("d1"),
        ],
        &[],
    );
    let m1 = tree.materialize(&TreeConfig::default()).unwrap();
    assert_eq!(m1.entries["f1"].local_path, "OldDir/Doc.pdf");

    tree.apply_change_page(&ChangeListPage {
        new_start_page_token: Some("2".into()),
        changes: vec![DriveChange {
            file_id: "d1".into(),
            removed: false,
            drive_id: None,
            time: None,
            file: Some(DriveFile::folder("d1", "NewDir")),
        }],
        ..ChangeListPage::default()
    })
    .unwrap();
    let m2 = tree.materialize(&TreeConfig::default()).unwrap();
    assert_eq!(m2.entries["f1"].local_path, "NewDir/Doc.pdf");
}

#[test]
fn test_streaming_md5_matches_oneshot_across_chunk_boundaries() {
    let payload: Vec<u8> = (0..150_000).map(|i| ((i * 73 + 11) % 256) as u8).collect();
    let expected = md5_hex(&payload);

    let mut hasher = Md5Hasher::new();
    let mut idx = 0usize;
    let step_sizes = [1usize, 3, 7, 13, 63, 64, 65, 128, 1024, 4093];
    let mut step_idx = 0usize;
    while idx < payload.len() {
        let step = step_sizes[step_idx % step_sizes.len()];
        let end = (idx + step).min(payload.len());
        hasher.update(&payload[idx..end]);
        idx = end;
        step_idx += 1;
    }
    assert_eq!(hasher.finalize_hex(), expected);
}

#[test]
fn test_sqlite_wal_tokens_items_and_atomic_rollback() {
    let tmp = tempfile::TempDir::new().unwrap();
    let db_path = tmp.path().join("sync.db");

    {
        let mut db = SyncDb::open(&db_path).unwrap();
        assert_eq!(db.journal_mode().unwrap().to_lowercase(), "wal");

        db.set_page_token(None, "101").unwrap();
        db.set_page_token(Some("sd_eng"), "502").unwrap();
        db.set_page_token(Some("sd_fin"), "703").unwrap();

        let item = DbItemRecord {
            file_id: "f_doc_1".into(),
            parent_id: Some("dir_1".into()),
            drive_id: Some("sd_eng".into()),
            remote_name: "Design".into(),
            local_rel_path: Some("Shared Drives/Engineering/Design.gdoc".into()),
            mime_type: MIME_GOOGLE_DOC.into(),
            md5_checksum: None,
            sha256_checksum: None,
            size: 0,
            mtime_ns: 1_700_000_000,
            modified_time: String::new(),
            version: None,
            trashed: false,
            shortcut_target_id: None,
            shortcut_target_mime: None,
            placeholder_mode: Some("stub".into()),
            capabilities: None,
            residency: gdrive_desktop_core::FileResidency::Cached,
            last_accessed_ns: 0,
            cached_bytes: 0,
            locally_dirty: false,
            app_properties: BTreeMap::new(),
            properties: BTreeMap::new(),
            label_info: None,
            extra_parents: Vec::new(),
            starred: false,
            shared_with_me: false,
            owners: Vec::new(),
            full_text: None,
        };
        let sc = DbItemRecord {
            file_id: "sc_1".into(),
            parent_id: None,
            drive_id: None,
            remote_name: "ShortcutToDesign".into(),
            local_rel_path: Some("My Drive/ShortcutToDesign".into()),
            mime_type: MIME_SHORTCUT.into(),
            md5_checksum: None,
            sha256_checksum: None,
            size: 0,
            mtime_ns: 1_700_000_001,
            modified_time: String::new(),
            version: None,
            trashed: false,
            shortcut_target_id: Some("f_doc_1".into()),
            shortcut_target_mime: Some(MIME_GOOGLE_DOC.into()),
            placeholder_mode: None,
            capabilities: None,
            residency: gdrive_desktop_core::FileResidency::Cached,
            last_accessed_ns: 0,
            cached_bytes: 0,
            locally_dirty: false,
            app_properties: BTreeMap::new(),
            properties: BTreeMap::new(),
            label_info: None,
            extra_parents: Vec::new(),
            starred: false,
            shared_with_me: false,
            owners: Vec::new(),
            full_text: None,
        };
        db.upsert_items_tx(&[item.clone(), sc.clone()]).unwrap();

        // Atomic transaction with an invalid empty fileId MUST roll back completely.
        let mut bad_tokens = BTreeMap::new();
        bad_tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), "999".to_string());
        let bad_item = DbItemRecord {
            file_id: "   ".into(),
            ..item.clone()
        };
        let err = db.commit_sync_state_tx(&[item, bad_item], &[], &bad_tokens);
        assert!(matches!(err, Err(GDriveError::InvalidFileId(_))));
    }

    // Reopen database from disk to verify WAL persistence + rollback preserved prior committed state.
    let db2 = SyncDb::open(&db_path).unwrap();
    assert_eq!(db2.get_page_token(None).unwrap().as_deref(), Some("101"));
    assert_eq!(
        db2.get_page_token(Some("sd_eng")).unwrap().as_deref(),
        Some("502")
    );
    assert_eq!(
        db2.get_page_token(Some("sd_fin")).unwrap().as_deref(),
        Some("703")
    );
    let items = db2.list_items().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].file_id, "f_doc_1");
    assert_eq!(items[0].placeholder_mode.as_deref(), Some("stub"));
    assert_eq!(items[1].shortcut_target_id.as_deref(), Some("f_doc_1"));
}

#[test]
fn test_sqlite_resumable_upload_session_survives_reopen() {
    let tmp = tempfile::TempDir::new().unwrap();
    let db_path = tmp.path().join("uploads.db");
    let session = ResumableUploadSession {
        session_uri: "http://127.0.0.1:9999/upload/session/sess_42".into(),
        file_id: None,
        local_path: "/tmp/client_a/video.mp4".into(),
        remote_name: "video.mp4".into(),
        parent_id: Some("dir_media".into()),
        drive_id: None,
        mime_type: MIME_OCTET_STREAM.into(),
        total_size: 1_048_576,
        uploaded_bytes: 262_144,
        md5_checksum: Some("abcdef0123456789".into()),
    };

    {
        let mut db = SyncDb::open(&db_path).unwrap();
        db.upsert_upload_session(&session).unwrap();
        assert!(db
            .update_upload_progress(&session.session_uri, 524_288)
            .unwrap());
    }

    let mut reopened = SyncDb::open(&db_path).unwrap();
    let loaded = reopened
        .find_upload_session_by_local_path("/tmp/client_a/video.mp4")
        .unwrap()
        .expect("session survives crash/reopen");
    assert_eq!(loaded.session_uri, session.session_uri);
    assert_eq!(loaded.uploaded_bytes, 524_288);
    assert_eq!(loaded.total_size, 1_048_576);
    assert!(reopened
        .delete_upload_session(&session.session_uri)
        .unwrap());
    assert!(reopened.list_upload_sessions().unwrap().is_empty());
}

#[test]
fn test_http_helpers_range_retry_backoff_and_config_validation() {
    assert_eq!(parse_range_next_offset(None).unwrap(), 0);
    assert_eq!(
        parse_range_next_offset(Some("bytes=0-262143")).unwrap(),
        262_144
    );
    assert_eq!(parse_range_next_offset(Some("bytes=0-0")).unwrap(), 1);
    assert!(parse_range_next_offset(Some("invalid-header")).is_err());

    assert!(is_retryable_status(
        403,
        r#"{"reason":"userRateLimitExceeded"}"#
    ));
    assert!(is_retryable_status(
        403,
        r#"{"reason":"rateLimitExceeded"}"#
    ));
    assert!(!is_retryable_status(
        403,
        r#"{"reason":"insufficientFilePermissions"}"#
    ));
    assert!(is_retryable_status(429, ""));
    assert!(is_retryable_status(500, ""));
    assert!(is_retryable_status(503, ""));
    assert!(!is_retryable_status(404, ""));

    assert_eq!(compute_backoff_duration(0, 50, 1000, None).as_millis(), 50);
    assert_eq!(compute_backoff_duration(1, 50, 1000, None).as_millis(), 100);
    assert_eq!(compute_backoff_duration(2, 50, 1000, None).as_millis(), 200);
    assert_eq!(
        compute_backoff_duration(10, 50, 1000, None).as_millis(),
        1000
    );
    assert_eq!(
        compute_backoff_duration(0, 50, 5000, Some(2)).as_millis(),
        2000
    );

    assert_eq!(
        percent_encode("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "application%2Fvnd.openxmlformats-officedocument.wordprocessingml.document"
    );

    let mut bad_cfg = DriveHttpConfig::with_base_url("http://127.0.0.1:8080");
    bad_cfg.chunk_size = 1000;
    assert!(matches!(
        DriveHttpClient::new(bad_cfg),
        Err(GDriveError::InvalidChunkSize(1000))
    ));
}

#[test]
fn test_watch_event_coalescer_atomic_editor_saves_and_ephemeral_cancel() {
    let cfg = CoalescerConfig {
        debounce_ms: 200,
        max_batch_wait_ms: 1000,
        db_file_name: Some(".gdrive-sync.db".to_string()),
    };
    let events = vec![
        // Vim / VSCode atomic save sequence: write swap & tmp, then rename tmp -> Report.md
        FsEvent {
            timestamp_ms: 10,
            rel_path: ".Report.md.swp".into(),
            kind: FsEventKind::Create,
        },
        FsEvent {
            timestamp_ms: 20,
            rel_path: "Report.md.tmp".into(),
            kind: FsEventKind::Create,
        },
        FsEvent {
            timestamp_ms: 30,
            rel_path: "Report.md.tmp".into(),
            kind: FsEventKind::Modify,
        },
        FsEvent {
            timestamp_ms: 40,
            rel_path: "Report.md".into(),
            kind: FsEventKind::Rename {
                from: "Report.md.tmp".into(),
                to: "Report.md".into(),
            },
        },
        // Internal DB WAL write must be completely ignored
        FsEvent {
            timestamp_ms: 45,
            rel_path: ".gdrive-sync.db-wal".into(),
            kind: FsEventKind::Modify,
        },
        // Ephemeral file created and deleted inside the same burst -> cancelled!
        FsEvent {
            timestamp_ms: 50,
            rel_path: "scratch.txt".into(),
            kind: FsEventKind::Create,
        },
        FsEvent {
            timestamp_ms: 80,
            rel_path: "scratch.txt".into(),
            kind: FsEventKind::Remove,
        },
    ];

    let batches = EventCoalescer::replay_events(cfg, &events);
    assert_eq!(batches.len(), 1);
    let b = &batches[0];
    assert_eq!(b.ops.len(), 1);
    assert_eq!(b.ops.get("Report.md"), Some(&CoalescedOp::Upsert));
    assert_eq!(b.transient_ignored, 4);
    assert_eq!(b.ephemeral_cancelled, 1);
}

#[test]
fn test_watch_coalescer_max_batch_wait_prevents_starvation() {
    let cfg = CoalescerConfig {
        debounce_ms: 200,
        max_batch_wait_ms: 500,
        db_file_name: None,
    };
    // Continuous writes every 100ms (always < 200ms debounce): max_batch_wait=500ms forces flush!
    let mut events = Vec::new();
    for step in 0..8u64 {
        events.push(FsEvent {
            timestamp_ms: step * 100,
            rel_path: "stream.log".into(),
            kind: FsEventKind::Modify,
        });
    }
    let batches = EventCoalescer::replay_events(cfg, &events);
    assert!(
        batches.len() >= 2,
        "continuous burst must split via max_batch_wait_ms, got {} batch(es)",
        batches.len()
    );
    assert!(batches
        .iter()
        .all(|b| b.ops.get("stream.log") == Some(&CoalescedOp::Upsert)));
}

#[test]
fn test_transient_editor_filename_patterns() {
    assert!(is_transient_editor_filename(".notes.md.swp"));
    assert!(is_transient_editor_filename("doc.txt~"));
    assert!(is_transient_editor_filename("4913"));
    assert!(is_transient_editor_filename(".#main.rs"));
    assert!(is_transient_editor_filename("#autosave.txt#"));
    assert!(is_transient_editor_filename("~$Budget.xlsx"));
    assert!(is_transient_editor_filename(".~lock.Spec.odt#"));
    assert!(is_transient_editor_filename("app.rs___jb_tmp___"));
    assert!(is_transient_editor_filename(".goutputstream-XYZ123"));
    assert!(is_transient_editor_filename("download.crdownload"));
    assert!(!is_transient_editor_filename("Report.pdf"));
    assert!(!is_transient_editor_filename(".gitignore"));
}

#[test]
fn test_shared_drive_role_capabilities_matrix() {
    let reader = SharedDriveRole::Reader.capabilities();
    assert!(!reader.can_edit && !reader.can_delete && !reader.can_trash && !reader.can_rename);
    assert!(!reader.can_add_children && !reader.can_move_item_within_drive);

    let commenter = SharedDriveRole::Commenter.capabilities();
    assert_eq!(commenter, FileCapabilities::read_only());

    let writer = SharedDriveRole::Writer.capabilities();
    assert!(writer.can_edit && writer.can_rename && writer.can_add_children);
    assert!(!writer.can_trash && !writer.can_delete && !writer.can_move_item_within_drive);

    let content_mgr = SharedDriveRole::FileOrganizer.capabilities();
    assert!(
        content_mgr.can_edit
            && content_mgr.can_rename
            && content_mgr.can_add_children
            && content_mgr.can_trash
            && content_mgr.can_move_item_within_drive
    );
    assert!(!content_mgr.can_delete);

    let organizer = SharedDriveRole::Organizer.capabilities();
    assert_eq!(organizer, FileCapabilities::full_access());
}

#[test]
fn test_plan_sync_v3_enforces_reader_and_writer_shared_drive_capabilities() {
    let sds = vec![
        SharedDrive::new("sd_ro", "Policies").with_role(SharedDriveRole::Reader),
        SharedDrive::new("sd_wr", "Contributions").with_role(SharedDriveRole::Writer),
    ];
    let f_ro_edit = DriveFile::regular("f_ro_edit", "Handbook.pdf", "h1")
        .with_drive("sd_ro")
        .with_parent("sd_ro");
    let f_ro_del = DriveFile::regular("f_ro_del", "Rules.pdf", "h2")
        .with_drive("sd_ro")
        .with_parent("sd_ro");
    let f_wr_trash = DriveFile::regular("f_wr_trash", "Draft.pdf", "h3")
        .with_drive("sd_wr")
        .with_parent("sd_wr");
    let f_wr_edit = DriveFile::regular("f_wr_edit", "Notes.txt", "h4")
        .with_drive("sd_wr")
        .with_parent("sd_wr");

    let baseline = vec![
        f_ro_edit.clone(),
        f_ro_del.clone(),
        f_wr_trash.clone(),
        f_wr_edit.clone(),
    ];
    let remote = baseline.clone();

    // Local user: edits read-only Handbook.pdf, deletes read-only Rules.pdf,
    // tries to delete writer Draft.pdf (canTrash=false!), edits writer Notes.txt (allowed!),
    // and creates a brand-new file inside read-only Policies (canAddChildren=false!).
    let mut local_ro_edited = f_ro_edit;
    local_ro_edited.md5_checksum = Some("h1_local_edit".into());
    let mut local_wr_edited = f_wr_edit;
    local_wr_edited.md5_checksum = Some("h4_writer_edit".into());
    let local_ro_new = DriveFile::regular("loc_new", "Unauthorized.txt", "h_new")
        .with_drive("sd_ro")
        .with_parent("sd_ro");

    let snapshot = SyncSnapshot {
        baseline,
        local: vec![local_ro_edited, local_wr_edited, local_ro_new],
        remote,
        shared_drives: sds,
        config: SyncPlanConfig::default(),
    };
    let plan = plan_sync_v3(&snapshot).unwrap();

    // 1. Reader edit -> PreserveConflictCopy(ReadOnlyLocalEdit) + AuditReadOnly + UpdateLocal (NO UpdateRemote!)
    assert!(!plan
        .actions
        .iter()
        .any(|a| matches!(a, SyncAction::UpdateRemote { file_id, .. } if file_id == "f_ro_edit")));
    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::PreserveConflictCopy {
            file_id,
            reason: ConflictReason::ReadOnlyLocalEdit,
            ..
        } if file_id == "f_ro_edit"
    )));
    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::UpdateLocal { file_id, .. } if file_id == "f_ro_edit"
    )));

    // 2. Reader delete & Writer delete -> AuditReadOnly + Download restore (NO TrashRemote!)
    assert!(!plan
        .actions
        .iter()
        .any(|a| matches!(a, SyncAction::TrashRemote { .. })));
    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::Download { file_id, .. } if file_id == "f_ro_del"
    )));
    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::Download { file_id, .. } if file_id == "f_wr_trash"
    )));

    // 3. Reader create -> PreserveConflictCopy(ReadOnlyLocalCreate) + AuditReadOnly (NO Upload!)
    assert!(!plan
        .actions
        .iter()
        .any(|a| matches!(a, SyncAction::Upload { file_id, .. } if file_id == "loc_new")));
    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::PreserveConflictCopy {
            file_id,
            reason: ConflictReason::ReadOnlyLocalCreate,
            ..
        } if file_id == "loc_new"
    )));

    // 4. Writer edit -> ALLOWED (UpdateRemote!)
    assert!(plan.actions.iter().any(|a| matches!(
        a,
        SyncAction::UpdateRemote { file_id, .. } if file_id == "f_wr_edit"
    )));
}

#[test]
fn test_effective_capabilities_file_override_beats_shared_drive_role() {
    let mut sds = BTreeMap::new();
    sds.insert(
        "sd1".to_string(),
        SharedDrive::new("sd1", "Docs").with_role(SharedDriveRole::Organizer),
    );
    let locked_file = DriveFile::regular("f1", "Locked.pdf", "h1")
        .with_drive("sd1")
        .with_capabilities(FileCapabilities::read_only());
    assert_eq!(
        effective_capabilities(&locked_file, &sds),
        FileCapabilities::read_only()
    );
}

#[test]
fn test_expired_page_token_error_classification() {
    assert!(is_expired_page_token_error(410, ""));
    assert!(is_expired_page_token_error(
        400,
        r#"{"error":{"code":400,"errors":[{"reason":"invalidPageToken"}]}}"#
    ));
    assert!(is_expired_page_token_error(
        400,
        r#"{"error":{"message":"Invalid Value for pageToken"}}"#
    ));
    assert!(!is_expired_page_token_error(
        403,
        "insufficientFilePermissions"
    ));
    assert!(!is_expired_page_token_error(404, "not found"));
    assert!(!is_retryable_status(410, "gone"));
    assert!(!is_retryable_status(400, "invalidPageToken"));
}

#[test]
fn test_security_path_confinement_rejects_traversal_reserved_and_symlinks() {
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path().join("sync_root");
    let outside = tmp.path().join("secret.txt");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&outside, b"TOP_SECRET").unwrap();

    for malicious in [
        "../../etc/passwd",
        "/etc/passwd",
        "foo/../bar",
        "sub\\win\\path",
        "bad\0name.txt",
        "CON",
        "sub/NUL.txt",
        "sub/COM1 .pdf",
        "trailing.",
        "trailing ",
        "",
    ] {
        assert!(
            !is_safe_relative_posix_path(malicious),
            "should reject {malicious:?}"
        );
        assert!(matches!(
            confine_relative_path(&root, malicious),
            Err(GDriveError::PathTraversal { .. })
        ));
    }

    assert!(confine_relative_path(&root, "My Drive/Reports/Q1.pdf").is_ok());

    #[cfg(unix)]
    {
        let link_path = root.join("escape_link");
        std::os::unix::fs::symlink(&outside, &link_path).unwrap();
        assert!(matches!(
            confine_relative_path(&root, "escape_link"),
            Err(GDriveError::PathTraversal { .. })
        ));
    }
}

#[test]
fn test_security_safe_walk_skips_symlinks_and_unix_fifos_without_hanging() {
    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path().join("walk_root");
    let outside = tmp.path().join("outside.txt");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&outside, b"outside-secret").unwrap();
    std::fs::write(root.join("Normal.txt"), b"safe-content").unwrap();

    #[cfg(unix)]
    {
        // Escaping file symlink + cyclic dir symlink!
        std::os::unix::fs::symlink(&outside, root.join("leak.txt")).unwrap();
        std::os::unix::fs::symlink(&root, root.join("dir_loop")).unwrap();

        // Create a real POSIX named pipe (FIFO) via `mkfifo` to prove scanner never hangs!
        let fifo_path = root.join("hang_pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status();
        if let Ok(st) = status {
            if st.success() {
                let scanned = safe_walk_disk_entries(&root, None, &[]).unwrap();
                assert!(scanned.files.contains("Normal.txt"));
                assert!(!scanned.files.contains("leak.txt"));
                assert!(!scanned.files.contains("hang_pipe"));
                assert!(scanned.skipped_special.contains("leak.txt"));
                assert!(scanned.skipped_special.contains("dir_loop"));
                assert!(scanned.skipped_special.contains("hang_pipe"));
                return;
            }
        }
    }

    let scanned = safe_walk_disk_entries(&root, None, &[]).unwrap();
    assert!(scanned.files.contains("Normal.txt"));
}

#[test]
fn test_security_sanitize_adversarial_traversal_dots_bidi_and_long_names() {
    assert_eq!(sanitize_filename("../../etc/passwd"), ".._.._etc_passwd");
    assert_eq!(sanitize_filename("..."), "_");
    assert_eq!(sanitize_filename("   "), "_");
    assert_eq!(sanitize_filename("CON .txt"), "_CON .txt");
    assert_eq!(sanitize_filename("safe\u{202E}gpj.exe"), "safe_gpj.exe");

    let huge = format!("{}.pdf", "a".repeat(350));
    let safe_huge = sanitize_filename(&huge);
    assert!(safe_huge.len() <= 200);
    assert!(safe_huge.ends_with(".pdf"));
    assert!(is_safe_relative_posix_path(&safe_huge));
}

#[test]
fn test_multiparent_fallback_and_four_node_folder_cycle() {
    let files = vec![
        DriveFile::folder("p_trashed", "TrashDir").with_trashed(true),
        DriveFile::folder("p_live", "LiveDir"),
        // Multi-parent file: first parent is trashed, second parent is live -> stays visible under LiveDir!
        DriveFile {
            parents: vec!["p_trashed".into(), "p_live".into()],
            ..DriveFile::regular("f_multi", "MultiParent.txt", "m1")
        },
        // 4-node circular folder graph: c1 -> c2 -> c3 -> c4 -> c1
        DriveFile::folder("c1", "Cycle1").with_parent("c2"),
        DriveFile::folder("c2", "Cycle2").with_parent("c3"),
        DriveFile::folder("c3", "Cycle3").with_parent("c4"),
        DriveFile::folder("c4", "Cycle4").with_parent("c1"),
    ];
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert!(mat.is_bijective());
    assert_eq!(mat.entries["f_multi"].local_path, "LiveDir/MultiParent.txt");
    assert_eq!(mat.parent_cycles.len(), 1);
    assert_eq!(mat.parent_cycles[0].len(), 5);
    for path in mat.sorted_paths() {
        assert!(is_safe_relative_posix_path(&path));
    }
}

#[test]
fn test_sqlite_wal_persists_shared_drive_roles_capabilities_and_audit_log() {
    let tmp = tempfile::TempDir::new().unwrap();
    let db_path = tmp.path().join("roles_audit.db");
    {
        let mut db = SyncDb::open(&db_path).unwrap();
        let sd = SharedDrive::new("sd_ro", "Legal").with_role(SharedDriveRole::Reader);
        let file = DriveFile::regular("f_legal", "NDA.pdf", "abc")
            .with_drive("sd_ro")
            .with_capabilities(FileCapabilities::read_only());
        let rec = DbItemRecord::from_drive_file(
            &file,
            Some("Shared Drives/Legal/NDA.pdf".into()),
            42,
            None,
        );
        let mut tokens = BTreeMap::new();
        tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), "10".to_string());
        db.commit_sync_state_tx(&[rec], &[sd], &tokens).unwrap();
        db.append_audit_event(
            "read_only_enforced",
            Some("f_legal"),
            Some("Shared Drives/Legal/NDA.pdf"),
            "preserved edit locally",
        )
        .unwrap();
    }

    let reopened = SyncDb::open(&db_path).unwrap();
    let sds = reopened.list_shared_drives().unwrap();
    assert_eq!(sds.len(), 1);
    assert_eq!(sds[0].role, Some(SharedDriveRole::Reader));
    assert_eq!(sds[0].capabilities, Some(FileCapabilities::read_only()));

    let item = reopened.get_item("f_legal").unwrap().unwrap();
    assert_eq!(item.capabilities, Some(FileCapabilities::read_only()));

    let audits = reopened.list_audit_events().unwrap();
    assert_eq!(audits.len(), 1);
    assert_eq!(audits[0].event_kind, "read_only_enforced");
    assert_eq!(audits[0].file_id.as_deref(), Some("f_legal"));
}

#[test]
fn test_sha256_rfc6234_standard_vectors_and_streaming() {
    use gdrive_desktop_core::{sha256_hex, Sha256Hasher};

    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );

    let msg = b"streaming sha256 chunked verification payload across 64-byte block boundaries 0123456789abcdef";
    let mut h = Sha256Hasher::new();
    for chunk in msg.chunks(7) {
        h.update(chunk);
    }
    assert_eq!(h.finalize_hex(), sha256_hex(msg));
}

#[test]
fn test_stream_files_lru_eviction_protects_pinned_and_dirty_deterministically() {
    use gdrive_desktop_core::{plan_lru_eviction, FileResidency};

    let make_rec = |id: &str, size: u64, res: FileResidency, ts: i64, dirty: bool| {
        let mut r = DbItemRecord::from_drive_file(
            &DriveFile::regular(id, format!("{id}.bin"), format!("md5_{id}")).with_size(size),
            Some(format!("{id}.bin")),
            ts,
            None,
        );
        r.residency = res;
        r.cached_bytes = if res == FileResidency::CloudStub {
            0
        } else {
            size
        };
        r.last_accessed_ns = ts;
        r.locally_dirty = dirty;
        r
    };

    let items = vec![
        make_rec("f_pin", 500, FileResidency::PinnedOffline, 1, false),
        make_rec("f_dirty", 500, FileResidency::Cached, 2, true),
        make_rec("f_old_a", 400, FileResidency::Cached, 10, false),
        make_rec("f_old_b", 400, FileResidency::Cached, 10, false),
        make_rec("f_new", 400, FileResidency::Cached, 50, false),
        make_rec("f_stub", 900, FileResidency::CloudStub, 0, false),
    ];

    // Under limit 1500: initial resident = 2200 -> evict f_old_a (400) -> 1800 -> evict f_old_b (400) -> 1400 <= 1500!
    let plan = plan_lru_eviction(&items, 1500);
    assert_eq!(plan.evicted_file_ids, vec!["f_old_a", "f_old_b"]);
    assert_eq!(plan.protected_pinned_ids, vec!["f_pin"]);
    assert_eq!(plan.protected_dirty_ids, vec!["f_dirty"]);
    assert_eq!(plan.bytes_freed, 800);
    assert!(plan.budget_satisfied);

    // Under zero-byte budget: ONLY clean cached files are evicted; pinned and dirty NEVER evicted!
    let zero_plan = plan_lru_eviction(&items, 0);
    assert_eq!(
        zero_plan.evicted_file_ids,
        vec!["f_old_a", "f_old_b", "f_new"]
    );
    assert_eq!(zero_plan.protected_bytes, 1000);
    assert_eq!(zero_plan.final_evictable_cached_bytes, 0);
    assert!(!zero_plan.budget_satisfied);
}

#[test]
fn test_workspace_full_export_matrix_stub_roundtrip_and_convert_hints() {
    use gdrive_desktop_core::{
        export_format_for_extension, is_supported_export_mime, parse_workspace_stub,
        render_workspace_stub_with_meta, resolve_upload_conversion, supported_export_formats,
        workspace_kind_from_stub_extension, WorkspaceKind,
    };

    assert!(supported_export_formats(WorkspaceKind::Document).len() >= 3);
    assert_eq!(
        export_format_for_extension(WorkspaceKind::Document, "md")
            .unwrap()
            .mime_type,
        "text/markdown"
    );
    assert_eq!(
        export_format_for_extension(WorkspaceKind::Spreadsheet, "ods")
            .unwrap()
            .mime_type,
        "application/vnd.oasis.opendocument.spreadsheet"
    );
    assert_eq!(
        export_format_for_extension(WorkspaceKind::Drawing, "png")
            .unwrap()
            .mime_type,
        "image/png"
    );
    assert!(is_supported_export_mime(
        WorkspaceKind::Presentation,
        "application/pdf"
    ));

    let stub_json = render_workspace_stub_with_meta(
        "doc_xyz",
        WorkspaceKind::Document,
        Some("dev@example.com".into()),
        Some("rk_1".into()),
    )
    .unwrap();
    let parsed = parse_workspace_stub(&stub_json).unwrap();
    assert_eq!(parsed.doc_id, "doc_xyz");
    assert_eq!(parsed.email.as_deref(), Some("dev@example.com"));
    assert_eq!(
        workspace_kind_from_stub_extension(".gsheet"),
        Some(WorkspaceKind::Spreadsheet)
    );

    let conv = resolve_upload_conversion("Budget.csv", true).unwrap();
    assert_eq!(conv.target_workspace_kind, WorkspaceKind::Spreadsheet);
    assert_eq!(conv.stripped_remote_name, "Budget");
    assert_eq!(conv.source_mime_type, "text/csv");
    assert!(resolve_upload_conversion("Budget.csv", false).is_none());
}

#[test]
fn test_workspace_stale_export_detection_on_version_and_modified_time_bump() {
    let mut base = DriveFile::regular("doc_1", "Plan", "")
        .with_mime_type(MIME_GOOGLE_DOC)
        .with_modified_time("2026-01-01T00:00:00Z")
        .with_version(1);
    base.md5_checksum = None;

    let mut remote_bumped = base.clone();
    remote_bumped.version = Some(2);

    let mut cfg = SyncPlanConfig::default();
    cfg.tree_config.workspace_policy = WorkspacePolicy::office_export();
    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: vec![base.clone()],
        local: vec![base],
        remote: vec![remote_bumped],
        shared_drives: vec![],
        config: cfg,
    })
    .unwrap();

    assert!(plan
        .actions
        .iter()
        .any(|a| matches!(a, SyncAction::UpdateLocal { file_id, workspace: Some(_), .. } if file_id == "doc_1")));
}

#[test]
fn test_token_store_0600_and_secret_redaction_and_transfer_pool() {
    use gdrive_desktop_core::{
        compute_backoff_duration_with_jitter, parse_content_range_header, redact_secrets,
        BoundedTransferPool, OAuthRefreshConfig, OAuthTokenSet, TokenBucket, TokenStore,
    };

    let tmp = tempfile::TempDir::new().unwrap();
    let store = TokenStore::for_account(tmp.path(), "alice@example.com").unwrap();
    let tokens = OAuthTokenSet::new("access_secret_123", Some("refresh_secret_456".into()), 9999);
    store.save(&tokens).unwrap();
    let loaded = store.load().unwrap();
    assert_eq!(loaded, tokens);

    #[cfg(unix)]
    assert_eq!(store.file_mode().unwrap(), 0o600);

    let dbg = format!("{tokens:?}");
    assert!(!dbg.contains("access_secret_123"));
    assert!(!dbg.contains("refresh_secret_456"));

    let rcfg = OAuthRefreshConfig {
        token_endpoint: "https://oauth2.googleapis.com/token".into(),
        client_id: "cid".into(),
        client_secret: Some("csec_789".into()),
        refresh_token: Some("refresh_secret_456".into()),
        token_store_path: None,
        account_id: None,
    };
    let rdbg = format!("{rcfg:?}");
    assert!(!rdbg.contains("csec_789"));
    assert!(!rdbg.contains("refresh_secret_456"));

    let clean = redact_secrets(
        "Authorization: Bearer access_secret_123 client_secret=csec_789",
        &["access_secret_123", "csec_789"],
    );
    assert!(!clean.contains("access_secret_123"));
    assert!(!clean.contains("csec_789"));

    assert_eq!(
        parse_content_range_header("bytes 1024-2047/4096").unwrap(),
        (1024, 2047, 4096)
    );
    assert!(parse_content_range_header("bytes 2048-1024/4096").is_err());

    let bucket = TokenBucket::with_burst(100_000, 1000);
    assert!(bucket.reserve(500).is_zero());
    assert!(!bucket.reserve(5000).is_zero());

    let d1 = compute_backoff_duration_with_jitter(3, 100, 5000, None, 42);
    let d2 = compute_backoff_duration_with_jitter(3, 100, 5000, None, 42);
    assert_eq!(d1, d2);
    assert!(d1.as_millis() >= 400 && d1.as_millis() <= 800);

    let pool = BoundedTransferPool::new(2);
    let tasks: Vec<(String, usize)> = (0..6).map(|i| (format!("k{i}"), i * 2)).collect();
    let report = pool.execute_keyed(tasks, |_k, v| v + 1);
    assert_eq!(report.total_tasks, 6);
    assert!(report.peak_concurrency <= 2);
    assert_eq!(report.results.get("k3"), Some(&7));
}

#[test]
fn test_sqlite_resumable_downloads_residency_and_audit_redaction() {
    use gdrive_desktop_core::{FileResidency, ResumableDownloadSession};

    let tmp = tempfile::TempDir::new().unwrap();
    let db_path = tmp.path().join("pass4_wal.db");
    {
        let mut db = SyncDb::open(&db_path).unwrap();
        db.set_account_id("alice@example.com").unwrap();
        db.upsert_download_session(&ResumableDownloadSession {
            file_id: "f_dl".into(),
            part_path: "/tmp/a.part".into(),
            dest_path: "/tmp/a.bin".into(),
            expected_size: 4096,
            downloaded_bytes: 1024,
            expected_version: Some(3),
            expected_md5: Some("abc".into()),
            expected_sha256: Some("def".into()),
        })
        .unwrap();

        let rec = DbItemRecord::from_drive_file(
            &DriveFile::regular("f_cache", "Video.mp4", "m1").with_size(2048),
            Some("Video.mp4".into()),
            100,
            None,
        );
        db.upsert_item(&rec).unwrap();
        db.update_item_residency("f_cache", FileResidency::PinnedOffline, 2048, 555, false)
            .unwrap();
        db.append_audit_event(
            "auth_err",
            None,
            None,
            "failed with Bearer ya29.super_secret_xyz",
        )
        .unwrap();
    }

    let db2 = SyncDb::open(&db_path).unwrap();
    assert_eq!(
        db2.get_account_id().unwrap().as_deref(),
        Some("alice@example.com")
    );
    let dl = db2.get_download_session("f_dl").unwrap().unwrap();
    assert_eq!(dl.downloaded_bytes, 1024);
    assert_eq!(dl.expected_version, Some(3));
    let item = db2.get_item("f_cache").unwrap().unwrap();
    assert_eq!(item.residency, FileResidency::PinnedOffline);
    assert_eq!(item.last_accessed_ns, 555);
    let audits = db2.list_audit_events().unwrap();
    assert!(!audits[0].detail.contains("ya29.super_secret_xyz"));
}

#[test]
fn test_quota_error_classification_never_retries_or_misclassifies_as_readonly() {
    use gdrive_desktop_core::{
        classify_quota_exceeded_error, is_permission_denied_error, is_quota_exceeded_error,
        is_retryable_status,
    };

    let storage_body = r#"{"error":{"code":403,"errors":[{"reason":"storageQuotaExceeded"}]}}"#;
    let team_body = r#"{"error":{"code":403,"errors":[{"reason":"teamDriveFileLimitExceeded"}]}}"#;
    let perm_body = r#"{"error":{"code":403,"errors":[{"reason":"insufficientFilePermissions"}]}}"#;
    let rate_body = r#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"}]}}"#;

    assert_eq!(
        classify_quota_exceeded_error(403, storage_body),
        Some("storageQuotaExceeded")
    );
    assert_eq!(
        classify_quota_exceeded_error(403, team_body),
        Some("teamDriveFileLimitExceeded")
    );
    assert_eq!(classify_quota_exceeded_error(403, perm_body), None);
    assert_eq!(classify_quota_exceeded_error(403, rate_body), None);

    assert!(!is_retryable_status(403, storage_body));
    assert!(!is_retryable_status(403, team_body));

    let q_err = GDriveError::QuotaExceeded {
        drive_id: None,
        reason: "storageQuotaExceeded".into(),
        message: storage_body.into(),
    };
    assert!(is_quota_exceeded_error(&q_err));
    assert!(!is_permission_denied_error(&q_err));

    let raw_http_q = GDriveError::Http {
        status: Some(403),
        message: storage_body.into(),
    };
    assert!(is_quota_exceeded_error(&raw_http_q));
    assert!(!is_permission_denied_error(&raw_http_q));

    let perm_err = GDriveError::Http {
        status: Some(403),
        message: perm_body.into(),
    };
    assert!(is_permission_denied_error(&perm_err));
    assert!(!is_quota_exceeded_error(&perm_err));
}

#[test]
fn test_drive_revision_and_storage_quota_serde_handles_string_and_integer_fields() {
    use gdrive_desktop_core::{AboutInfo, ConflictResolutionStrategy, DriveRevision};

    let about_json = r#"{
        "storageQuota": {
            "limit": "16106127360",
            "usage": "8053063680",
            "usageInDrive": 7000000000,
            "usageInDriveTrash": "1053063680"
        },
        "user": {
            "displayName": "Alice Dev",
            "emailAddress": "alice@example.com"
        }
    }"#;
    let about: AboutInfo = serde_json::from_str(about_json).unwrap();
    assert_eq!(about.storage_quota.limit, Some(16_106_127_360));
    assert_eq!(about.storage_quota.usage, 8_053_063_680);
    assert_eq!(about.storage_quota.usage_in_drive, 7_000_000_000);
    assert_eq!(about.storage_quota.usage_in_drive_trash, 1_053_063_680);
    assert_eq!(about.storage_quota.available_bytes(), Some(8_053_063_680));
    assert!(!about.storage_quota.is_exhausted());

    let rev_json = r#"{
        "id": "rev_42",
        "mimeType": "text/plain",
        "modifiedTime": "2026-05-01T12:00:00Z",
        "keepForever": true,
        "md5Checksum": "deadbeef",
        "size": "4096",
        "originalFilename": "Notes.txt"
    }"#;
    let rev: DriveRevision = serde_json::from_str(rev_json).unwrap();
    assert_eq!(rev.id, "rev_42");
    assert!(rev.keep_forever);
    assert_eq!(rev.size, 4096);
    assert_eq!(rev.original_filename.as_deref(), Some("Notes.txt"));

    assert_eq!(
        ConflictResolutionStrategy::parse_str("keep-local"),
        Some(ConflictResolutionStrategy::KeepLocal)
    );
    assert_eq!(
        ConflictResolutionStrategy::parse_str("keep_remote"),
        Some(ConflictResolutionStrategy::KeepRemote)
    );
    assert_eq!(
        ConflictResolutionStrategy::parse_str("keep-both"),
        Some(ConflictResolutionStrategy::KeepBoth)
    );
    assert_eq!(ConflictResolutionStrategy::parse_str("unknown"), None);
}

#[test]
fn test_sqlite_wal_conflicts_quota_pauses_and_integrity_check() {
    use gdrive_desktop_core::{ConflictRecord, StorageQuota};

    let tmp = tempfile::TempDir::new().unwrap();
    let db_path = tmp.path().join("pass5_state.db");
    {
        let mut db = SyncDb::open(&db_path).unwrap();
        assert_eq!(db.integrity_check().unwrap(), "ok");
        db.upsert_conflict(&ConflictRecord {
            conflict_id: "conflict:f1".into(),
            file_id: "f1".into(),
            conflict_copy_file_id: Some("f1_copy".into()),
            original_name: "Budget.xlsx".into(),
            local_rel_path: "Budget.xlsx".into(),
            conflict_copy_rel_path: "Budget (conflict copy f1).xlsx".into(),
            reason: "EditEdit".into(),
            local_md5: Some("aaa".into()),
            remote_md5: Some("bbb".into()),
            detected_at_ns: 1234,
            resolved: false,
            resolution_strategy: None,
            resolved_at_ns: None,
        })
        .unwrap();
        db.set_drive_quota_paused(None, "storageQuotaExceeded", "quota full")
            .unwrap();
        db.set_drive_quota_paused(Some("sd_eng"), "teamDriveFileLimitExceeded", "limit hit")
            .unwrap();
        db.set_cached_storage_quota(&StorageQuota {
            limit: Some(1024),
            usage: 1024,
            usage_in_drive: 1024,
            usage_in_drive_trash: 0,
        })
        .unwrap();
    }

    let mut reopened = SyncDb::open(&db_path).unwrap();
    assert_eq!(reopened.integrity_check().unwrap(), "ok");
    let by_path = reopened
        .resolve_conflict_by_id_or_path("Budget.xlsx")
        .unwrap()
        .unwrap();
    assert_eq!(by_path.conflict_id, "conflict:f1");
    assert!(!by_path.resolved);
    assert!(reopened
        .mark_conflict_resolved("conflict:f1", "keep-local")
        .unwrap());
    assert!(reopened.list_conflicts(false).unwrap().is_empty());
    assert_eq!(reopened.list_conflicts(true).unwrap().len(), 1);

    assert!(reopened.is_drive_quota_paused(None).unwrap());
    assert!(reopened.is_drive_quota_paused(Some("sd_eng")).unwrap());
    assert!(reopened.clear_drive_quota_paused(None).unwrap());
    assert!(!reopened.is_drive_quota_paused(None).unwrap());
    assert_eq!(reopened.list_quota_pauses().unwrap().len(), 1);
    let q = reopened.get_cached_storage_quota().unwrap().unwrap();
    assert!(q.is_exhausted());
}

#[test]
fn test_plan_sync_v3_downloads_previously_trashed_file_when_restored_remotely() {
    let base_trashed = DriveFile::regular("f_restored", "Archive.txt", "h1").with_trashed(true);
    let remote_live = DriveFile::regular("f_restored", "Archive.txt", "h1").with_trashed(false);

    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: vec![base_trashed],
        local: vec![],
        remote: vec![remote_live],
        shared_drives: vec![],
        config: SyncPlanConfig::default(),
    })
    .unwrap();

    assert!(plan
        .actions
        .iter()
        .any(|a| matches!(a, SyncAction::Download { file_id, .. } if file_id == "f_restored")));
    assert!(!plan
        .actions
        .iter()
        .any(|a| matches!(a, SyncAction::TrashRemote { .. })));
}

#[test]
fn test_doctor_repair_orphan_parts_shortcut_cycles_and_prometheus_metrics() {
    use gdrive_desktop_core::{
        collect_sync_status, render_prometheus_metrics, run_doctor, MetricsCounters,
        MetricsHttpServer, ResumableDownloadSession, StorageQuota,
    };

    let tmp = tempfile::TempDir::new().unwrap();
    let root = tmp.path().join("sync_root");
    std::fs::create_dir_all(&root).unwrap();
    let db_path = root.join(".gdrive-sync.db");
    let orphan_part = root.join(".Ghost.bin.gdrive.part");
    std::fs::write(&orphan_part, b"partial-bytes").unwrap();

    let mut db = SyncDb::open(&db_path).unwrap();
    db.set_account_id("ops@example.com").unwrap();
    db.set_cached_storage_quota(&StorageQuota {
        limit: Some(10_000),
        usage: 2_500,
        usage_in_drive: 2_000,
        usage_in_drive_trash: 500,
    })
    .unwrap();
    db.upsert_download_session(&ResumableDownloadSession {
        file_id: "stale_dl".into(),
        part_path: root
            .join(".missing.gdrive.part")
            .to_string_lossy()
            .to_string(),
        dest_path: root.join("missing.bin").to_string_lossy().to_string(),
        expected_size: 100,
        downloaded_bytes: 50,
        expected_version: Some(1),
        expected_md5: None,
        expected_sha256: None,
    })
    .unwrap();

    let items = vec![
        DbItemRecord::from_drive_file(
            &DriveFile::regular("dup_1", "Report.pdf", "m1").with_size(100),
            Some("Report.pdf".into()),
            10,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::regular("dup_2", "Report.pdf", "m2").with_size(200),
            Some("Report (dup_2).pdf".into()),
            11,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::shortcut("sc_a", "LoopA", "sc_b", None),
            Some("LoopA".into()),
            12,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::shortcut("sc_b", "LoopB", "sc_a", None),
            Some("LoopB".into()),
            13,
            None,
        ),
    ];
    db.upsert_items_tx(&items).unwrap();

    let audit = run_doctor(&root, Some(".gdrive-sync.db"), &mut db, false).unwrap();
    assert!(!audit.healthy);
    assert_eq!(audit.sqlite_integrity, "ok");
    assert_eq!(audit.orphan_part_files, vec![".Ghost.bin.gdrive.part"]);
    assert_eq!(audit.shortcut_cycles.len(), 2);
    assert_eq!(audit.duplicate_name_groups.len(), 1);
    assert!(audit.tree_bijective);

    let repaired = run_doctor(&root, Some(".gdrive-sync.db"), &mut db, true).unwrap();
    assert!(repaired.orphan_part_files.is_empty());
    assert_eq!(
        repaired.orphan_parts_repaired,
        vec![".Ghost.bin.gdrive.part"]
    );
    assert_eq!(repaired.stale_download_sessions_repaired, vec!["stale_dl"]);
    assert!(!orphan_part.exists());

    let status = collect_sync_status(&root, &db_path, &mut db, None).unwrap();
    assert_eq!(status.account_id.as_deref(), Some("ops@example.com"));
    assert_eq!(status.active_files, 4);

    let metrics = render_prometheus_metrics(
        &status,
        &MetricsCounters {
            sync_cycles_total: 7,
            uploads_total: 3,
            downloads_total: 4,
            retries_total: 1,
            token_refreshes_total: 1,
            quota_pauses_total: 0,
        },
    );
    assert!(metrics.contains("gdrive_desktop_items_total{state=\"active_files\"} 4"));
    assert!(metrics.contains("gdrive_desktop_quota_bytes{kind=\"limit\"} 10000"));
    assert!(metrics.contains("gdrive_desktop_sync_cycles_total 7"));

    let server = MetricsHttpServer::start("127.0.0.1:0", metrics.clone(), Some(1)).unwrap();
    let resp = ureq::get(&server.metrics_url()).call().unwrap();
    assert_eq!(resp.status(), 200);
    assert!(resp
        .header("Content-Type")
        .unwrap_or("")
        .contains("text/plain"));
    let body = resp.into_string().unwrap();
    assert_eq!(body, metrics);
    server.wait();
}

#[test]
fn vfs_disambiguation_workspace_immutability_and_cross_drive_shortcuts() {
    use gdrive_desktop_core::{
        CasStore, CrossDriveShortcutResolution, DriveVfs, SharedDriveRole, VfsConfig, VfsErrno,
        VfsNodeKind, VfsOpenFlags, MIME_FOLDER, MIME_GOOGLE_DOC, ROOT_INODE,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let cas = CasStore::open(&tmp.path().join("cas")).unwrap();
    let sds = vec![
        SharedDrive::new("sd_ro", "Compliance").with_role(SharedDriveRole::Reader),
        SharedDrive::new("sd_org", "Eng").with_role(SharedDriveRole::Organizer),
    ];
    let files = vec![
        DriveFile::regular("f1", "Report.pdf", "aaa").with_size(10),
        DriveFile::regular("f2", "Report.pdf", "bbb").with_size(20),
        DriveFile::regular("doc1", "Spec", "").with_mime_type(MIME_GOOGLE_DOC),
        DriveFile::regular("ro_f", "Rule.pdf", "ccc")
            .with_drive("sd_ro")
            .with_size(30),
        DriveFile::folder("org_d", "Src").with_drive("sd_org"),
        DriveFile::shortcut("sc_ro", "RuleLink", "ro_f", None),
        DriveFile::shortcut("sc_dir", "SrcLink", "org_d", Some(MIME_FOLDER.into())),
    ];
    let tree = DriveTree::from_files(&files, &sds);
    let mut vfs = DriveVfs::new(tree, VfsConfig::default(), cas).unwrap();

    let my_ino = vfs.resolve_path("My Drive").unwrap();
    let r1 = vfs.lookup(my_ino, "Report.pdf").unwrap();
    let r2 = vfs.lookup(my_ino, "Report (f2).pdf").unwrap();
    assert_eq!(r1.file_id.as_deref(), Some("f1"));
    assert_eq!(r2.file_id.as_deref(), Some("f2"));

    // Workspace stub immutability.
    let ws = vfs.lookup(my_ino, "Spec.gdoc").unwrap();
    assert_eq!(ws.kind, VfsNodeKind::WorkspaceStub);
    assert_eq!(
        vfs.open(ws.ino, VfsOpenFlags::read_write())
            .err()
            .map(|e| e.errno),
        Some(VfsErrno::Eacces)
    );
    assert_eq!(
        vfs.write(ws.ino, 0, b"nope").err().map(|e| e.errno),
        Some(VfsErrno::Eacces)
    );
    let stub_bytes = vfs.read(ws.ino, 0, 1024).unwrap();
    assert!(String::from_utf8(stub_bytes).unwrap().contains("doc1"));

    // Cross-drive shortcut capability inheritance.
    let res = vfs
        .tree()
        .resolve_cross_drive_shortcut("sc_ro", vfs.materialized());
    assert!(matches!(
        res,
        CrossDriveShortcutResolution::Resolved(ref i)
            if i.is_cross_drive && !i.target_capabilities.can_edit && i.shortcut_capabilities.can_trash
    ));
    let sc_ro_ino = vfs.resolve_path("My Drive/RuleLink").unwrap();
    assert_eq!(
        vfs.write(sc_ro_ino, 0, b"x").err().map(|e| e.errno),
        Some(VfsErrno::Eacces)
    );
    // Unlinking shortcut in My Drive succeeds without trashing target!
    vfs.unlink(my_ino, "RuleLink").unwrap();
    assert!(!vfs.tree().files.get("ro_f").unwrap().trashed);

    // Cross-drive folder shortcut allows creating a file inside Organizer Shared Drive!
    let sc_dir_ino = vfs.resolve_path("My Drive/SrcLink").unwrap();
    let created = vfs.create(sc_dir_ino, "lib.rs", None).unwrap();
    assert_eq!(created.drive_id.as_deref(), Some("sd_org"));
    let _ = ROOT_INODE;
}

#[test]
fn cas_dedup_cow_isolation_and_refcounted_gc_with_pinned_and_dirty() {
    use gdrive_desktop_core::{CasStore, FileResidency, GDriveError};
    use std::fs;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let cas_dir = tmp.path().join("cas");
    let mut cas = CasStore::open(&cas_dir).unwrap();

    let payload = b"shared-deduplicated-block-payload-2026";
    let a = cas
        .put_and_attach("fa", payload, FileResidency::Cached, 10)
        .unwrap();
    let b = cas
        .put_and_attach("fb", payload, FileResidency::PinnedOffline, 20)
        .unwrap();
    assert!(b.deduplicated);
    assert_eq!(a.key, b.key);
    assert_eq!(cas.stats().unique_blobs, 1);
    assert_eq!(cas.blob_meta(&a.key).unwrap().ref_count, 2);

    // COW edit on fa must not touch fb.
    cas.write_cow_at("fa", 0, b"COW!!!", 30).unwrap();
    assert_eq!(cas.read_bytes("fb", 31).unwrap().unwrap(), payload);
    assert!(cas
        .read_bytes("fa", 32)
        .unwrap()
        .unwrap()
        .starts_with(b"COW!!!"));

    // GC(0) protects dirty fa AND pinned fb!
    let gc1 = cas.gc(Some(0)).unwrap();
    assert!(gc1.evicted_file_ids.is_empty());
    assert_eq!(gc1.protected_pinned_ids, vec!["fb"]);
    assert_eq!(gc1.protected_dirty_ids, vec!["fa"]);

    // Commit fa -> now 2 physical blobs; GC(0) evicts clean fa but retains pinned fb!
    cas.commit_cow("fa", 40).unwrap();
    assert_eq!(cas.stats().unique_blobs, 2);
    let gc2 = cas.gc(Some(0)).unwrap();
    assert_eq!(gc2.evicted_file_ids, vec!["fa"]);
    assert_eq!(gc2.blobs_deleted, 1);
    assert_eq!(cas.stats().unique_blobs, 1);
    assert_eq!(cas.read_bytes("fb", 50).unwrap().unwrap(), payload);

    // Save index, reopen, verify integrity, then test corruption detection.
    cas.save_index().unwrap();
    let blob_path = cas.blob_path(&b.key);
    drop(cas);
    let reopened = CasStore::open(&cas_dir).unwrap();
    assert_eq!(reopened.verify_integrity().unwrap(), 1);
    fs::write(&blob_path, b"corrupted!").unwrap();
    assert!(matches!(
        reopened.verify_integrity(),
        Err(GDriveError::ChecksumMismatch { .. })
    ));
}

#[test]
fn drive_properties_labels_sqlite_persistence_and_comments_export() {
    use gdrive_desktop_core::{
        comments_sidecar_path, diff_properties, render_comments_json, render_comments_markdown,
        validate_drive_properties, CommentAuthor, CommentExportFormat, CommentExportOptions,
        DriveComment, DriveLabel, DriveLabelField, DriveLabelInfo, DriveReply, QuotedFileContent,
    };
    use tempfile::TempDir;

    let mut cur = BTreeMap::new();
    cur.insert("k1".into(), "v1".into());
    cur.insert("drop_me".into(), "old".into());
    let mut desired = BTreeMap::new();
    desired.insert("k1".into(), "v2".into());
    desired.insert("k2".into(), "new".into());
    validate_drive_properties(&cur, &desired).unwrap();

    let patch = diff_properties(&cur, &desired);
    assert_eq!(patch.get("k1"), Some(&Some("v2".into())));
    assert_eq!(patch.get("k2"), Some(&Some("new".into())));
    assert_eq!(patch.get("drop_me"), Some(&None));

    // Persist appProperties, properties, and labelInfo in SQLite WAL!
    let mut fields = BTreeMap::new();
    fields.insert(
        "level".into(),
        DriveLabelField {
            id: "level".into(),
            value_type: "selection".into(),
            values: vec!["INTERNAL".into()],
        },
    );
    let lbl_info = DriveLabelInfo {
        labels: vec![DriveLabel {
            id: "lbl_1".into(),
            revision_id: Some("1".into()),
            fields,
        }],
    };
    let file = DriveFile::regular("f_meta", "Ledger.csv", "abc")
        .with_app_properties(desired.clone())
        .with_property("owner_team", "core")
        .with_label_info(lbl_info.clone());

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("meta.db");
    {
        let mut db = SyncDb::open(&db_path).unwrap();
        db.upsert_item(&DbItemRecord::from_drive_file(
            &file,
            Some("Ledger.csv".into()),
            42,
            None,
        ))
        .unwrap();
    }
    let loaded = SyncDb::open(&db_path)
        .unwrap()
        .get_item("f_meta")
        .unwrap()
        .unwrap();
    assert_eq!(loaded.app_properties, desired);
    assert_eq!(
        loaded.properties.get("owner_team").map(String::as_str),
        Some("core")
    );
    assert_eq!(loaded.label_info, Some(lbl_info));

    // Comments export sidecar formatting.
    assert_eq!(
        comments_sidecar_path("Docs/Spec.docx", CommentExportFormat::Markdown),
        "Docs/Spec.comments.md"
    );
    assert_eq!(
        comments_sidecar_path("Docs/Spec.gdoc", CommentExportFormat::Json),
        "Docs/Spec.comments.json"
    );
    let comments = vec![DriveComment {
        id: "c1".into(),
        created_time: "2026-06-01T10:00:00Z".into(),
        modified_time: "2026-06-01T10:00:00Z".into(),
        author: CommentAuthor {
            display_name: "Alice".into(),
            email_address: None,
            me: false,
        },
        content: "Please double-check".into(),
        html_content: None,
        resolved: false,
        deleted: false,
        quoted_file_content: Some(QuotedFileContent {
            mime_type: "text/plain".into(),
            value: "formula".into(),
        }),
        anchor: None,
        replies: vec![],
    }];
    let md = render_comments_markdown(
        "Spec",
        "f_meta",
        &comments,
        &CommentExportOptions::default(),
    );
    let js = render_comments_json("f_meta", &comments, &CommentExportOptions::default()).unwrap();
    assert!(md.contains("[OPEN] c1"));
    assert!(md.contains("> formula"));
    assert!(js.contains("\"unresolved_count\": 1"));
    let _ = DriveReply::default();
}

#[test]
fn test_query_parser_and_sqlite_all_fields_and_operators() {
    use gdrive_desktop_core::{eval_query_on_record, parse_drive_query};

    let mut db = SyncDb::open_in_memory().unwrap();
    let files = [
        DriveFile::regular("f1", "Spec_2026_100%.pdf", "m1")
            .with_mime_type("application/pdf")
            .with_parents(vec!["p_eng".into(), "p_shared".into()])
            .with_modified_time("2026-04-01T10:00:00Z")
            .with_starred(true)
            .with_owners(vec!["alice@example.com".into()])
            .with_app_property("env", "prod")
            .with_property("dept", "eng")
            .with_full_text("Quantum safe ledger specification"),
        DriveFile::regular("f2", "Draft.txt", "m2")
            .with_mime_type("text/plain")
            .with_parent("p_eng")
            .with_modified_time("2026-01-15T08:00:00Z")
            .with_trashed(true)
            .with_shared_with_me(true)
            .with_owners(vec!["bob@example.com".into()])
            .with_app_property("env", "dev"),
    ];
    let recs: Vec<DbItemRecord> = files
        .iter()
        .map(|f| DbItemRecord::from_drive_file(f, Some(f.name.clone()), 0, None))
        .collect();
    db.upsert_items_tx(&recs).unwrap();

    let queries = [
        ("name = 'Spec_2026_100%.pdf'", vec!["f1"]),
        ("name contains '100%'", vec!["f1"]),
        ("fullText contains 'quantum safe'", vec!["f1"]),
        ("'p_shared' in parents", vec!["f1"]),
        ("'ALICE@EXAMPLE.COM' in owners", vec!["f1"]),
        (
            "appProperties has { key='env' and value='prod' }",
            vec!["f1"],
        ),
        ("properties has { key='dept' and value='eng' }", vec!["f1"]),
        ("starred = true and trashed = false", vec!["f1"]),
        ("sharedWithMe = true and trashed = true", vec!["f2"]),
        ("modifiedTime > '2026-02-01T00:00:00Z'", vec!["f1"]),
        (
            "not ('p_shared' in parents) and modifiedTime < '2026-02-01T00:00:00Z'",
            vec!["f2"],
        ),
    ];
    for (q, expected) in queries {
        let sql_ids: Vec<String> = db
            .search_query(q)
            .unwrap()
            .into_iter()
            .map(|r| r.file_id)
            .collect();
        let ast = parse_drive_query(q).unwrap();
        let mut ast_ids: Vec<String> = recs
            .iter()
            .filter(|r| eval_query_on_record(&ast, r))
            .map(|r| r.file_id.clone())
            .collect();
        ast_ids.sort();
        assert_eq!(sql_ids, expected, "query={q}");
        assert_eq!(sql_ids, ast_ids, "AST mismatch on query={q}");
    }
}

#[test]
fn test_query_sql_injection_safety_and_error_cases() {
    let mut db = SyncDb::open_in_memory().unwrap();
    let rec = DbItemRecord::from_drive_file(
        &DriveFile::regular("f1", "Normal.txt", "m1"),
        Some("Normal.txt".into()),
        0,
        None,
    );
    db.upsert_item(&rec).unwrap();

    // Parameterized SQLi string literals (with escaped quotes) MUST safely match 0 rows without mutating DB!
    assert!(db
        .search_query(r"name = 'x\'; DROP TABLE items; --'")
        .unwrap()
        .is_empty());
    assert!(db
        .search_query(r"name contains '\' OR 1=1 --'")
        .unwrap()
        .is_empty());
    // Unescaped SQLi breakout attempts MUST be rejected at parse time!
    assert!(matches!(
        db.search_query("name = 'x''; DROP TABLE items; --'"),
        Err(GDriveError::InvalidQuery(_))
    ));
    assert_eq!(db.list_items().unwrap().len(), 1);

    // Invalid syntax & type errors MUST return GDriveError::InvalidQuery.
    for bad in [
        "",
        "badField = 'x'",
        "trashed = 'false'",
        "name = false",
        "parents = 'd1'",
        "appProperties has { key='' }",
        "name = 'unclosed",
    ] {
        assert!(
            matches!(db.search_query(bad), Err(GDriveError::InvalidQuery(_))),
            "expected InvalidQuery for {bad:?}"
        );
    }
}

#[test]
fn test_mass_delete_circuit_breaker_exact_thresholds() {
    use gdrive_desktop_core::evaluate_mass_delete_breaker;

    let baseline: Vec<DriveFile> = (0..10)
        .map(|i| DriveFile::regular(format!("f{i}"), format!("F{i}.txt"), format!("h{i}")))
        .collect();
    let actions: Vec<SyncAction> = (0..3)
        .map(|i| SyncAction::TrashRemote {
            file_id: format!("f{i}"),
            name: format!("F{i}.txt"),
        })
        .collect();

    // 3/10 = 30%: limit 25% trips, limit 30% allows, override allows!
    let rep_trip = evaluate_mass_delete_breaker(&baseline, &actions, Some(25), false)
        .unwrap()
        .unwrap();
    assert!(rep_trip.tripped);
    assert_eq!(rep_trip.delete_percent_x100, 3000);
    assert_eq!(rep_trip.halted_file_ids, vec!["f0", "f1", "f2"]);

    let rep_edge = evaluate_mass_delete_breaker(&baseline, &actions, Some(30), false)
        .unwrap()
        .unwrap();
    assert!(!rep_edge.tripped);

    let rep_override = evaluate_mass_delete_breaker(&baseline, &actions, Some(25), true)
        .unwrap()
        .unwrap();
    assert!(!rep_override.tripped);
    assert!(rep_override.allowed_override);

    assert!(matches!(
        evaluate_mass_delete_breaker(&baseline, &actions, Some(101), false),
        Err(GDriveError::InvalidConfig(_))
    ));
}

#[test]
fn test_permission_grant_validation_matrix() {
    use gdrive_desktop_core::{PermissionGrantRequest, PermissionRole, PermissionType};

    let ok_user = PermissionGrantRequest {
        permission_type: PermissionType::User,
        role: PermissionRole::Writer,
        email_address: Some("dev@example.com".into()),
        domain: None,
        allow_file_discovery: None,
    };
    assert!(ok_user.validate().is_ok());

    let ok_anyone = PermissionGrantRequest {
        permission_type: PermissionType::Anyone,
        role: PermissionRole::Reader,
        email_address: None,
        domain: None,
        allow_file_discovery: Some(false),
    };
    assert!(ok_anyone.validate().is_ok());

    let bad_user = PermissionGrantRequest {
        permission_type: PermissionType::User,
        role: PermissionRole::Reader,
        email_address: Some("not-an-email".into()),
        domain: None,
        allow_file_discovery: None,
    };
    assert!(matches!(
        bad_user.validate(),
        Err(GDriveError::InvalidPermission(_))
    ));

    let bad_anyone_organizer = PermissionGrantRequest {
        permission_type: PermissionType::Anyone,
        role: PermissionRole::Organizer,
        email_address: None,
        domain: None,
        allow_file_discovery: None,
    };
    assert!(matches!(
        bad_anyone_organizer.validate(),
        Err(GDriveError::InvalidPermission(_))
    ));
}

#[test]
fn test_scrub_detects_bitrot_truncation_missing_and_protects_dirty() {
    use gdrive_desktop_core::{
        run_scrub, sha256_hex, FileResidency, ScrubDefectKind, ScrubOptions,
    };
    use std::fs;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("sync");
    fs::create_dir_all(&root).unwrap();
    let mut db = SyncDb::open(&root.join(".gdrive-sync.db")).unwrap();

    let clean_bytes = b"clean-payload-ok";
    let rot_bytes = b"bitrot-original-bytes";
    let dirty_bytes = b"unsynced-user-edits";

    fs::write(root.join("clean.bin"), clean_bytes).unwrap();
    fs::write(root.join("rot.bin"), b"bitrot-CORRUPTD-bytes").unwrap();
    fs::write(root.join("dirty.bin"), dirty_bytes).unwrap();

    let mut r_clean = DbItemRecord::from_drive_file(
        &DriveFile::regular("f_clean", "clean.bin", md5_hex(clean_bytes))
            .with_sha256(sha256_hex(clean_bytes))
            .with_size(clean_bytes.len() as u64),
        Some("clean.bin".into()),
        0,
        None,
    );
    r_clean.cached_bytes = clean_bytes.len() as u64;

    let mut r_rot = DbItemRecord::from_drive_file(
        &DriveFile::regular("f_rot", "rot.bin", md5_hex(rot_bytes))
            .with_sha256(sha256_hex(rot_bytes))
            .with_size(rot_bytes.len() as u64),
        Some("rot.bin".into()),
        0,
        None,
    );
    r_rot.cached_bytes = rot_bytes.len() as u64;

    let mut r_dirty = DbItemRecord::from_drive_file(
        &DriveFile::regular("f_dirty", "dirty.bin", md5_hex(b"old")).with_size(3),
        Some("dirty.bin".into()),
        0,
        None,
    );
    r_dirty.locally_dirty = true;
    r_dirty.cached_bytes = 3;

    db.upsert_items_tx(&[r_clean, r_rot, r_dirty]).unwrap();

    let report = run_scrub(
        &root,
        &mut db,
        None,
        &ScrubOptions {
            cas_dir: None,
            repair: true,
            rehydrate: false,
        },
    )
    .unwrap();
    assert!(!report.healthy);
    assert_eq!(report.files_scanned, 2);
    assert_eq!(report.files_verified_ok, 1);
    assert_eq!(report.dirty_skipped, 1);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].file_id, "f_rot");
    assert_eq!(report.findings[0].kind, ScrubDefectKind::Sha256Mismatch);
    assert_eq!(report.queued_rehydration_ids, vec!["f_rot"]);
    assert_eq!(
        db.get_item("f_rot").unwrap().unwrap().residency,
        FileResidency::CloudStub
    );
    // Dirty file MUST remain completely untouched!
    assert_eq!(fs::read(root.join("dirty.bin")).unwrap(), dirty_bytes);
}

#[test]
fn fastcdc_10mib_insert_4kib_exceeds_95pct_dedup_and_exact_hashes() {
    use gdrive_desktop_core::{
        fastcdc_chunk_reader, fastcdc_compare_chunks, md5_hex, sha256_hex, CasStore, FastCdcConfig,
    };
    use std::io::{BufReader, Cursor};
    use tempfile::TempDir;

    let ten_mib = 10 * 1024 * 1024usize;
    let mut orig = Vec::with_capacity(ten_mib);
    let mut s = 0xabcd_ef01_2345_6789u64;
    while orig.len() < ten_mib {
        s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        orig.extend_from_slice(&z.to_le_bytes());
    }

    let mut modified = Vec::with_capacity(ten_mib + 4096);
    modified.extend_from_slice(&orig[..3 * 1024 * 1024 + 55]);
    modified.extend_from_slice(&vec![0x7Du8; 4096]);
    modified.extend_from_slice(&orig[3 * 1024 * 1024 + 55..]);

    let tmp = TempDir::new().unwrap();
    let cas = CasStore::open(tmp.path()).unwrap();
    let mut cdc = cas.open_cdc_store(FastCdcConfig::default()).unwrap();

    let p1 = cdc.put_file("v1", &orig).unwrap();
    let p2 = cdc.put_file("v2", &modified).unwrap();
    assert!(p2.dedup_ratio_bps >= 9500);
    assert_eq!(p1.file_md5_hex, md5_hex(&orig));
    assert_eq!(p1.file_sha256_hex, sha256_hex(&orig));
    assert_eq!(p2.file_md5_hex, md5_hex(&modified));
    assert_eq!(p2.file_sha256_hex, sha256_hex(&modified));
    assert_eq!(cdc.reconstruct_file("v1").unwrap(), orig);
    assert_eq!(cdc.reconstruct_file("v2").unwrap(), modified);

    let delta = fastcdc_compare_chunks(
        &cdc.manifest("v1").unwrap().chunks,
        &cdc.manifest("v2").unwrap().chunks,
    );
    assert!(delta.chunk_reuse_bps >= 9500);
    assert!(delta.byte_reuse_bps >= 9500);

    // Streaming reader equivalence check.
    let mut reader = BufReader::with_capacity(4096, Cursor::new(&modified));
    let (stream_spans, len, m, h) =
        fastcdc_chunk_reader(&mut reader, &FastCdcConfig::default()).unwrap();
    assert_eq!(len, modified.len() as u64);
    assert_eq!(m, p2.file_md5_hex);
    assert_eq!(h, p2.file_sha256_hex);
    assert_eq!(stream_spans, cdc.manifest("v2").unwrap().chunks);
}

#[test]
fn unicode_nfc_nfd_collision_disambiguation_and_zero_pingpong() {
    use gdrive_desktop_core::{
        plan_sync_v3, to_nfc, to_nfd, unicode_canonical_eq, DriveFile, DriveTree, SyncPlanConfig,
        SyncSnapshot, TreeConfig,
    };

    assert!(unicode_canonical_eq("caf\u{00e9}.txt", "cafe\u{0301}.txt"));
    assert!(unicode_canonical_eq(
        "\u{d55c}\u{ae00}",
        "\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}"
    ));
    assert_eq!(to_nfc("e\u{0302}\u{0323}"), "\u{1ec7}");
    assert_eq!(to_nfc("e\u{0323}\u{0302}"), "\u{1ec7}");
    assert_eq!(to_nfd("e\u{0302}\u{0323}"), to_nfd("e\u{0323}\u{0302}"));

    let files = vec![
        DriveFile::regular("id_1", "cafe\u{0301}.txt", "h1"),
        DriveFile::regular("id_2", "caf\u{00e9}.txt", "h2"),
    ];
    let mat = DriveTree::from_files(&files, &[])
        .materialize(&TreeConfig::default())
        .unwrap();
    assert!(mat.is_bijective());
    assert_eq!(mat.unicode_collisions.len(), 1);
    assert_eq!(mat.entries["id_2"].local_path, "caf\u{00e9}.txt");
    assert_eq!(mat.entries["id_1"].local_path, "caf\u{00e9} (id_1).txt");

    // macOS NFD vs baseline NFC must NOT emit RenameRemote ping-pong!
    let plan = plan_sync_v3(&SyncSnapshot {
        baseline: vec![DriveFile::regular("id_2", "caf\u{00e9}.txt", "h2")],
        local: vec![DriveFile::regular("id_2", "cafe\u{0301}.txt", "h2")],
        remote: vec![DriveFile::regular("id_2", "caf\u{00e9}.txt", "h2")],
        shared_drives: Vec::new(),
        config: SyncPlanConfig::default(),
    })
    .unwrap();
    assert!(plan.actions.is_empty());
}

#[test]
fn multi_account_toml_isolation_and_status_all_unit() {
    use gdrive_desktop_core::{
        collect_all_accounts_status, parse_accounts_toml, render_accounts_toml,
        validate_multi_account_isolation, AccountConfig, AccountKind, MultiAccountConfig,
        OAuthTokenSet, OrchestratorConfig, StatusAllOptions, SyncDb, TokenStore,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 2,
            state_dir: Some(state_dir.clone()),
        },
        accounts: vec![
            AccountConfig::new(
                "work",
                AccountKind::Workspace,
                "https://www.googleapis.com",
                tmp.path().join("root_work"),
            ),
            AccountConfig::new(
                "personal",
                AccountKind::Personal,
                "https://www.googleapis.com",
                tmp.path().join("root_personal"),
            ),
        ],
    };

    let toml_text = render_accounts_toml(&cfg);
    let parsed = parse_accounts_toml(&toml_text).unwrap();
    assert_eq!(parsed, cfg);
    assert_eq!(validate_multi_account_isolation(&parsed).unwrap().len(), 2);

    // Seed isolated tokens & DBs and verify status --all.
    for acct in &parsed.accounts {
        let mut tok = OAuthTokenSet::new(format!("tok_{}", acct.id), None, 4_000_000_000);
        tok.account_id = Some(acct.id.clone());
        TokenStore::new(acct.resolved_token_path(Some(&state_dir)))
            .save(&tok)
            .unwrap();
        let db_path = acct.resolved_db_path(Some(&state_dir));
        std::fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        let mut db = SyncDb::open(&db_path).unwrap();
        db.set_account_id(&acct.id).unwrap();
    }

    let status = collect_all_accounts_status(&parsed, &StatusAllOptions::default()).unwrap();
    assert_eq!(status.total_accounts, 2);
    assert_eq!(status.healthy_accounts, 2);
    assert_eq!(status.errored_accounts, 0);
}

#[test]
fn semantic_merge_json_disjoint_and_conflict_unit() {
    use gdrive_desktop_core::{merge_json_3way, MergeOutcome};

    let base = br#"{"db":{"host":"localhost","port":5432},"features":["a","b"],"keep":true}"#;
    let local = br#"{"db":{"host":"db.internal","port":5432},"features":["a","b"],"keep":true,"local_only":1}"#;
    let remote = br#"{"db":{"host":"localhost","port":6432},"features":["a","b"],"keep":true,"remote_only":2}"#;

    let res = merge_json_3way(base, local, remote);
    assert_eq!(res.outcome, MergeOutcome::CleanMerge);
    assert!(res.conflicts.is_empty());
    let merged: serde_json::Value =
        serde_json::from_slice(res.merged_bytes.as_ref().unwrap()).unwrap();
    assert_eq!(merged["db"]["host"], "db.internal");
    assert_eq!(merged["db"]["port"], 6432);
    assert_eq!(merged["local_only"], 1);
    assert_eq!(merged["remote_only"], 2);

    // Same leaf divergence -> deterministic conflict with JSON Pointer location.
    let local_bad = br#"{"db":{"host":"local.db","port":5432}}"#;
    let remote_bad = br#"{"db":{"host":"remote.db","port":5432}}"#;
    let conflict = merge_json_3way(base, local_bad, remote_bad);
    assert_eq!(conflict.outcome, MergeOutcome::Conflict);
    assert!(conflict.merged_bytes.is_none());
    assert!(conflict
        .conflicts
        .iter()
        .any(|c| c.location == "/db/host" && c.kind == "json_value_conflict"));
}

#[test]
fn semantic_merge_csv_primary_key_and_rfc4180_unit() {
    use gdrive_desktop_core::{merge_csv_3way, CsvMergeConfig, MergeOutcome};

    let base = b"id,name,note\r\n1,\"Alice, Jr.\",\"says \"\"hi\"\"\"\r\n2,Bob,initial\r\n3,Carol,keep\r\n";
    let local = b"id,name,note\r\n1,\"Alice, Jr.\",\"says \"\"hello\"\"\"\r\n2,Bob,initial\r\n4,Dave,\"line1\nline2\"\r\n";
    let remote = b"id,name,note\r\n1,\"Alice, Sr.\",\"says \"\"hi\"\"\"\r\n2,Bob,updated-remote\r\n3,Carol,keep\r\n5,Eve,new\r\n";

    let res = merge_csv_3way(base, local, remote, &CsvMergeConfig::default());
    assert_eq!(res.outcome, MergeOutcome::CleanMerge);
    let out = String::from_utf8(res.merged_bytes.unwrap()).unwrap();
    assert!(out.contains("\r\n"));
    assert!(out.contains("\"Alice, Sr.\""));
    assert!(out.contains("\"says \"\"hello\"\"\""));
    assert!(out.contains("2,Bob,updated-remote"));
    assert!(!out.contains("3,Carol"));
    assert!(out.contains("4,Dave,\"line1\nline2\""));
    assert!(out.contains("5,Eve,new"));

    // Same cell divergence must conflict cleanly.
    let local_c = b"id,name,note\r\n2,Bob,local-note\r\n";
    let remote_c = b"id,name,note\r\n2,Bob,remote-note\r\n";
    let base_c = b"id,name,note\r\n2,Bob,base-note\r\n";
    let cres = merge_csv_3way(base_c, local_c, remote_c, &CsvMergeConfig::default());
    assert_eq!(cres.outcome, MergeOutcome::Conflict);
    assert_eq!(cres.conflicts[0].location, "row[id=2].note");
}

#[test]
fn semantic_merge_markdown_lcs_clean_and_markers_unit() {
    use gdrive_desktop_core::{merge_text_3way, ConflictFallbackPolicy, MergeOutcome};

    let base = b"# Roadmap\n\n## Q1\n- Ship core\n\n## Q2\n- Ship sync\n";
    let local = b"# Roadmap\n\n## Q1\n- Ship core\n- Ship FastCDC\n\n## Q2\n- Ship sync\n";
    let remote = b"# Roadmap\n\n## Q1\n- Ship core\n\n## Q2\n- Ship sync\n- Ship VFS\n";

    let clean = merge_text_3way(base, local, remote, ConflictFallbackPolicy::ConflictCopy);
    assert_eq!(clean.outcome, MergeOutcome::CleanMerge);
    let text = String::from_utf8(clean.merged_bytes.unwrap()).unwrap();
    assert!(text.contains("- Ship FastCDC"));
    assert!(text.contains("- Ship VFS"));

    // Overlapping edit on same line -> markers under InlineMarkers, None under ConflictCopy.
    let l_overlap = b"# Roadmap\n\n## Q1\n- Local goal\n\n## Q2\n- Ship sync\n";
    let r_overlap = b"# Roadmap\n\n## Q1\n- Remote goal\n\n## Q2\n- Ship sync\n";
    let markers = merge_text_3way(
        base,
        l_overlap,
        r_overlap,
        ConflictFallbackPolicy::InlineMarkers,
    );
    assert_eq!(markers.outcome, MergeOutcome::ConflictWithMarkers);
    let mtext = String::from_utf8(markers.merged_bytes.unwrap()).unwrap();
    assert!(mtext.contains("<<<<<<< LOCAL"));
    assert!(mtext.contains("- Local goal"));
    assert!(mtext.contains("======="));
    assert!(mtext.contains("- Remote goal"));
    assert!(mtext.contains(">>>>>>> REMOTE"));

    let copy = merge_text_3way(
        base,
        l_overlap,
        r_overlap,
        ConflictFallbackPolicy::ConflictCopy,
    );
    assert_eq!(copy.outcome, MergeOutcome::Conflict);
    assert!(copy.merged_bytes.is_none());
}

#[test]
fn gdriveignore_rules_negation_dir_only_anchored_and_max_size_unit() {
    use gdrive_desktop_core::{parse_size_limit, IgnoreMatcher, IgnoreReason};

    let rules = "\
# Comment line
*.log
!important.log
build/
/root-only.txt
docs/**/draft?.md
max-size: 10KB
";
    let matcher = IgnoreMatcher::parse(rules).unwrap();
    assert_eq!(matcher.max_size_bytes(), Some(10_000));
    assert_eq!(parse_size_limit("5MiB").unwrap(), 5 * 1024 * 1024);

    assert!(matcher.is_ignored("debug.log", false, Some(10)));
    assert!(matcher.is_ignored("a/b/debug.log", false, Some(10)));
    assert!(!matcher.is_ignored("a/b/important.log", false, Some(10)));

    // Directory-only `build/` matches dir and descendants, NOT a regular file named `build`.
    assert!(matcher.is_ignored("build", true, None));
    assert!(matcher.is_ignored("build/out.o", false, Some(10)));
    assert!(!matcher.is_ignored("build", false, Some(10)));

    // Anchored `/root-only.txt` matches root only.
    assert!(matcher.is_ignored("root-only.txt", false, Some(10)));
    assert!(!matcher.is_ignored("sub/root-only.txt", false, Some(10)));

    // Globstar + single-char `?`.
    assert!(matcher.is_ignored("docs/draft1.md", false, Some(10)));
    assert!(matcher.is_ignored("docs/a/b/draftX.md", false, Some(10)));
    assert!(!matcher.is_ignored("docs/a/b/draft10.md", false, Some(10)));

    // Exact max-size threshold.
    assert!(!matcher.is_ignored("ok.bin", false, Some(10_000)));
    let big = matcher.evaluate("big.bin", false, Some(10_001));
    assert!(big.ignored);
    assert_eq!(
        big.reason,
        IgnoreReason::ExceedsMaxSize {
            file_size: 10_001,
            max_size_bytes: 10_000,
        }
    );
}

#[test]
fn migrate_mode_mirror_stream_crash_recovery_and_pin_unit() {
    use gdrive_desktop_core::{
        md5_hex, migrate_sync_mode, parse_cloud_stub, sha256_hex, DbItemRecord, DriveFile,
        FileResidency, GDriveError, MigrateModeOptions, SyncDb, SyncMode,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("acct");
    std::fs::create_dir_all(root.join("Pinned")).unwrap();
    let db_path = root.join(".gdrive-sync.db");
    let mut db = SyncDb::open(&db_path).unwrap();

    let files = vec![
        ("f1", "Pinned/spec.txt", b"pinned-important-data".to_vec()),
        ("f2", "archive_a.bin", vec![b'A'; 4096]),
        ("f3", "archive_b.bin", vec![b'B'; 4096]),
    ];

    for (id, rel, data) in &files {
        let p = root.join(rel);
        std::fs::write(&p, data).unwrap();
        let mut df = DriveFile::regular(*id, *rel, md5_hex(data)).with_size(data.len() as u64);
        df.sha256_checksum = Some(sha256_hex(data));
        let mut rec = DbItemRecord::from_drive_file(&df, Some((*rel).to_string()), 100, None);
        rec.residency = FileResidency::Cached;
        rec.cached_bytes = data.len() as u64;
        db.upsert_item(&rec).unwrap();
    }

    // 1. Simulate crash after migrating 1 file (Mirror -> Stream with --pin Pinned).
    let mut crash_opts = MigrateModeOptions::to_stream().with_pin("Pinned");
    crash_opts.crash_after_files = Some(1);
    let err = migrate_sync_mode(&root, &mut db, None, &crash_opts).unwrap_err();
    assert!(matches!(
        err,
        GDriveError::SimulatedMigrationCrash { files_migrated: 1 }
    ));
    assert!(db.get_active_migration_journal().unwrap().is_some());

    // 2. Resume cleanly without crash hook.
    let resume_opts = MigrateModeOptions::to_stream().with_pin("Pinned");
    let report = migrate_sync_mode(&root, &mut db, None, &resume_opts).unwrap();
    assert!(report.completed);
    assert!(report.resumed_from_crash);
    assert_eq!(db.get_sync_mode().unwrap(), Some(SyncMode::StreamFiles));
    assert_eq!(
        std::fs::read(root.join("Pinned/spec.txt")).unwrap(),
        b"pinned-important-data"
    );
    assert!(parse_cloud_stub(&std::fs::read(root.join("archive_a.bin")).unwrap()).is_some());
    assert!(parse_cloud_stub(&std::fs::read(root.join("archive_b.bin")).unwrap()).is_some());

    // 3. Migrate back Stream -> Mirror purely from verified local CAS (zero network!).
    let back = migrate_sync_mode(&root, &mut db, None, &MigrateModeOptions::to_mirror()).unwrap();
    assert!(back.completed);
    assert_eq!(back.files_hydrated_from_cas, 2);
    assert_eq!(db.get_sync_mode().unwrap(), Some(SyncMode::Mirror));
    assert_eq!(
        std::fs::read(root.join("archive_a.bin")).unwrap(),
        vec![b'A'; 4096]
    );
    assert_eq!(
        std::fs::read(root.join("archive_b.bin")).unwrap(),
        vec![b'B'; 4096]
    );
}

#[test]
fn crypt_rfc8439_and_kdf_unit() {
    use gdrive_desktop_core::{
        aead_chacha20_poly1305_open, aead_chacha20_poly1305_seal, chacha20_block, hex_decode,
        hex_encode, hkdf_sha256_expand_32, hkdf_sha256_extract, hmac_sha256, pbkdf2_hmac_sha256,
        poly1305_mac,
    };

    assert_eq!(
        hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    let prk = hkdf_sha256_extract(&(0u8..13).collect::<Vec<_>>(), &[0x0bu8; 22]);
    let okm = hkdf_sha256_expand_32(
        &prk,
        &[0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9],
    );
    assert_eq!(
        hex_encode(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    );
    assert_eq!(
        hex_encode(&pbkdf2_hmac_sha256(b"password", b"salt", 2).unwrap()),
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
    );

    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }
    let nonce = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];
    let block = chacha20_block(&key, 1, &nonce);
    assert_eq!(hex_encode(&block[..16]), "10f1e7e4d13b5915500fdd1fa32071c4");

    let pkey: [u8; 32] =
        hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
            .unwrap()
            .try_into()
            .unwrap();
    assert_eq!(
        hex_encode(&poly1305_mac(&pkey, b"Cryptographic Forum Research Group")),
        "a8061dc1305136c6c22b8baf0c0127a9"
    );

    let akey: [u8; 32] =
        hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
            .unwrap()
            .try_into()
            .unwrap();
    let anonce: [u8; 12] = hex_decode("070000004041424344454647")
        .unwrap()
        .try_into()
        .unwrap();
    let aad = hex_decode("50515253c0c1c2c3c4c5c6c7").unwrap();
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let (ct, tag) = aead_chacha20_poly1305_seal(&akey, &anonce, &aad, pt).unwrap();
    assert_eq!(hex_encode(&tag), "1ae10b594f09e26a7e902ecbd0600691");
    assert_eq!(
        aead_chacha20_poly1305_open(&akey, &anonce, &aad, &ct, &tag).unwrap(),
        pt
    );
}

#[test]
fn crypt_vault_filename_and_chunked_stream_tamper_unit() {
    use gdrive_desktop_core::{
        EncryptedVault, FilenameEncoding, VaultChunkingMode, VaultInitOptions,
    };

    let opts = VaultInitOptions {
        filename_encoding: FilenameEncoding::Base32,
        chunking_mode: VaultChunkingMode::Fixed,
        chunk_size_bytes: 512,
        kdf_iterations: 1_000,
        fastcdc_config: None,
        explicit_salt: Some([0x11u8; 32]),
        vault_id: None,
    };
    let (vault, manifest) = EncryptedVault::init_new("Secrets", "correct-pass", &opts).unwrap();
    assert!(EncryptedVault::unlock(manifest.clone(), "wrong-pass").is_err());
    let unlocked = EncryptedVault::unlock(manifest, "correct-pass").unwrap();

    let enc_name = vault.encrypt_filename("Payroll 2026 €.xlsx").unwrap();
    assert_eq!(
        enc_name,
        unlocked.encrypt_filename("Payroll 2026 €.xlsx").unwrap()
    );
    assert_eq!(
        unlocked.decrypt_filename(&enc_name).unwrap(),
        "Payroll 2026 €.xlsx"
    );

    let pt = vec![0x55u8; 2048];
    let (ct, stats) = vault.encrypt_bytes(&pt).unwrap();
    assert_eq!(stats.chunk_count, 4);
    let (dec, _) = unlocked.decrypt_bytes(&ct).unwrap();
    assert_eq!(dec, pt);

    // Single-bit flip in ciphertext and truncation must both fail.
    let mut flipped = ct.clone();
    flipped[100] ^= 0x04;
    assert!(unlocked.decrypt_bytes(&flipped).is_err());
    assert!(unlocked.decrypt_bytes(&ct[..ct.len() - 1]).is_err());
}

#[test]
fn crypt_fastcdc_convergent_dedup_and_overlay_unit() {
    use gdrive_desktop_core::{
        verify_zero_knowledge_no_leak, EncryptedFolderOverlay, EncryptedVault, FastCdcConfig,
        FilenameEncoding, VaultChunkingMode, VaultInitOptions,
    };

    let opts = VaultInitOptions {
        filename_encoding: FilenameEncoding::Hex,
        chunking_mode: VaultChunkingMode::FastCdc,
        chunk_size_bytes: 1024,
        kdf_iterations: 1_000,
        fastcdc_config: Some(FastCdcConfig {
            min_size: 256,
            avg_size: 1024,
            max_size: 4096,
            normalization_level: 1,
        }),
        explicit_salt: Some([0x22u8; 32]),
        vault_id: None,
    };
    let (vault, _) = EncryptedVault::init_new("Finance/Vault", "dedup-secret", &opts).unwrap();
    let mut overlay = EncryptedFolderOverlay::new();
    overlay.mount(vault).unwrap();

    let pt = b"STRICTLY CONFIDENTIAL LEDGER ROW 2026-Q4 = $42,000,000".repeat(30);
    let enc = overlay
        .encrypt_for_drive("Finance/Vault/2026/ledger.csv", &pt)
        .unwrap();
    verify_zero_knowledge_no_leak(
        "Finance/Vault",
        &enc.remote_rel_path,
        &enc.ciphertext,
        "Finance/Vault/2026/ledger.csv",
        &pt,
    )
    .unwrap();
    let dec = overlay
        .decrypt_from_drive(&enc.remote_rel_path, &enc.ciphertext)
        .unwrap();
    assert_eq!(dec.local_rel_path, "Finance/Vault/2026/ledger.csv");
    assert_eq!(dec.plaintext, pt);
}

#[test]
fn shared_drive_acl_five_roles_and_inheritance_unit() {
    use gdrive_desktop_core::{
        resolve_item_acl, AclSuppressionTracker, DriveFile, FileCapabilities, SharedDrive,
        SharedDriveAclGuard, SharedDriveOperation, SharedDriveRole, WorkspaceSharedDriveRole,
    };
    use std::collections::BTreeMap;

    assert_eq!(
        WorkspaceSharedDriveRole::parse_str("viewer").unwrap(),
        WorkspaceSharedDriveRole::Viewer
    );
    assert_eq!(
        WorkspaceSharedDriveRole::parse_str("contributor").unwrap(),
        WorkspaceSharedDriveRole::Contributor
    );
    assert_eq!(
        WorkspaceSharedDriveRole::parse_str("contentManager").unwrap(),
        WorkspaceSharedDriveRole::ContentManager
    );
    assert!(WorkspaceSharedDriveRole::Viewer.is_read_only());
    assert!(WorkspaceSharedDriveRole::Commenter.is_read_only());
    assert!(!WorkspaceSharedDriveRole::Contributor.is_read_only());

    let sd = SharedDrive::new("sd1", "Dept").with_role(SharedDriveRole::Writer);
    let mut locked =
        DriveFile::folder("d_lock", "ReadOnlySub").with_capabilities(FileCapabilities::read_only());
    locked.drive_id = Some("sd1".into());
    let mut child = DriveFile::regular("f1", "Spec.md", "m1");
    child.drive_id = Some("sd1".into());
    child.parents = vec!["d_lock".into()];

    let rmap: BTreeMap<&str, &DriveFile> =
        [("d_lock", &locked), ("f1", &child)].into_iter().collect();
    let sds: BTreeMap<String, SharedDrive> = [("sd1".into(), sd.clone())].into_iter().collect();
    let acl = resolve_item_acl(&child, &rmap, &sds, None);
    assert!(acl.inherited_from_ancestor);
    assert!(!acl.capabilities.can_edit);

    let mut guard = SharedDriveAclGuard::new(&[sd], AclSuppressionTracker::new());
    let dec = guard.check_file_operation(
        &child,
        "Shared Drives/Dept/ReadOnlySub/Spec.md",
        SharedDriveOperation::EditContent,
        &rmap,
        None,
        None,
    );
    let denied = dec
        .denied()
        .expect("restricted subfolder edit must be denied");
    assert_eq!(denied.required_capability, "canEdit");
    assert!(denied.suppress_retry_loop);
}

#[test]
fn shared_drive_acl_suppression_tracker_and_disk_preservation_unit() {
    use gdrive_desktop_core::{
        apply_readonly_preservation_on_disk, AclSuppressionTracker, DriveFile, FileCapabilities,
        SharedDrive, SharedDriveAclGuard, SharedDriveOperation, SharedDriveRole,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let sd = SharedDrive::new("sd_v", "Board").with_role(SharedDriveRole::Writer);
    let f = DriveFile {
        drive_id: Some("sd_v".into()),
        ..DriveFile::regular("f_rep", "Report.txt", "m1")
    };
    let mut guard = SharedDriveAclGuard::new(&[sd], AclSuppressionTracker::new());
    let denied = guard.handle_reactive_403(
        &f,
        "Shared Drives/Board/Report.txt",
        SharedDriveOperation::EditContent,
        "403 insufficientFilePermissions",
        1_700_000_000,
    );
    assert!(guard
        .tracker()
        .is_suppressed("f_rep", SharedDriveOperation::EditContent));

    let saved = apply_readonly_preservation_on_disk(
        tmp.path(),
        &denied,
        Some(b"local-draft"),
        Some(b"remote-canonical"),
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        std::fs::read(tmp.path().join(&saved)).unwrap(),
        b"local-draft"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("Shared Drives/Board/Report.txt")).unwrap(),
        b"remote-canonical"
    );

    // Upgrade clears suppression.
    assert!(guard
        .tracker_mut()
        .reconcile_with_fresh_capabilities("f_rep", FileCapabilities::full_access()));
    assert!(!guard
        .tracker()
        .is_suppressed("f_rep", SharedDriveOperation::EditContent));
}

#[test]
fn throttle_schedule_windows_midnight_and_utc_offset_unit() {
    use gdrive_desktop_core::{
        format_hhmm, parse_hhmm, utc_epoch_to_local_weekday_minute, ScheduleWindow,
        ThrottleScheduleConfig, Weekday,
    };

    assert_eq!(parse_hhmm("09:30").unwrap(), 570);
    assert_eq!(format_hhmm(570), "09:30");
    assert_eq!(utc_epoch_to_local_weekday_minute(0, 0), (Weekday::Thu, 0));
    assert_eq!(
        utc_epoch_to_local_weekday_minute(0, -60),
        (Weekday::Wed, 23 * 60)
    );

    let night = ScheduleWindow::from_hhmm(
        "night",
        [Weekday::Mon].into_iter().collect(),
        "22:00",
        "06:00",
        Some(5_000_000),
        None,
    )
    .unwrap();
    assert!(night.matches(Weekday::Mon, 23 * 60));
    assert!(night.matches(Weekday::Tue, 5 * 60));
    assert!(!night.matches(Weekday::Tue, 6 * 60));

    let preset = ThrottleScheduleConfig::daytime_workhours_preset(
        Some(100_000),
        Some(200_000),
        None,
        None,
        60,
    )
    .unwrap();
    // Monday 09:00 UTC == Monday 10:00 UTC+1 -> workday_peak!
    let mon_0900_utc = 4 * 86_400 + 9 * 3_600;
    let lim = preset.effective_limits_at(mon_0900_utc);
    assert_eq!(lim.active_window.as_deref(), Some("workday_peak"));
    assert_eq!(lim.upload_bps, Some(100_000));
}

#[test]
fn throttle_persistent_pause_resume_and_timed_auto_resume_unit() {
    use gdrive_desktop_core::{
        ScheduledThrottler, SyncDb, ThrottleScheduleConfig, TransferDirection,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("t.db");
    let mut db = SyncDb::open(&db_path).unwrap();

    let t = ScheduledThrottler::new(ThrottleScheduleConfig::default()).unwrap();
    let paused = t.pause_all(Some("on-flight".into()), 1000, Some(2000));
    db.save_throttle_state(&paused).unwrap();

    let t_before =
        ScheduledThrottler::from_persisted(db.load_throttle_state().unwrap(), 1500).unwrap();
    assert!(t_before
        .reserve_at(TransferDirection::Upload, 100, 0, 1500)
        .is_paused());

    let t_after =
        ScheduledThrottler::from_persisted(db.load_throttle_state().unwrap(), 2000).unwrap();
    assert!(!t_after
        .reserve_at(TransferDirection::Upload, 100, 0, 2000)
        .is_paused());
}

#[test]
fn metrics_prometheus_required_series_and_validator_unit() {
    use gdrive_desktop_core::{
        compute_cas_dedup_ratio, validate_prometheus_text_format, SyncMetricsRegistry,
    };

    assert_eq!(compute_cas_dedup_ratio(0, 0), 0.0);
    assert!((compute_cas_dedup_ratio(1000, 250) - 0.75).abs() < 1e-9);

    let reg = SyncMetricsRegistry::new();
    reg.record_bytes_uploaded(65_536);
    reg.record_conflict_resolved("keep-both");
    reg.set_cas_bytes(10_000, 2_000);
    reg.record_sync_error("timeout");

    let text = reg.render_prometheus();
    assert!(validate_prometheus_text_format(&text).unwrap() >= 14);
    assert!(text.contains("gdrive_sync_bytes_uploaded_total 65536"));
    assert!(text.contains("gdrive_sync_conflicts_resolved_total 1"));
    assert!(text.contains("gdrive_cas_dedup_ratio 0.800000"));
    assert!(text.contains("gdrive_sync_errors_total 1"));
}

// ============================================================================
// Pass 11 Unit Tests: Authenticated LAN FastCDC Sync & Compliance Audit Chain
// ============================================================================

#[test]
fn lan_sync_mutual_hmac_challenge_response_and_psk_redaction_unit() {
    use gdrive_desktop_core::{
        compute_client_response_mac, compute_server_challenge_mac, derive_workspace_auth_key,
        generate_lan_nonce, LanPeerConfig, LanSyncClient,
    };

    let k1 = derive_workspace_auth_key("ws-alpha", "super-secret-psk-123");
    let k2 = derive_workspace_auth_key("ws-beta", "super-secret-psk-123");
    let k3 = derive_workspace_auth_key("ws-alpha", "wrong-psk");
    assert_ne!(k1, k2);
    assert_ne!(k1, k3);

    let cn = generate_lan_nonce();
    let sn = generate_lan_nonce();
    assert_ne!(cn, sn);

    let smac = compute_server_challenge_mac(&k1, "ws-alpha", "srv", "cli", &cn, &sn);
    let cmac = compute_client_response_mac(&k1, "ws-alpha", "cli", "srv", &sn, &cn);
    assert_ne!(smac, cmac);

    // Debug output must NEVER leak PSK!
    let cfg = LanPeerConfig::loopback("srv", "ws-alpha", "TOP-SECRET-PSK-VALUE");
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("TOP-SECRET-PSK-VALUE"));
    assert!(cfg_dbg.contains("[REDACTED]"));

    let client = LanSyncClient::new("cli", "ws-alpha", "TOP-SECRET-PSK-VALUE", 5).unwrap();
    let cli_dbg = format!("{client:?}");
    assert!(!cli_dbg.contains("TOP-SECRET-PSK-VALUE"));
    assert!(cli_dbg.contains("[REDACTED]"));
}

#[test]
fn lan_sync_wrong_psk_and_unauthenticated_bypass_rejected_unit() {
    use gdrive_desktop_core::{
        write_lan_frame, CdcChunkStore, FastCdcConfig, GDriveError, LanFrameType, LanPeerConfig,
        LanSyncClient, LanSyncServer,
    };
    use std::net::TcpStream;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cdc_cfg = FastCdcConfig::compact();

    let mut store_a = CdcChunkStore::open(&cas_a, cdc_cfg).unwrap();
    store_a
        .put_file("doc-secret", b"confidential-lan-block-payload")
        .unwrap();
    store_a.save_index().unwrap();

    let server = LanSyncServer::start(
        &cas_a,
        cdc_cfg,
        LanPeerConfig::loopback("peer-a", "team-eng", "correct-workspace-psk"),
    )
    .unwrap();
    let addr = server.addr();

    // 1. Wrong PSK rejected.
    let mut store_b = CdcChunkStore::open(&cas_b, cdc_cfg).unwrap();
    let bad_client = LanSyncClient::new("peer-b", "team-eng", "wrong-psk", 5).unwrap();
    let err = bad_client
        .pull_file_by_id(addr, &mut store_b, "doc-secret", None)
        .unwrap_err();
    assert!(matches!(err, GDriveError::Auth { .. }), "got: {err:?}");

    // 2. Wrong workspace ID rejected.
    let wrong_ws = LanSyncClient::new("peer-b", "other-ws", "correct-workspace-psk", 5).unwrap();
    let err_ws = wrong_ws
        .pull_file_by_id(addr, &mut store_b, "doc-secret", None)
        .unwrap_err();
    assert!(matches!(err_ws, GDriveError::Auth { .. }));

    // 3. Raw unauthenticated TCP peer skipping straight to HaveWantReq is rejected!
    {
        let mut raw = TcpStream::connect(addr).unwrap();
        let req = serde_json::json!({
            "have_digests": [],
            "want_digests": ["0000000000000000000000000000000000000000000000000000000000000000"]
        });
        write_lan_frame(
            &mut raw,
            LanFrameType::HaveWantReq,
            serde_json::to_vec(&req).unwrap().as_slice(),
        )
        .unwrap();
        let (ft, payload) = gdrive_desktop_core::read_lan_frame(&mut raw).unwrap();
        assert_eq!(ft, LanFrameType::Error);
        assert!(String::from_utf8_lossy(&payload).contains("unauthenticated"));
    }

    let stats = server.shutdown();
    assert_eq!(stats.auth_successes, 0);
    assert!(stats.auth_failures >= 2);
    assert_eq!(stats.chunks_served, 0);
    assert_eq!(stats.bytes_served, 0);
}

#[test]
fn lan_sync_live_loopback_full_and_delta_fastcdc_pull_unit() {
    use gdrive_desktop_core::{
        CdcChunkStore, FastCdcConfig, LanPeerConfig, LanSyncClient, LanSyncServer,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cdc_cfg = FastCdcConfig::compact();

    // Build deterministic 160 KiB payload v1 and v2 with +1 KiB mid-file insert.
    let mut v1 = Vec::with_capacity(160 * 1024);
    let mut s: u64 = 0x1234_5678_9abc_def0;
    while v1.len() < 160 * 1024 {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        v1.extend_from_slice(&s.to_le_bytes());
    }
    let mut v2 = Vec::with_capacity(v1.len() + 1024);
    v2.extend_from_slice(&v1[..80 * 1024]);
    v2.extend_from_slice(&[0xABu8; 1024]);
    v2.extend_from_slice(&v1[80 * 1024..]);

    let mut store_a = CdcChunkStore::open(&cas_a, cdc_cfg).unwrap();
    store_a.put_file("dataset_v1", &v1).unwrap();
    store_a.put_file("dataset_v2", &v2).unwrap();
    store_a.save_index().unwrap();

    let server = LanSyncServer::start(
        &cas_a,
        cdc_cfg,
        LanPeerConfig::loopback("peer-a", "ws-1", "shared-lan-psk"),
    )
    .unwrap();
    let client = LanSyncClient::new("peer-b", "ws-1", "shared-lan-psk", 10).unwrap();
    let mut store_b = CdcChunkStore::open(&cas_b, cdc_cfg).unwrap();

    // 1. Full pull of v1 -> 0 Drive API bytes downloaded, 100% WAN offload!
    let out_v1 = tmp.path().join("v1.bin");
    let (rep1, bytes1) = client
        .pull_file_by_id(server.addr(), &mut store_b, "dataset_v1", Some(&out_v1))
        .unwrap();
    assert!(rep1.fully_reconstructed);
    assert_eq!(rep1.drive_api_bytes_downloaded, 0);
    assert_eq!(rep1.wan_offload_bps, 10_000);
    assert_eq!(bytes1.unwrap(), v1);
    assert_eq!(std::fs::read(&out_v1).unwrap(), v1);

    // 2. Delta pull of v2 -> peer B already holds >80% of chunks locally!
    let (rep2, bytes2) = client
        .pull_file_by_id(server.addr(), &mut store_b, "dataset_v2", None)
        .unwrap();
    assert!(rep2.fully_reconstructed);
    assert_eq!(rep2.drive_api_bytes_downloaded, 0);
    assert!(rep2.local_have_chunks > rep2.lan_pulled_chunks);
    assert!(rep2.lan_bytes_received < (v2.len() as u64) / 3);
    assert_eq!(bytes2.unwrap(), v2);

    let stats = server.shutdown();
    assert_eq!(stats.auth_successes, 2);
}

#[test]
fn lan_sync_live_corrupt_chunk_sha256_rejected_zero_cas_write_unit() {
    use gdrive_desktop_core::{
        CdcChunkStore, FastCdcConfig, GDriveError, LanPeerConfig, LanSyncClient, LanSyncServer,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let cas_a = tmp.path().join("cas_a");
    let cas_b = tmp.path().join("cas_b");
    let cdc_cfg = FastCdcConfig::compact();

    let mut store_a = CdcChunkStore::open(&cas_a, cdc_cfg).unwrap();
    store_a
        .put_file("integrity-file", &vec![0x42u8; 24_000])
        .unwrap();
    store_a.save_index().unwrap();
    let bad_digest = store_a.manifest("integrity-file").unwrap().chunks[0]
        .sha256_hex
        .clone();

    let mut srv_cfg = LanPeerConfig::loopback("peer-a", "ws-sec", "lan-psk");
    srv_cfg.inject_corrupt_chunk = Some(bad_digest.clone());
    let server = LanSyncServer::start(&cas_a, cdc_cfg, srv_cfg).unwrap();

    let client = LanSyncClient::new("peer-b", "ws-sec", "lan-psk", 10).unwrap();
    let mut store_b = CdcChunkStore::open(&cas_b, cdc_cfg).unwrap();
    let err = client
        .pull_file_by_id(server.addr(), &mut store_b, "integrity-file", None)
        .unwrap_err();
    assert!(matches!(err, GDriveError::ChecksumMismatch { .. }));
    assert!(!store_b.has_chunk(&bad_digest));
    assert!(!store_b.chunk_path(&bad_digest).exists());
    server.shutdown();
}

#[test]
fn lan_sync_frame_codec_bounds_and_invalid_digest_rejection_unit() {
    use gdrive_desktop_core::{
        encode_lan_frame, is_valid_sha256_hex, read_lan_frame, CdcChunkStore, FastCdcConfig,
        GDriveError, LanFrameType, MAX_LAN_FRAME_LEN,
    };
    use tempfile::TempDir;

    let encoded = encode_lan_frame(LanFrameType::Bye, b"ok").unwrap();
    let mut cursor = std::io::Cursor::new(encoded);
    let (ft, payload) = read_lan_frame(&mut cursor).unwrap();
    assert_eq!(ft, LanFrameType::Bye);
    assert_eq!(payload, b"ok");

    // Oversized length rejected before allocation.
    let mut evil_header = vec![LanFrameType::ChunkData as u8];
    evil_header.extend_from_slice(&((MAX_LAN_FRAME_LEN as u32) + 1).to_be_bytes());
    let mut cur = std::io::Cursor::new(evil_header);
    assert!(matches!(
        read_lan_frame(&mut cur),
        Err(GDriveError::Protocol(_))
    ));

    assert!(!is_valid_sha256_hex("../../etc/passwd"));
    assert!(!is_valid_sha256_hex(&"A".repeat(64)));
    assert!(is_valid_sha256_hex(&"a".repeat(64)));

    let tmp = TempDir::new().unwrap();
    let mut store = CdcChunkStore::open(tmp.path(), FastCdcConfig::compact()).unwrap();
    assert!(matches!(
        store.put_verified_chunk("../../escape", b"x"),
        Err(GDriveError::PathTraversal { .. })
    ));
}

#[test]
fn audit_log_hash_chain_all_actions_and_persistence_unit() {
    use gdrive_desktop_core::{
        sha256_hex, AuditAction, ComplianceAuditInput, ComplianceAuditLog, AUDIT_GENESIS_PREV_HASH,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("audit.db");

    {
        let mut log = ComplianceAuditLog::open(&db_path).unwrap();
        for (idx, &action) in AuditAction::all().iter().enumerate() {
            let input = ComplianceAuditInput::new(
                "alice@example.com",
                action,
                format!("My Drive/doc_{idx}.txt"),
                sha256_hex(format!("body-{idx}").as_bytes()),
                format!("op #{idx}"),
            )
            .with_timestamp_secs(1_700_000_000 + (idx as i64) * 60);
            let entry = log.append(&input).unwrap();
            assert_eq!(entry.seq, (idx + 1) as u64);
            if idx == 0 {
                assert_eq!(entry.prev_hash, AUDIT_GENESIS_PREV_HASH);
            }
        }
    }

    let reopened = ComplianceAuditLog::open(&db_path).unwrap();
    let report = reopened.verify_chain(None).unwrap();
    assert!(report.valid);
    assert_eq!(report.total_entries, 10);
    assert_eq!(report.first_seq, Some(1));
    assert_eq!(report.last_seq, Some(10));
    assert!(report.violations.is_empty());
}

#[test]
fn audit_log_tamper_delete_reorder_and_trigger_protection_unit() {
    use gdrive_desktop_core::{
        AuditAction, AuditChainViolation, ComplianceAuditInput, ComplianceAuditLog,
    };
    use rusqlite::Connection;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("tamper.db");

    let mut log = ComplianceAuditLog::open(&db_path).unwrap();
    for i in 1..=5 {
        let input = ComplianceAuditInput::new(
            "bot",
            AuditAction::Upload,
            format!("file_{i}.bin"),
            format!("{i:064x}"),
            "",
        )
        .with_timestamp_secs(1_700_000_000 + i * 10);
        log.append(&input).unwrap();
    }
    let anchor = log.head_anchor().unwrap();
    assert!(log.verify_chain(Some(&anchor)).unwrap().valid);

    // 1. Append-only SQLite triggers block raw UPDATE and DELETE!
    let raw_conn = Connection::open(&db_path).unwrap();
    assert!(raw_conn
        .execute(
            "UPDATE compliance_audit_log SET actor = 'mallory' WHERE seq = 2",
            []
        )
        .is_err());
    assert!(raw_conn
        .execute("DELETE FROM compliance_audit_log WHERE seq = 3", [])
        .is_err());

    // 2. Even if an attacker drops triggers and tampers with row 2, verify_chain catches it!
    raw_conn
        .execute_batch(
            "DROP TRIGGER trg_compliance_audit_no_update;
             DROP TRIGGER trg_compliance_audit_no_delete;",
        )
        .unwrap();
    raw_conn
        .execute(
            "UPDATE compliance_audit_log SET path = 'forged.bin' WHERE seq = 2",
            [],
        )
        .unwrap();
    let rep_mod = log.verify_chain(None).unwrap();
    assert!(!rep_mod.valid);
    assert!(rep_mod
        .violations
        .iter()
        .any(|v| matches!(v, AuditChainViolation::EntryHashMismatch { seq: 2, .. })));

    // 3. Delete middle row -> catches SequenceGap + BrokenPrevHashLink!
    raw_conn
        .execute("DELETE FROM compliance_audit_log WHERE seq = 3", [])
        .unwrap();
    let rep_del = log.verify_chain(None).unwrap();
    assert!(!rep_del.valid);
    assert!(rep_del.violations.iter().any(|v| matches!(
        v,
        AuditChainViolation::SequenceGap {
            expected_seq: 3,
            actual_seq: 4
        }
    )));
    assert!(rep_del
        .violations
        .iter()
        .any(|v| matches!(v, AuditChainViolation::BrokenPrevHashLink { seq: 4, .. })));
}

#[test]
fn audit_log_since_until_action_filters_and_iso8601_leap_years_unit() {
    use gdrive_desktop_core::{
        format_utc_iso8601, parse_utc_iso8601, AuditAction, AuditQueryFilter, ComplianceAuditInput,
        ComplianceAuditLog,
    };

    assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
    assert_eq!(parse_utc_iso8601("1970-01-01T00:00:00Z").unwrap(), 0);
    let leap = parse_utc_iso8601("2024-02-29T23:59:59Z").unwrap();
    assert_eq!(format_utc_iso8601(leap), "2024-02-29T23:59:59Z");
    assert!(parse_utc_iso8601("2025-02-29T00:00:00Z").is_err());

    let mut log = ComplianceAuditLog::open_in_memory().unwrap();
    let ts_base = parse_utc_iso8601("2026-06-01T10:00:00Z").unwrap();
    log.append(
        &ComplianceAuditInput::new("alice", AuditAction::Upload, "a/1.txt", "h1", "")
            .with_timestamp_secs(ts_base),
    )
    .unwrap();
    log.append(
        &ComplianceAuditInput::new("bob", AuditAction::AclDenied, "shared/x.txt", "h2", "")
            .with_timestamp_secs(ts_base + 3600),
    )
    .unwrap();
    log.append(
        &ComplianceAuditInput::new("alice", AuditAction::LanPeerPull, "a/2.txt", "h3", "")
            .with_timestamp_secs(ts_base + 7200),
    )
    .unwrap();

    let filtered = log
        .query(&AuditQueryFilter {
            since: Some("2026-06-01T10:30:00Z".into()),
            actions: vec![AuditAction::AclDenied, AuditAction::LanPeerPull],
            ..AuditQueryFilter::default()
        })
        .unwrap();
    assert_eq!(filtered.len(), 2);
    assert_eq!(filtered[0].action, AuditAction::AclDenied);
    assert_eq!(filtered[1].action, AuditAction::LanPeerPull);
}

#[test]
fn audit_log_export_json_jsonl_and_csv_formula_injection_safety_unit() {
    use gdrive_desktop_core::{
        is_rendered_csv_cell_formula_safe, sanitize_csv_formula_cell, AuditAction,
        AuditExportFormat, AuditQueryFilter, ComplianceAuditInput, ComplianceAuditLog,
    };

    for evil in [
        "=CMD|' /C calc'!A0",
        "+2+3*cmd|' /C calc'!A0",
        "-2+3",
        "@SUM(1+1)*cmd",
        "\t=HYPERLINK(\"http://evil\")",
        "\r=1+1",
        "   =IMPORTXML(\"http://x\",\"//a\")",
    ] {
        let safe = sanitize_csv_formula_cell(evil);
        assert!(
            is_rendered_csv_cell_formula_safe(&safe),
            "unsafe CSV cell for {evil:?}: {safe:?}"
        );
        assert!(
            safe.starts_with("\"'"),
            "expected quote-prefixed cell: {safe}"
        );
    }

    let mut log = ComplianceAuditLog::open_in_memory().unwrap();
    log.append(
        &ComplianceAuditInput::new(
            "=HYPERLINK(\"http://evil\")",
            AuditAction::Upload,
            "+cmd|' /C calc'!A0.csv",
            "abc",
            "@SUM(A1:A9),\"quoted\"",
        )
        .with_timestamp_secs(1_700_000_000),
    )
    .unwrap();

    let json = log
        .export(&AuditQueryFilter::default(), AuditExportFormat::Json)
        .unwrap();
    let parsed: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.len(), 1);

    let jsonl = log
        .export(&AuditQueryFilter::default(), AuditExportFormat::Jsonl)
        .unwrap();
    assert_eq!(jsonl.lines().count(), 1);

    let csv = log
        .export(&AuditQueryFilter::default(), AuditExportFormat::Csv)
        .unwrap();
    assert!(csv
        .starts_with("seq,timestamp,actor,action,path,content_hash,detail,prev_hash,entry_hash\n"));
    let data_line = csv.lines().nth(1).unwrap();
    assert!(data_line.contains("\"'=HYPERLINK"));
    assert!(data_line.contains("\"'+cmd|"));
    assert!(data_line.contains("\"'@SUM"));
}

#[test]
fn audit_log_secret_redaction_and_chain_anchor_truncation_unit() {
    use gdrive_desktop_core::{
        AuditAction, AuditChainViolation, ComplianceAuditInput, ComplianceAuditLog, REDACTED_SECRET,
    };
    use rusqlite::Connection;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("redact.db");

    let mut log = ComplianceAuditLog::open(&db_path).unwrap();
    let e1 = log
        .append(
            &ComplianceAuditInput::new(
                "alice",
                AuditAction::Upload,
                "secret.txt",
                "h1",
                "Authorization: Bearer ya29.SECRET_OAUTH_TOKEN_XYZ",
            )
            .with_timestamp_secs(1_700_000_000),
        )
        .unwrap();
    assert!(!e1.detail.contains("ya29.SECRET_OAUTH_TOKEN_XYZ"));
    assert!(e1.detail.contains(REDACTED_SECRET));

    log.append(
        &ComplianceAuditInput::new("alice", AuditAction::Delete, "old.txt", "h2", "cleaned")
            .with_timestamp_secs(1_700_000_010),
    )
    .unwrap();
    let anchor = log.head_anchor().unwrap();
    assert_eq!(anchor.seq, 2);
    assert!(log.verify_chain(Some(&anchor)).unwrap().valid);

    // Simulate tail truncation (delete latest row after dropping trigger).
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch("DROP TRIGGER trg_compliance_audit_no_delete;")
        .unwrap();
    conn.execute("DELETE FROM compliance_audit_log WHERE seq = 2", [])
        .unwrap();

    let rep = log.verify_chain(Some(&anchor)).unwrap();
    assert!(!rep.valid);
    assert_eq!(rep.anchor_verified, Some(false));
    assert!(rep.violations.iter().any(|v| matches!(
        v,
        AuditChainViolation::AnchorMismatch {
            expected_seq: 2,
            actual_seq: 1,
            ..
        }
    )));
}

// ============================================================================
// Pass 12 Unit Tests: 5-Device Cross-OS Chaos Convergence & Storage Forensics
// ============================================================================

#[test]
fn chaos5_seeded_multi_os_convergence_linearizability_and_audit_chains_unit() {
    use gdrive_desktop_core::{run_seeded_five_device_chaos, ChaosScheduleConfig};

    let cfg = ChaosScheduleConfig {
        op_count: 80,
        ..ChaosScheduleConfig::default()
    };

    for seed in [7u64, 42u64, 2026u64] {
        let (_h1, r1) = run_seeded_five_device_chaos(seed, &cfg).unwrap();
        let (_h2, r2) = run_seeded_five_device_chaos(seed, &cfg).unwrap();
        assert_eq!(r1, r2, "seed {seed} must be bit-for-bit deterministic");
        assert!(r1.converged, "seed {seed} failed convergence: {r1:?}");
        assert!(!r1.rename_ping_pong_detected);
        assert_eq!(r1.quiescent_actions_emitted, 0);
        assert!(r1.all_writable_hashes_identical);
        assert!(r1.readonly_viewer_hashes_identical);
        assert!(r1.all_trees_bijective);
        assert!(r1.stream_pinned_invariants_ok);
        assert!(r1.zero_silent_data_loss);
        assert!(r1.missing_protected_hashes.is_empty());
        assert!(r1.missing_readonly_draft_hashes.is_empty());
        assert!(r1.all_audit_chains_valid);
        assert!(r1.linearizability.linearizable);
        assert_eq!(r1.linearizability.unauthorized_readonly_commits, 0);
        assert_eq!(r1.devices.len(), 5);
        for dev in r1.devices.values() {
            assert!(dev.audit_chain_valid);
            assert!(dev.bijective_tree);
        }
    }
}

#[test]
fn chaos5_semantic_json_csv_markdown_merge_and_readonly_viewer_preservation_unit() {
    use gdrive_desktop_core::{ChaosOp, DriveFile, MultiDeviceChaosHarness};

    let mut h = MultiDeviceChaosHarness::default_five_devices("sd_team", "TeamEng").unwrap();
    let mut sd_dir = DriveFile::folder("d_sd", "Docs");
    sd_dir.drive_id = Some("sd_team".into());
    sd_dir.parents = vec!["sd_team".into()];
    h.seed_server_file(sd_dir, Vec::new());

    let mut cfg_file = DriveFile::regular("f_json", "settings.json", "")
        .with_mime_type("application/json")
        .with_parent("d_sd");
    cfg_file.drive_id = Some("sd_team".into());
    h.seed_server_file(cfg_file, br#"{"base":"ok"}"#.to_vec());

    let mut csv_file = DriveFile::regular("f_csv", "metrics.csv", "")
        .with_mime_type("text/csv")
        .with_parent("d_sd");
    csv_file.drive_id = Some("sd_team".into());
    h.seed_server_file(csv_file, b"id,val\nr1,10\nr2,20\n".to_vec());

    let mut md_file = DriveFile::regular("f_md", "notes.md", "")
        .with_mime_type("text/markdown")
        .with_parent("d_sd");
    md_file.drive_id = Some("sd_team".into());
    h.seed_server_file(md_file, b"# Title\nsection-a\nspacer\nsection-b\n".to_vec());

    h.initial_sync_all().unwrap();

    // Concurrent disjoint edits across macOS NFD, Windows NTFS, Linux UTF-8 + read-only viewer attempt!
    h.apply_op(&ChaosOp::EditJsonKey {
        device_id: "macos_nfd".into(),
        file_id: "f_json".into(),
        key: "mac".into(),
        value: "nfd".into(),
    })
    .unwrap();
    h.apply_op(&ChaosOp::EditJsonKey {
        device_id: "windows_ntfs".into(),
        file_id: "f_json".into(),
        key: "win".into(),
        value: "ntfs".into(),
    })
    .unwrap();
    h.apply_op(&ChaosOp::EditCsvRow {
        device_id: "macos_nfd".into(),
        file_id: "f_csv".into(),
        row_key: "r1".into(),
        column_index: 1,
        new_value: "11".into(),
    })
    .unwrap();
    h.apply_op(&ChaosOp::EditCsvRow {
        device_id: "linux_utf8".into(),
        file_id: "f_csv".into(),
        row_key: "r2".into(),
        column_index: 1,
        new_value: "22".into(),
    })
    .unwrap();
    h.apply_op(&ChaosOp::EditMarkdownLine {
        device_id: "windows_ntfs".into(),
        file_id: "f_md".into(),
        line_index: 1,
        new_line: "section-a-win".into(),
    })
    .unwrap();
    h.apply_op(&ChaosOp::EditMarkdownLine {
        device_id: "stream_pinned".into(),
        file_id: "f_md".into(),
        line_index: 3,
        new_line: "section-b-stream".into(),
    })
    .unwrap();
    // Read-only viewer attempts unauthorized create & edit inside sd_team.
    h.apply_op(&ChaosOp::CreateFile {
        device_id: "readonly_viewer".into(),
        file_id: "f_ro_new".into(),
        name: "Unauthorized.txt".into(),
        parent_id: Some("d_sd".into()),
        drive_id: Some("sd_team".into()),
        mime_type: "text/plain".into(),
        content: b"my-local-draft-must-survive".to_vec(),
    })
    .unwrap();
    h.apply_op(&ChaosOp::EditFile {
        device_id: "readonly_viewer".into(),
        file_id: "f_json".into(),
        new_content: br#"{"hacked":true}"#.to_vec(),
    })
    .unwrap();

    let report = h.verify_convergence(12).unwrap();
    assert!(report.converged);
    assert!(report.total_semantic_merges >= 3);
    assert_eq!(report.total_conflict_copies, 0);
    assert!(report.total_acl_denials >= 2);
    assert!(report.zero_silent_data_loss);
    assert!(report.linearizability.linearizable);
    assert_eq!(report.linearizability.unauthorized_readonly_commits, 0);
    assert!(!h.server.files.contains_key("f_ro_new"));

    let merged_json: serde_json::Value =
        serde_json::from_slice(&h.server.files["f_json"].content).unwrap();
    assert_eq!(merged_json["base"], "ok");
    assert_eq!(merged_json["mac"], "nfd");
    assert_eq!(merged_json["win"], "ntfs");

    let merged_csv = String::from_utf8(h.server.files["f_csv"].content.clone()).unwrap();
    assert!(merged_csv.contains("r1,11"));
    assert!(merged_csv.contains("r2,22"));

    let merged_md = String::from_utf8(h.server.files["f_md"].content.clone()).unwrap();
    assert!(merged_md.contains("section-a-win"));
    assert!(merged_md.contains("section-b-stream"));

    // Read-only viewer preserved both local drafts!
    assert_eq!(
        report.devices["readonly_viewer"].preserved_local_copy_count,
        2
    );
}

#[test]
fn chaos5_macos_nfd_windows_case_collision_zero_pingpong_unit() {
    use gdrive_desktop_core::{ChaosOp, DriveFile, MultiDeviceChaosHarness};

    let mut h = MultiDeviceChaosHarness::default_five_devices("sd_team", "TeamEng").unwrap();
    h.seed_server_file(DriveFile::folder("d_root", "Unicode"), Vec::new());
    h.initial_sync_all().unwrap();

    // Linux creates NFC "café.txt" & "Report.txt"; macOS creates NFD "cafe\u{0301}.txt" & "report.txt".
    h.apply_op(&ChaosOp::CreateFile {
        device_id: "linux_utf8".into(),
        file_id: "f_nfc".into(),
        name: "caf\u{00e9}.txt".into(),
        parent_id: Some("d_root".into()),
        drive_id: None,
        mime_type: "text/plain".into(),
        content: b"linux-nfc-body".to_vec(),
    })
    .unwrap();
    h.apply_op(&ChaosOp::CreateFile {
        device_id: "macos_nfd".into(),
        file_id: "f_nfd".into(),
        name: "cafe\u{0301}.txt".into(),
        parent_id: Some("d_root".into()),
        drive_id: None,
        mime_type: "text/plain".into(),
        content: b"macos-nfd-body".to_vec(),
    })
    .unwrap();
    h.apply_op(&ChaosOp::CreateFile {
        device_id: "linux_utf8".into(),
        file_id: "f_upper".into(),
        name: "Report.txt".into(),
        parent_id: Some("d_root".into()),
        drive_id: None,
        mime_type: "text/plain".into(),
        content: b"upper-case-report".to_vec(),
    })
    .unwrap();
    h.apply_op(&ChaosOp::CreateFile {
        device_id: "windows_ntfs".into(),
        file_id: "f_lower".into(),
        name: "report.txt".into(),
        parent_id: Some("d_root".into()),
        drive_id: None,
        mime_type: "text/plain".into(),
        content: b"lower-case-report".to_vec(),
    })
    .unwrap();
    // Inject mid-sync drop on macOS before baseline commit.
    h.apply_op(&ChaosOp::SyncDevice {
        device_id: "macos_nfd".into(),
        drop_after_actions: Some(1),
    })
    .unwrap();

    let report = h.verify_convergence(12).unwrap();
    assert!(report.converged);
    assert!(!report.rename_ping_pong_detected);
    assert_eq!(report.quiescent_actions_emitted, 0);
    assert!(report.all_trees_bijective);
    assert!(report.zero_silent_data_loss);
    assert!(report.total_network_drops_recovered >= 1);
    assert!(report.server_unicode_collisions_disambiguated >= 1);
}

#[test]
fn forensics_recursive_folders_top_n_and_exact_md5_sha256_duplicates_unit() {
    use gdrive_desktop_core::{
        analyze_storage_forensics, DbItemRecord, DriveFile, ForensicsOptions, SharedDrive, SyncDb,
    };

    let mut db = SyncDb::open_in_memory().unwrap();
    db.upsert_shared_drive(&SharedDrive::new("sd_eng", "Engineering"))
        .unwrap();

    let items = vec![
        DbItemRecord::from_drive_file(
            &DriveFile::folder("d1", "A"),
            Some("My Drive/A".into()),
            0,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::folder("d2", "B").with_parent("d1"),
            Some("My Drive/A/B".into()),
            0,
            None,
        ),
        // Exact MD5 3-way duplicate (1000 bytes each => 2000 reclaimable).
        DbItemRecord::from_drive_file(
            &DriveFile::regular("f1", "orig.bin", "md5_aaa").with_size(1_000),
            Some("My Drive/A/orig.bin".into()),
            0,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::regular("f2", "copy1.bin", "md5_aaa").with_size(1_000),
            Some("My Drive/A/B/copy1.bin".into()),
            0,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::regular("f3", "copy2.bin", "md5_aaa").with_size(1_000),
            Some("Shared Drives/Engineering/copy2.bin".into()),
            0,
            None,
        ),
        // Synthetic MD5 collision with DIFFERENT SHA-256 -> MUST NOT be grouped as duplicates!
        DbItemRecord::from_drive_file(
            &DriveFile::regular("fc1", "col1.bin", "md5_col")
                .with_sha256("1".repeat(64))
                .with_size(500),
            Some("My Drive/A/col1.bin".into()),
            0,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::regular("fc2", "col2.bin", "md5_col")
                .with_sha256("2".repeat(64))
                .with_size(500),
            Some("My Drive/A/col2.bin".into()),
            0,
            None,
        ),
        // Largest single unique file (5000 bytes).
        DbItemRecord::from_drive_file(
            &DriveFile::regular("fbig", "huge.iso", "md5_big").with_size(5_000),
            Some("My Drive/A/B/huge.iso".into()),
            0,
            None,
        ),
    ];
    db.upsert_items_tx(&items).unwrap();

    let report = analyze_storage_forensics(&db, None, &ForensicsOptions::default()).unwrap();
    assert_eq!(report.total_files, 6);
    assert_eq!(report.total_folders, 2);
    assert_eq!(report.total_logical_bytes, 9_000);
    assert_eq!(report.largest_files[0].file_id, "fbig");
    assert_eq!(report.largest_files[0].size_bytes, 5_000);

    // Check recursive folder size for "My Drive/A": orig(1000) + copy1(1000) + col1(500) + col2(500) + huge(5000) = 8000.
    let dir_a = report
        .top_folders
        .iter()
        .find(|f| f.folder_path == "My Drive/A")
        .unwrap();
    assert_eq!(dir_a.recursive_bytes, 8_000);
    assert_eq!(dir_a.direct_bytes, 2_000);

    // Only the 3-way `md5_aaa` cluster is an exact duplicate (synthetic collision guarded!).
    assert_eq!(report.exact_duplicate_cluster_count, 1);
    assert_eq!(report.exact_duplicate_file_count, 3);
    assert_eq!(report.exact_duplicate_reclaimable_bytes, 2_000);
    assert_eq!(report.exact_duplicate_clusters[0].keeper_file_id, "f1");
}

#[test]
fn forensics_fastcdc_near_duplicate_clusters_and_threshold_unit() {
    use gdrive_desktop_core::{
        analyze_storage_forensics, CdcChunkStore, DbItemRecord, DriveFile, FastCdcConfig,
        ForensicsOptions, SyncDb,
    };
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let cfg = FastCdcConfig::compact();
    let mut cdc = CdcChunkStore::open(tmp.path(), cfg).unwrap();

    // Deterministic 160 KiB base payload + edited v2 (+2 KiB inserted in middle).
    let mut base = Vec::with_capacity(160 * 1024);
    let mut s = 0x1234_5678_9abc_def0u64;
    while base.len() < 160 * 1024 {
        s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z ^= z >> 31;
        base.extend_from_slice(&z.to_le_bytes());
    }
    let mut v2 = Vec::with_capacity(base.len() + 2048);
    v2.extend_from_slice(&base[..80 * 1024]);
    v2.extend_from_slice(&[0xAAu8; 2048]);
    v2.extend_from_slice(&base[80 * 1024..]);

    let mut unrelated = Vec::with_capacity(64 * 1024);
    let mut s2 = 0xfedc_ba98_7654_3210u64;
    while unrelated.len() < 64 * 1024 {
        s2 = s2.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = s2;
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        unrelated.extend_from_slice(&z.to_le_bytes());
    }

    cdc.put_file("f_v1", &base).unwrap();
    cdc.put_file("f_v2", &v2).unwrap();
    cdc.put_file("f_exact", &base).unwrap();
    cdc.put_file("f_other", &unrelated).unwrap();

    let mut db = SyncDb::open_in_memory().unwrap();
    db.upsert_items_tx(&[
        DbItemRecord::from_drive_file(
            &DriveFile::regular("f_v1", "dataset_v1.bin", md5_hex(&base))
                .with_size(base.len() as u64),
            Some("My Drive/Data/dataset_v1.bin".into()),
            0,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::regular("f_v2", "dataset_v2.bin", md5_hex(&v2)).with_size(v2.len() as u64),
            Some("My Drive/Data/dataset_v2.bin".into()),
            0,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::regular("f_exact", "dataset_copy.bin", md5_hex(&base))
                .with_size(base.len() as u64),
            Some("My Drive/Backup/dataset_copy.bin".into()),
            0,
            None,
        ),
        DbItemRecord::from_drive_file(
            &DriveFile::regular("f_other", "other.bin", md5_hex(&unrelated))
                .with_size(unrelated.len() as u64),
            Some("My Drive/Data/other.bin".into()),
            0,
            None,
        ),
    ])
    .unwrap();

    let report = analyze_storage_forensics(&db, Some(&cdc), &ForensicsOptions::default()).unwrap();
    assert_eq!(report.exact_duplicate_cluster_count, 1);
    assert_eq!(report.near_duplicate_cluster_count, 1);
    let nc = &report.near_duplicate_clusters[0];
    assert!(
        nc.jaccard_overlap_bps >= 7_500 && nc.max_containment_bps >= 8_500,
        "unexpected FastCDC overlap: jaccard={} containment={}",
        nc.jaccard_overlap_bps,
        nc.max_containment_bps
    );
    assert!(nc.reclaimable_delta_bytes > 100_000);
    assert!(!nc.members.iter().any(|m| m.file_id == "f_other"));
}

#[test]
fn forensics_stale_orphan_conflicts_dedup_reclaim_plan_and_csv_safety_unit() {
    use gdrive_desktop_core::{
        analyze_storage_forensics, is_rendered_csv_cell_formula_safe, render_reclaim_plan_csv,
        ConflictRecord, DbItemRecord, DriveFile, ForensicsOptions, OrphanConflictReason, SyncDb,
    };

    let mut db = SyncDb::open_in_memory().unwrap();
    let now_epoch = 1_796_860_800i64; // 2026-12-10T00:00:00Z
    let old_iso = "2026-01-01T00:00:00Z";
    let recent_iso = "2026-12-01T00:00:00Z";

    // File 1: Canonical recent active file.
    let f_canon = DbItemRecord::from_drive_file(
        &DriveFile::regular("f_canon", "Plan.pdf", "md5_plan")
            .with_size(10_000)
            .with_modified_time(recent_iso),
        Some("My Drive/Plan.pdf".into()),
        0,
        None,
    );
    // File 2: SIMULTANEOUSLY an exact duplicate of f_canon, stale (>90 days), AND an orphaned `.conflict` copy!
    let f_triple = DbItemRecord::from_drive_file(
        &DriveFile::regular("f_triple", "=Plan.pdf.conflict", "md5_plan")
            .with_size(10_000)
            .with_modified_time(old_iso),
        Some("My Drive/=Plan.pdf.conflict".into()),
        0,
        None,
    );
    // File 3: Untracked orphan conflict copy with unique bytes (4000 bytes).
    let f_untracked = DbItemRecord::from_drive_file(
        &DriveFile::regular("f_untracked", "Notes (conflict copy f9).md", "md5_uniq_c")
            .with_size(4_000)
            .with_modified_time(recent_iso),
        Some("My Drive/Notes (conflict copy f9).md".into()),
        0,
        None,
    );
    // File 4: Old mtime, BUT recently accessed -> must NOT be flagged stale!
    let mut f_touched = DbItemRecord::from_drive_file(
        &DriveFile::regular("f_touched", "Archive.zip", "md5_arch")
            .with_size(7_000)
            .with_modified_time(old_iso),
        Some("My Drive/Archive.zip".into()),
        0,
        None,
    );
    f_touched.last_accessed_ns = (now_epoch - 5 * 86_400) * 1_000_000_000;

    // File 5: Truly stale unique file (3000 bytes).
    let f_stale = DbItemRecord::from_drive_file(
        &DriveFile::regular("f_stale", "+OldDump.bin", "md5_old")
            .with_size(3_000)
            .with_modified_time(old_iso),
        Some("My Drive/+OldDump.bin".into()),
        0,
        None,
    );
    // File 6: Resolved conflict leftover tracked in `conflicts` table (2000 bytes).
    let f_resolved = DbItemRecord::from_drive_file(
        &DriveFile::regular("f_resolved", "Spec.conflict.md", "md5_res")
            .with_size(2_000)
            .with_modified_time(recent_iso),
        Some("My Drive/Spec.conflict.md".into()),
        0,
        None,
    );

    db.upsert_items_tx(&[
        f_canon,
        f_triple,
        f_untracked,
        f_touched,
        f_stale,
        f_resolved,
    ])
    .unwrap();
    db.upsert_conflict(&ConflictRecord {
        conflict_id: "c_res".into(),
        file_id: "f_canon".into(),
        conflict_copy_file_id: Some("f_resolved".into()),
        original_name: "Spec.md".into(),
        local_rel_path: "My Drive/Spec.md".into(),
        conflict_copy_rel_path: "My Drive/Spec.conflict.md".into(),
        reason: "edit_edit".into(),
        local_md5: Some("md5_res".into()),
        remote_md5: Some("md5_plan".into()),
        detected_at_ns: 1,
        resolved: true,
        resolution_strategy: Some("keep-remote".into()),
        resolved_at_ns: Some(2),
    })
    .unwrap();

    let opts = ForensicsOptions {
        stale_days: Some(90),
        now_epoch_secs: Some(now_epoch),
        ..ForensicsOptions::default()
    };
    let report = analyze_storage_forensics(&db, None, &opts).unwrap();

    // f_touched excluded from stale because last_accessed_ns is 5 days ago!
    assert_eq!(report.stale_file_count, 2); // f_triple + f_stale
    assert_eq!(report.stale_total_bytes, 13_000);
    assert_eq!(report.orphan_conflict_count, 3);
    assert!(report.orphan_conflicts.iter().any(|c| {
        c.file_id == "f_triple" && c.reason == OrphanConflictReason::IdenticalToCanonical
    }));
    assert!(report.orphan_conflicts.iter().any(|c| {
        c.file_id == "f_resolved" && c.reason == OrphanConflictReason::ResolvedConflictLeftover
    }));

    // Zero double-counting check: f_triple (10_000) + f_untracked (4_000) + f_resolved (2_000) + f_stale (3_000) = 19_000!
    let plan = report.reclaim_plan.as_ref().unwrap();
    assert_eq!(plan.total_reclaimable_bytes, 19_000);
    assert_eq!(plan.safe_auto_reclaim_bytes, 12_000); // f_triple (10_000) + f_resolved (2_000)
    let triple_act = plan
        .actions
        .iter()
        .find(|a| a.file_id == "f_triple")
        .unwrap();
    assert!(triple_act.tags.contains(&"exact_duplicate".to_string()));
    assert!(triple_act.tags.contains(&"orphan_conflict".to_string()));
    assert!(triple_act.tags.contains(&"stale".to_string()));

    // CSV formula-injection neutralization check!
    let csv = render_reclaim_plan_csv(plan);
    assert!(csv.contains("\"'+OldDump.bin\"") || csv.contains("My Drive/+OldDump.bin"));
    for line in csv.lines().skip(1) {
        for cell in line.split(',') {
            assert!(
                is_rendered_csv_cell_formula_safe(cell),
                "unsafe cell in reclaim CSV: {cell}"
            );
        }
    }
}

#[test]
fn forensics_scale_100k_sqlite_scan_speed_unit() {
    use gdrive_desktop_core::{analyze_storage_forensics, ForensicsOptions, SyncDb, MIME_FOLDER};
    use rusqlite::{params, Connection};
    use std::time::Instant;
    use tempfile::TempDir;

    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("scale_100k.db");
    {
        let _db = SyncDb::open(&db_path).unwrap();
    }
    {
        let mut conn = Connection::open(&db_path).unwrap();
        let tx = conn.transaction().unwrap();
        let mut stmt = tx
            .prepare(
                "INSERT INTO items (
                    file_id, parent_id, drive_id, remote_name, local_rel_path,
                    mime_type, md5_checksum, size, mtime_ns, modified_time,
                    trashed, residency, last_accessed_ns, cached_bytes, locally_dirty
                 ) VALUES (?1, ?2, NULL, ?3, ?4, ?5, ?6, ?7, 0, ?8, 0, 'cached', 0, ?7, 0)",
            )
            .unwrap();
        for d in 0..1_000usize {
            let name = format!("Folder_{d:04}");
            let path = format!("My Drive/Group_{:02}/{name}", d % 20);
            stmt.execute(params![
                format!("dir_{d:04}"),
                Option::<String>::None,
                name,
                path,
                MIME_FOLDER,
                Option::<String>::None,
                0i64,
                "2026-11-01T00:00:00Z"
            ])
            .unwrap();
        }
        for i in 0..99_000usize {
            let d = i % 1_000;
            let (name, md5, size, mtime) = if (1..=1_000).contains(&i) {
                let p = (i - 1) / 2;
                (
                    format!("dup_{i:04}.bin"),
                    format!("md5_p_{p:04}"),
                    100_000i64,
                    "2026-12-01T00:00:00Z",
                )
            } else if (1_001..=11_000).contains(&i) {
                (
                    format!("stale_{i:06}.dat"),
                    format!("md5_u_{i:06}"),
                    2_048i64,
                    "2025-01-15T00:00:00Z",
                )
            } else {
                (
                    format!("file_{i:06}.bin"),
                    format!("md5_u_{i:06}"),
                    4_096i64 + (i as i64 % 512),
                    "2026-11-20T00:00:00Z",
                )
            };
            let path = format!("My Drive/Group_{:02}/Folder_{d:04}/{name}", d % 20);
            stmt.execute(params![
                format!("f_{i:06}"),
                Some(format!("dir_{d:04}")),
                name,
                path,
                "application/octet-stream",
                Some(md5),
                size,
                mtime
            ])
            .unwrap();
        }
        drop(stmt);
        tx.commit().unwrap();
    }

    let db = SyncDb::open(&db_path).unwrap();
    let opts = ForensicsOptions {
        top_n: 20,
        include_duplicates: true,
        include_near_duplicates: false,
        stale_days: Some(90),
        include_conflicts: true,
        build_reclaim_plan: true,
        now_epoch_secs: Some(1_796_860_800),
        ..ForensicsOptions::default()
    };
    let _warm = analyze_storage_forensics(&db, None, &opts).unwrap();
    let mut best_ms = f64::MAX;
    for _ in 0..5 {
        let t0 = Instant::now();
        let rep = analyze_storage_forensics(&db, None, &opts).unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if ms < best_ms {
            best_ms = ms;
        }
        assert_eq!(rep.total_items_scanned, 100_000);
        assert_eq!(rep.exact_duplicate_cluster_count, 500);
        assert_eq!(rep.stale_file_count, 10_000);
    }
    eprintln!("100k forensics best scan time: {best_ms:.2} ms");
}

use gdrive_desktop_core::{
    md5_hex, DiskSyncClient, DriveFile, DriveHttpClient, DriveHttpConfig, FileMetadataPatch,
    GDriveError, SharedDrive, ShortcutResolution, SyncPlanConfig, TreeConfig, WorkspacePolicy,
    WorkspaceStub, MIME_GOOGLE_DOC, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES, MIN_CHUNK_GRANULARITY,
    MY_DRIVE_TOKEN_KEY,
};
use gdrive_desktop_parity::LiveMockDriveServer;
use std::fs;
use tempfile::TempDir;

fn fast_http_client(base_url: &str, chunk_size: u64) -> DriveHttpClient {
    let mut cfg = DriveHttpConfig::with_base_url(base_url);
    cfg.chunk_size = chunk_size;
    cfg.initial_backoff_ms = 5;
    cfg.max_backoff_ms = 40;
    cfg.max_retries = 6;
    DriveHttpClient::new(cfg).expect("valid HTTP config")
}

#[test]
fn two_client_duplicate_sibling_filenames_materialize_safely_on_both_disks() {
    let server = LiveMockDriveServer::start().expect("start mock Drive v3 server");

    let folder = DriveFile::folder("dir_reports", "Reports");
    let file_a = DriveFile::regular("f1", "Report.pdf", "").with_parent("dir_reports");
    let file_b = DriveFile::regular("f2", "Report.pdf", "").with_parent("dir_reports");
    let body_a = b"Q1 Report - Version Alpha (file f1)".to_vec();
    let body_b = b"Q1 Report - Version Beta (file f2)".to_vec();

    server.seed_file(folder, Vec::new());
    server.seed_file(file_a, body_a.clone());
    server.seed_file(file_b, body_b.clone());

    let tmp_a = TempDir::new().expect("tempdir a");
    let tmp_b = TempDir::new().expect("tempdir b");
    let dir_a = tmp_a.path().join("client_a");
    let dir_b = tmp_b.path().join("client_b");
    let db_a = tmp_a.path().join("client_a.db");
    let db_b = tmp_b.path().join("client_b.db");

    let mut client_a = DiskSyncClient::open(
        &dir_a,
        &db_a,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .expect("open client A");
    let mut client_b = DiskSyncClient::open(
        &dir_b,
        &db_b,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .expect("open client B");

    assert_eq!(client_a.db().journal_mode().unwrap().to_lowercase(), "wal");
    assert_eq!(client_b.db().journal_mode().unwrap().to_lowercase(), "wal");

    let rep_a = client_a.sync_once().expect("sync client A");
    let rep_b = client_b.sync_once().expect("sync client B");
    assert_eq!(rep_a.downloads, 2);
    assert_eq!(rep_b.downloads, 2);

    // Both disks must contain BOTH distinct files without overwriting each other.
    for dir in [&dir_a, &dir_b] {
        let p1 = dir.join("Reports/Report.pdf");
        let p2 = dir.join("Reports/Report (f2).pdf");
        assert!(p1.is_file(), "missing {}", p1.display());
        assert!(p2.is_file(), "missing {}", p2.display());
        assert_eq!(fs::read(&p1).unwrap(), body_a);
        assert_eq!(fs::read(&p2).unwrap(), body_b);
    }

    // Both SQLite WAL DBs must index both fileIds to their exact disambiguated paths.
    for client in [&client_a, &client_b] {
        let rec1 = client.db().get_item("f1").unwrap().expect("f1 in db");
        let rec2 = client.db().get_item("f2").unwrap().expect("f2 in db");
        assert_eq!(rec1.remote_name, "Report.pdf");
        assert_eq!(rec2.remote_name, "Report.pdf");
        assert_eq!(rec1.local_rel_path.as_deref(), Some("Reports/Report.pdf"));
        assert_eq!(
            rec2.local_rel_path.as_deref(),
            Some("Reports/Report (f2).pdf")
        );
    }

    // Follow-up syncs must be clean no-ops.
    assert_eq!(client_a.sync_once().unwrap().actions_planned, 0);
    assert_eq!(client_b.sync_once().unwrap().actions_planned, 0);
}

#[test]
fn two_client_forced_crash_mid_resumable_upload_recovers_via_308_probe() {
    let server = LiveMockDriveServer::start().expect("start mock server");

    let tmp_a = TempDir::new().expect("tempdir a");
    let tmp_b = TempDir::new().expect("tempdir b");
    let dir_a = tmp_a.path().join("client_a");
    let dir_b = tmp_b.path().join("client_b");
    let db_a = tmp_a.path().join("client_a.db");
    let db_b = tmp_b.path().join("client_b.db");

    fs::create_dir_all(&dir_a).unwrap();
    // Create a 600 KiB deterministic binary payload -> 3 chunks at 256 KiB granularity (256+256+88 KiB).
    let payload: Vec<u8> = (0..(600 * 1024))
        .map(|i| ((i * 31 + 17) % 251) as u8)
        .collect();
    let expected_md5 = md5_hex(&payload);
    fs::write(dir_a.join("BigArchive.bin"), &payload).unwrap();

    // 1. Run client A with forced crash after 1 chunk (256 KiB uploaded).
    {
        let mut client_a = DiskSyncClient::open(
            &dir_a,
            &db_a,
            fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
            SyncPlanConfig {
                tree_config: TreeConfig::default(),
                chunk_size_bytes: MIN_CHUNK_GRANULARITY,
            },
        )
        .expect("open client A");

        let err = client_a
            .sync_once_with_crash(Some(1))
            .expect_err("expected simulated crash after 1 chunk");
        assert!(
            matches!(err, GDriveError::SimulatedCrash { chunks_uploaded: 1 }),
            "unexpected error: {err:?}"
        );

        // Verify pending resumable session survived in SQLite with exact offset = 256 KiB!
        let sessions = client_a.db().list_upload_sessions().unwrap();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].uploaded_bytes, MIN_CHUNK_GRANULARITY);
        assert_eq!(sessions[0].total_size, payload.len() as u64);
    }
    // Client A process dropped completely! Server must NOT yet have finalized the file.
    assert!(server.snapshot_files().is_empty());
    assert!(server.resumable_308_count() >= 1);

    // 2. Restart a brand-new client A instance from the same disk + SQLite WAL DB!
    let mut client_a_restarted = DiskSyncClient::open(
        &dir_a,
        &db_a,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig {
            tree_config: TreeConfig::default(),
            chunk_size_bytes: MIN_CHUNK_GRANULARITY,
        },
    )
    .expect("reopen client A");

    let report_a = client_a_restarted
        .sync_once()
        .expect("resume and complete upload");
    assert_eq!(report_a.uploads, 1);
    assert!(
        server.status_probe_count() >= 1,
        "client must have sent Content-Range: bytes */total status probe after crash"
    );
    assert!(
        client_a_restarted
            .db()
            .list_upload_sessions()
            .unwrap()
            .is_empty(),
        "completed resumable session must be deleted from SQLite"
    );

    // Verify server received the exact file with matching MD5!
    let server_files = server.snapshot_files();
    assert_eq!(server_files.len(), 1);
    let uploaded_file = server_files.values().next().unwrap();
    assert_eq!(uploaded_file.name, "BigArchive.bin");
    assert_eq!(
        uploaded_file.md5_checksum.as_deref(),
        Some(expected_md5.as_str())
    );
    assert_eq!(
        server.get_content(&uploaded_file.id).as_deref(),
        Some(payload.as_slice())
    );

    // 3. Client B syncs over live HTTP and downloads the exact 600 KiB payload!
    let mut client_b = DiskSyncClient::open(
        &dir_b,
        &db_b,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .expect("open client B");
    let report_b = client_b.sync_once().expect("sync client B");
    assert_eq!(report_b.downloads, 1);
    let downloaded = fs::read(dir_b.join("BigArchive.bin")).unwrap();
    assert_eq!(downloaded.len(), payload.len());
    assert_eq!(md5_hex(&downloaded), expected_md5);
}

#[test]
fn two_client_remote_trash_vs_local_edit_preserves_edits_without_data_loss() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.seed_file(
        DriveFile::regular("doc_notes", "Notes.txt", ""),
        b"initial synced notes v1".to_vec(),
    );

    let tmp_a = TempDir::new().expect("tempdir a");
    let tmp_b = TempDir::new().expect("tempdir b");
    let dir_a = tmp_a.path().join("client_a");
    let dir_b = tmp_b.path().join("client_b");
    let db_a = tmp_a.path().join("client_a.db");
    let db_b = tmp_b.path().join("client_b.db");

    let mut client_a = DiskSyncClient::open(
        &dir_a,
        &db_a,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    let mut client_b = DiskSyncClient::open(
        &dir_b,
        &db_b,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();

    // Both clients sync initial version.
    client_a.sync_once().unwrap();
    client_b.sync_once().unwrap();
    assert_eq!(
        fs::read_to_string(dir_a.join("Notes.txt")).unwrap(),
        "initial synced notes v1"
    );
    assert_eq!(
        fs::read_to_string(dir_b.join("Notes.txt")).unwrap(),
        "initial synced notes v1"
    );

    // Client B deletes Notes.txt locally and syncs -> trashes `doc_notes` remotely via PATCH!
    fs::remove_file(dir_b.join("Notes.txt")).unwrap();
    client_b.sync_once().unwrap();
    assert!(server.snapshot_files()["doc_notes"].trashed);

    // Meanwhile, Client A edited Notes.txt offline with critical new text!
    let critical_edit = "CRITICAL LOCAL EDITS THAT MUST NEVER BE LOST";
    fs::write(dir_a.join("Notes.txt"), critical_edit).unwrap();

    // Client A syncs -> MUST preserve local edits in a conflict copy and upload to Drive!
    let rep_a = client_a.sync_once().unwrap();
    assert_eq!(rep_a.conflicts_preserved, 1);
    let conflict_name = "Notes (conflict copy doc_notes).txt";
    assert_eq!(
        fs::read_to_string(dir_a.join(conflict_name)).unwrap(),
        critical_edit
    );

    // Client B syncs -> receives Client A's preserved conflict copy on disk!
    let rep_b = client_b.sync_once().unwrap();
    assert_eq!(rep_b.downloads, 1);
    assert_eq!(
        fs::read_to_string(dir_b.join(conflict_name)).unwrap(),
        critical_edit
    );

    // Both clients converge cleanly with 0 pending actions.
    assert_eq!(client_a.sync_once().unwrap().actions_planned, 0);
    assert_eq!(client_b.sync_once().unwrap().actions_planned, 0);
}

#[test]
fn two_client_workspace_stub_vs_export_shared_drives_and_circular_shortcuts() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.set_forced_page_size(Some(2)); // Exercise multi-page changes.list pagination!

    server.register_shared_drive(SharedDrive {
        id: "sd_eng".into(),
        name: "Engineering".into(),
    });
    server.register_shared_drive(SharedDrive {
        id: "sd_fin".into(),
        name: "Finance".into(),
    });

    // My Drive Workspace Docs + Circular Shortcuts
    server.seed_file(
        DriveFile::regular("ws_doc", "Architecture", "").with_mime_type(MIME_GOOGLE_DOC),
        b"Architecture specification body".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("ws_sheet", "Budget2026", "")
            .with_mime_type(MIME_GOOGLE_SHEET)
            .with_drive("sd_fin")
            .with_parent("sd_fin"),
        b"Q1=100,Q2=200".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("ws_slides", "Roadmap", "")
            .with_mime_type(MIME_GOOGLE_SLIDES)
            .with_drive("sd_eng")
            .with_parent("sd_eng"),
        b"Slide 1: Pass 2".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("eng_bin", "Spec.pdf", "")
            .with_drive("sd_eng")
            .with_parent("sd_eng"),
        b"engineering-pdf-bytes".to_vec(),
    );
    server.seed_file(
        DriveFile::shortcut("sc_loop_a", "LoopA", "sc_loop_b", None),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::shortcut("sc_loop_b", "LoopB", "sc_loop_a", None),
        Vec::new(),
    );

    let tmp_stub = TempDir::new().expect("tempdir stub client");
    let tmp_export = TempDir::new().expect("tempdir export client");
    let dir_stub = tmp_stub.path().join("client_stub");
    let dir_export = tmp_export.path().join("client_export");

    // Client A: default StubLink mode (.gdoc / .gsheet / .gslides JSON stubs).
    let mut client_stub = DiskSyncClient::open(
        &dir_stub,
        tmp_stub.path().join("stub.db"),
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();

    // Client B: Office Export mode (.docx / .xlsx / .pptx via Drive v3 /export endpoint).
    let mut client_export = DiskSyncClient::open(
        &dir_export,
        tmp_export.path().join("export.db"),
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig {
            tree_config: TreeConfig {
                workspace_policy: WorkspacePolicy::office_export(),
                ..TreeConfig::default()
            },
            ..SyncPlanConfig::default()
        },
    )
    .unwrap();

    let rep_stub = client_stub.sync_once().unwrap();
    let rep_export = client_export.sync_once().unwrap();
    assert!(rep_stub.downloads >= 5);
    assert!(rep_export.downloads >= 5);

    // Verify per-drive startPageTokens persisted in SQLite (My Drive + sd_eng + sd_fin).
    let tokens = client_stub.db().list_page_tokens().unwrap();
    assert!(tokens.contains_key(MY_DRIVE_TOKEN_KEY));
    assert!(tokens.contains_key("sd_eng"));
    assert!(tokens.contains_key("sd_fin"));

    // Verify Client A materialized JSON stubs inside isolated My Drive & Shared Drives roots.
    let gdoc_raw = fs::read_to_string(dir_stub.join("My Drive/Architecture.gdoc")).unwrap();
    let gdoc_stub: WorkspaceStub = serde_json::from_str(&gdoc_raw).unwrap();
    assert_eq!(gdoc_stub.doc_id, "ws_doc");
    assert!(gdoc_stub.url.contains("docs.google.com/document/d/ws_doc"));

    let gsheet_raw =
        fs::read_to_string(dir_stub.join("Shared Drives/Finance/Budget2026.gsheet")).unwrap();
    let gsheet_stub: WorkspaceStub = serde_json::from_str(&gsheet_raw).unwrap();
    assert_eq!(gsheet_stub.doc_id, "ws_sheet");

    // Verify Client B exported real .docx / .xlsx / .pptx payloads via /drive/v3/files/{id}/export!
    let docx_bytes = fs::read_to_string(dir_export.join("My Drive/Architecture.docx")).unwrap();
    assert!(docx_bytes.contains("wordprocessingml.document"));
    assert!(docx_bytes.contains("Architecture specification body"));

    let xlsx_bytes =
        fs::read_to_string(dir_export.join("Shared Drives/Finance/Budget2026.xlsx")).unwrap();
    assert!(xlsx_bytes.contains("spreadsheetml.sheet"));
    assert!(xlsx_bytes.contains("Q1=100,Q2=200"));

    let pptx_bytes =
        fs::read_to_string(dir_export.join("Shared Drives/Engineering/Roadmap.pptx")).unwrap();
    assert!(pptx_bytes.contains("presentationml.presentation"));
    assert!(pptx_bytes.contains("Slide 1: Pass 2"));

    // Verify Shared Drive binary file materialized cleanly in Engineering Shared Drive on both disks.
    assert_eq!(
        fs::read(dir_stub.join("Shared Drives/Engineering/Spec.pdf")).unwrap(),
        b"engineering-pdf-bytes"
    );
    assert_eq!(
        fs::read(dir_export.join("Shared Drives/Engineering/Spec.pdf")).unwrap(),
        b"engineering-pdf-bytes"
    );

    // Verify circular shortcuts terminated cleanly with Cycle descriptors on disk (zero loops).
    let loop_a_raw = fs::read_to_string(dir_stub.join("My Drive/LoopA")).unwrap();
    let loop_a_res: ShortcutResolution = serde_json::from_str(&loop_a_raw).unwrap();
    assert!(
        matches!(loop_a_res, ShortcutResolution::Cycle { ref chain } if chain.len() == 3),
        "expected 3-element cycle chain, got {loop_a_res:?}"
    );
}

#[test]
fn http_client_exponential_backoff_recovers_from_403_429_and_503() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.seed_file(
        DriveFile::regular("f_ok", "Hello.txt", ""),
        b"survived rate limiting".to_vec(),
    );

    // Inject Drive v3 403 userRateLimitExceeded, 429 Too Many Requests, and 503 Service Unavailable.
    server.inject_fault(
        403,
        r#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"}]}}"#,
        None,
    );
    server.inject_fault(
        429,
        r#"{"error":{"code":429,"message":"rate limit"}}"#,
        None,
    );
    server.inject_fault(
        503,
        r#"{"error":{"code":503,"message":"backend transient"}}"#,
        None,
    );

    let http = fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY);
    let meta = http
        .get_file_metadata("f_ok")
        .expect("should succeed after 3 retries");
    assert_eq!(meta.name, "Hello.txt");
    assert_eq!(http.retries_performed(), 3);
    assert_eq!(server.faults_served_count(), 3);
}

#[test]
fn http_streaming_download_rejects_corrupted_md5_without_leaving_partial_file() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    let seeded = server.seed_file(
        DriveFile::regular("f_bad", "Payload.bin", ""),
        b"original clean bytes".to_vec(),
    );
    server.set_corrupt_download(Some("f_bad".to_string()));

    let http = fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY);
    let tmp = TempDir::new().unwrap();
    let dest = tmp.path().join("Payload.bin");

    let err = http
        .download_file_to_path("f_bad", &dest, seeded.md5_checksum.as_deref())
        .expect_err("corrupted download must fail MD5 verification");
    assert!(matches!(err, GDriveError::ChecksumMismatch { .. }));
    assert!(
        !dest.exists(),
        "corrupted download must never materialize at destination path"
    );
}

#[test]
fn http_patch_rename_move_and_trash_roundtrip() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.seed_file(DriveFile::folder("dir_a", "Inbox"), Vec::new());
    server.seed_file(DriveFile::folder("dir_b", "Archive"), Vec::new());
    server.seed_file(
        DriveFile::regular("f1", "Draft.txt", "").with_parent("dir_a"),
        b"draft content".to_vec(),
    );

    let http = fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY);
    let start_tok = http.get_start_page_token(None).unwrap();

    // Rename + move from dir_a -> dir_b via PATCH.
    let patched = http
        .patch_file_metadata(
            "f1",
            &FileMetadataPatch {
                name: Some("Final.txt".to_string()),
                add_parents: vec!["dir_b".to_string()],
                remove_parents: vec!["dir_a".to_string()],
                ..FileMetadataPatch::default()
            },
        )
        .unwrap();
    assert_eq!(patched.name, "Final.txt");
    assert_eq!(patched.parents, vec!["dir_b".to_string()]);
    assert!(!patched.trashed);

    // Trash via PATCH.
    let trashed = http
        .patch_file_metadata(
            "f1",
            &FileMetadataPatch {
                trashed: Some(true),
                ..FileMetadataPatch::default()
            },
        )
        .unwrap();
    assert!(trashed.trashed);

    // Confirm both mutations appear in changes.list after start_tok.
    let fetched = http.list_all_changes(&start_tok, None, Some(1)).unwrap();
    assert_eq!(fetched.changes.len(), 2);
    assert_eq!(fetched.pages_fetched, 2);
}

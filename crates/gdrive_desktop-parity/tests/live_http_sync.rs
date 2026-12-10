use gdrive_desktop_core::{
    md5_hex, DiskSyncClient, DriveFile, DriveHttpClient, DriveHttpConfig, FileCapabilities,
    FileMetadataPatch, GDriveError, SharedDrive, SharedDriveRole, ShortcutResolution,
    SyncPlanConfig, TreeConfig, WatchConfig, WatchDaemon, WorkspacePolicy, WorkspaceStub,
    LOCAL_COPIES_DIR_NAME, MIME_GOOGLE_DOC, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES,
    MIN_CHUNK_GRANULARITY, MY_DRIVE_TOKEN_KEY,
};
use gdrive_desktop_parity::LiveMockDriveServer;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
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
                ..SyncPlanConfig::default()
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
            ..SyncPlanConfig::default()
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

    server.register_shared_drive(SharedDrive::new("sd_eng", "Engineering"));
    server.register_shared_drive(SharedDrive::new("sd_fin", "Finance"));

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

#[test]
fn live_watch_daemon_atomic_editor_save_uploads_cleanly_to_second_client() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();
    let dir_a = tmp_a.path().join("client_a");
    let dir_b = tmp_b.path().join("client_b");
    let db_a = tmp_a.path().join("client_a.db");
    let db_b = tmp_b.path().join("client_b.db");

    let client_a = DiskSyncClient::open(
        &dir_a,
        &db_a,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let watch_cfg = WatchConfig {
        debounce_ms: 80,
        max_batch_wait_ms: 400,
        remote_poll_interval_ms: 5_000,
        poll_fallback_interval_ms: 60,
        use_poll_fallback: false,
        sync_on_start: true,
        flush_on_shutdown: true,
        max_sync_cycles: None,
        max_duration_ms: Some(5_000),
    };

    let dir_a_writer = dir_a.clone();
    let daemon_thread = thread::spawn(move || {
        let mut daemon = WatchDaemon::new(client_a, watch_cfg);
        daemon.run_until(stop_bg)
    });

    // Give the watcher thread a moment to initialize and complete startup sync.
    thread::sleep(Duration::from_millis(120));

    // Simulate an atomic editor save (Vim/VSCode/JetBrains style):
    // 1. Write transient swap + temp files (must NOT be uploaded!)
    fs::write(dir_a_writer.join(".Design.md.swp"), b"vim-swap-junk").unwrap();
    fs::write(dir_a_writer.join("Design.md.tmp"), b"draft v1").unwrap();
    fs::write(dir_a_writer.join("Design.md.tmp"), b"final atomic save v2").unwrap();
    // 2. Atomically rename temp file into final target filename.
    fs::rename(
        dir_a_writer.join("Design.md.tmp"),
        dir_a_writer.join("Design.md"),
    )
    .unwrap();

    // Wait for debounce window + upload, then signal graceful shutdown.
    let mut synced = false;
    for _ in 0..40 {
        if server
            .snapshot_files()
            .values()
            .any(|f| f.name == "Design.md")
        {
            synced = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    stop.store(true, Ordering::SeqCst);

    let report = daemon_thread
        .join()
        .unwrap()
        .expect("daemon exited cleanly");
    assert!(synced, "watch daemon must upload atomic save Design.md");
    assert_eq!(report.shutdown_reason, "graceful_signal");
    assert!(report.total_uploads >= 1);

    // Transient .swp / .tmp files must NEVER have been uploaded to Drive!
    let srv_names: Vec<String> = server
        .snapshot_files()
        .values()
        .map(|f| f.name.clone())
        .collect();
    assert_eq!(srv_names, vec!["Design.md".to_string()]);

    // Client B pulls and receives the exact final atomic save bytes!
    let mut client_b = DiskSyncClient::open(
        &dir_b,
        &db_b,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    client_b.sync_once().unwrap();
    assert_eq!(
        fs::read_to_string(dir_b.join("Design.md")).unwrap(),
        "final atomic save v2"
    );
}

#[test]
fn live_watch_daemon_poll_fallback_detects_remote_changes_with_zero_echo() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("watched");
    let db = tmp.path().join("watched.db");

    let client = DiskSyncClient::open(
        &dir,
        &db,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let watch_cfg = WatchConfig {
        debounce_ms: 60,
        max_batch_wait_ms: 250,
        remote_poll_interval_ms: 100,
        poll_fallback_interval_ms: 60,
        use_poll_fallback: true,
        sync_on_start: true,
        flush_on_shutdown: true,
        max_sync_cycles: None,
        max_duration_ms: Some(4_000),
    };

    let daemon_thread = thread::spawn(move || {
        let mut daemon = WatchDaemon::new(client, watch_cfg);
        daemon.run_until(stop_bg)
    });

    thread::sleep(Duration::from_millis(80));
    // Remote peer uploads a new file directly to the Drive server.
    server.seed_file(
        DriveFile::regular("f_rem", "RemotePush.txt", ""),
        b"pushed from cloud".to_vec(),
    );

    let target = dir.join("RemotePush.txt");
    let mut downloaded = false;
    for _ in 0..40 {
        if target.is_file() {
            downloaded = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    stop.store(true, Ordering::SeqCst);

    let report = daemon_thread
        .join()
        .unwrap()
        .expect("poll fallback daemon ok");
    assert!(downloaded, "watch daemon must download remote file on poll");
    assert_eq!(report.watcher_backend, "poll_fallback");
    assert_eq!(report.total_downloads, 1);
    assert_eq!(
        report.total_uploads, 0,
        "download must not echo back as upload"
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "pushed from cloud");
}

#[test]
fn live_readonly_shared_drive_preserves_edits_and_avoids_403_loop() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "CompanyPolicies").with_role(SharedDriveRole::Reader),
    );
    server.seed_file(
        DriveFile::regular("f_policy", "Policy.txt", "")
            .with_drive("sd_ro")
            .with_parent("sd_ro")
            .with_role(SharedDriveRole::Reader),
        b"official canonical policy v1".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_sec", "Security.txt", "")
            .with_drive("sd_ro")
            .with_parent("sd_ro")
            .with_role(SharedDriveRole::Reader),
        b"official security rules".to_vec(),
    );

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("client");
    let db = tmp.path().join("client.db");

    let mut client = DiskSyncClient::open(
        &dir,
        &db,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    client.sync_once().unwrap();

    let policy_path = dir.join("Shared Drives/CompanyPolicies/Policy.txt");
    let sec_path = dir.join("Shared Drives/CompanyPolicies/Security.txt");
    let extra_path = dir.join("Shared Drives/CompanyPolicies/UnauthorizedNote.txt");

    // Local user edits read-only Policy.txt, deletes read-only Security.txt, and creates a new file.
    fs::write(&policy_path, b"my local annotations on policy").unwrap();
    fs::remove_file(&sec_path).unwrap();
    fs::write(&extra_path, b"local draft inside readonly drive").unwrap();

    let rep = client.sync_once().unwrap();
    // Proactive capability enforcement: ZERO 403 HTTP errors sent to server!
    assert_eq!(server.permission_denied_count(), 0);
    assert_eq!(rep.uploads, 0);
    assert_eq!(rep.readonly_violations, 3);
    assert_eq!(rep.conflicts_preserved, 2);

    // Canonical read-only files are restored cleanly on disk!
    assert_eq!(
        fs::read_to_string(&policy_path).unwrap(),
        "official canonical policy v1"
    );
    assert_eq!(
        fs::read_to_string(&sec_path).unwrap(),
        "official security rules"
    );
    assert!(!extra_path.exists());

    // User's local edits are safely preserved inside `.gdrive-local-copies/` (zero data loss!).
    let preserved_edit = dir.join(format!(
        "{LOCAL_COPIES_DIR_NAME}/Shared Drives/CompanyPolicies/Policy (conflict copy f_policy).txt"
    ));
    assert_eq!(
        fs::read_to_string(&preserved_edit).unwrap(),
        "my local annotations on policy"
    );

    // SQLite audit_log recorded all read-only enforcements!
    let audits = client.db().list_audit_events().unwrap();
    assert!(audits.iter().any(|e| e.event_kind == "read_only_enforced"));

    // Next sync is a clean 0-action no-op (zero retry loop!).
    let rep2 = client.sync_once().unwrap();
    assert_eq!(rep2.actions_planned, 0);
    assert_eq!(server.permission_denied_count(), 0);
}

#[test]
fn live_dynamic_server_403_permission_downgrade_recovers_without_data_loss() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.register_shared_drive(
        SharedDrive::new("sd_dyn", "TeamDocs").with_role(SharedDriveRole::Writer),
    );
    server.seed_file(
        DriveFile::regular("f_doc", "Plan.txt", "")
            .with_drive("sd_dyn")
            .with_parent("sd_dyn")
            .with_role(SharedDriveRole::Writer),
        b"v1-writable".to_vec(),
    );

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("client");
    let db = tmp.path().join("client.db");

    let mut client = DiskSyncClient::open(
        &dir,
        &db,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    client.sync_once().unwrap();

    // Admin downgrades the user to Reader on the server WITHOUT pushing a change event first!
    server.set_shared_drive_role("sd_dyn", SharedDriveRole::Reader);
    server.set_file_capabilities("f_doc", FileCapabilities::read_only());

    // Client thinks it still has Writer permissions and edits Plan.txt locally.
    let plan_path = dir.join("Shared Drives/TeamDocs/Plan.txt");
    fs::write(&plan_path, b"offline edit after downgrade").unwrap();

    // Sync encounters real HTTP 403 insufficientFilePermissions ONCE (no retry loop!),
    // preserves the user's edit safely, restores canonical file, and updates cached capabilities!
    let rep = client.sync_once().unwrap();
    assert_eq!(server.permission_denied_count(), 1);
    assert_eq!(client.http().retries_performed(), 0);
    assert_eq!(rep.readonly_violations, 1);
    assert_eq!(rep.conflicts_preserved, 1);
    assert_eq!(fs::read_to_string(&plan_path).unwrap(), "v1-writable");

    let preserved = dir.join(format!(
        "{LOCAL_COPIES_DIR_NAME}/Shared Drives/TeamDocs/Plan (conflict copy f_doc).txt"
    ));
    assert_eq!(
        fs::read_to_string(&preserved).unwrap(),
        "offline edit after downgrade"
    );

    // Follow-up sync is 0 actions and 0 extra 403s!
    assert_eq!(client.sync_once().unwrap().actions_planned, 0);
    assert_eq!(server.permission_denied_count(), 1);
}

#[test]
fn live_expired_page_token_410_and_400_full_resync_protects_dirty_edits() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.register_shared_drive(SharedDrive::new("sd_ops", "Ops"));
    server.seed_file(
        DriveFile::regular("f_dirty", "WorkInProgress.txt", ""),
        b"baseline-v1".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_sd", "Runbook.txt", "")
            .with_drive("sd_ops")
            .with_parent("sd_ops"),
        b"ops-v1".to_vec(),
    );

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("client");
    let db = tmp.path().join("client.db");

    let mut client = DiskSyncClient::open(
        &dir,
        &db,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    client.sync_once().unwrap();

    // Remote adds a brand-new file AND updates WorkInProgress.txt while client is offline,
    // then expires My Drive's old pageToken with HTTP 410 Gone!
    server.seed_file(
        DriveFile::regular("f_new_remote", "Announcement.txt", ""),
        b"added while offline".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_dirty", "WorkInProgress.txt", ""),
        b"remote-v2-conflict".to_vec(),
    );
    let head_now = server.current_head_token();
    server.expire_tokens_before(None, head_now, 410);

    // Local user also has an unsynced dirty edit on WorkInProgress.txt!
    let wip_path = dir.join("My Drive/WorkInProgress.txt");
    fs::write(&wip_path, b"local-dirty-edit-must-survive-410").unwrap();

    let rep_410 = client.sync_once().unwrap();
    assert!(rep_410.full_resync_triggered);
    assert_eq!(server.expired_token_rejections(), 1);
    assert_eq!(rep_410.conflicts_preserved, 1);

    // Dirty local edit was preserved in conflict copy AND remote v2 + Announcement.txt downloaded!
    assert_eq!(fs::read_to_string(&wip_path).unwrap(), "remote-v2-conflict");
    assert_eq!(
        fs::read_to_string(dir.join("My Drive/WorkInProgress (conflict copy f_dirty).txt"))
            .unwrap(),
        "local-dirty-edit-must-survive-410"
    );
    assert_eq!(
        fs::read_to_string(dir.join("My Drive/Announcement.txt")).unwrap(),
        "added while offline"
    );

    // Next sync resumes normal incremental `changes.list` with ZERO resync!
    let rep_inc = client.sync_once().unwrap();
    assert!(!rep_inc.full_resync_triggered);
    assert_eq!(rep_inc.actions_planned, 0);

    // Now expire the Shared Drive token with HTTP 400 invalidPageToken and add a Shared Drive file!
    server.seed_file(
        DriveFile::regular("f_sd2", "Postmortem.txt", "")
            .with_drive("sd_ops")
            .with_parent("sd_ops"),
        b"ops-v2".to_vec(),
    );
    let head_sd = server.current_head_token();
    server.expire_tokens_before(Some("sd_ops"), head_sd, 400);

    let rep_400 = client.sync_once().unwrap();
    assert!(rep_400.full_resync_triggered);
    assert_eq!(server.expired_token_rejections(), 2);
    assert_eq!(
        fs::read_to_string(dir.join("Shared Drives/Ops/Postmortem.txt")).unwrap(),
        "ops-v2"
    );
    assert!(!client.sync_once().unwrap().full_resync_triggered);
}

#[test]
fn live_malicious_api_filenames_and_local_symlinks_fifo_confined_safely() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.seed_file(
        DriveFile::regular("f_trav", "../../etc/passwd", ""),
        b"harmless-remote-bytes".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_res", "CON.txt", ""),
        b"reserved-name-bytes".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_nul", "bad\0slash/name.txt", ""),
        b"nul-slash-bytes".to_vec(),
    );

    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("sync_root");
    let db = tmp.path().join("sync.db");
    let outside_secret = tmp.path().join("outside_secret.txt");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&outside_secret, b"MUST_NEVER_BE_UPLOADED").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_secret, dir.join("escape_symlink.txt")).unwrap();
        std::os::unix::fs::symlink(&dir, dir.join("cyclic_dir_symlink")).unwrap();
        let _ = std::process::Command::new("mkfifo")
            .arg(dir.join("blocking_fifo"))
            .status();
    }

    let mut client = DiskSyncClient::open(
        &dir,
        &db,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    let rep = client.sync_once().unwrap();
    assert_eq!(rep.downloads, 3);
    assert_eq!(rep.uploads, 0, "symlinks and FIFOs must NEVER be uploaded");

    // All three malicious remote files were sanitized and confined strictly inside `dir`!
    assert_eq!(
        fs::read_to_string(dir.join(".._.._etc_passwd")).unwrap(),
        "harmless-remote-bytes"
    );
    assert_eq!(
        fs::read_to_string(dir.join("_CON.txt")).unwrap(),
        "reserved-name-bytes"
    );
    assert_eq!(
        fs::read_to_string(dir.join("bad_slash_name.txt")).unwrap(),
        "nul-slash-bytes"
    );

    #[cfg(unix)]
    {
        assert!(rep
            .skipped_special_entries
            .contains(&"escape_symlink.txt".to_string()));
        assert!(rep
            .skipped_special_entries
            .contains(&"cyclic_dir_symlink".to_string()));
    }
}

#[test]
fn live_stream_files_hydrate_pin_and_lru_evict_protects_dirty_files() {
    use gdrive_desktop_core::{parse_cloud_stub, sha256_hex, FileResidency, SyncMode};

    let server = LiveMockDriveServer::start().expect("start mock server");
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("stream_root");
    let db = tmp.path().join("stream.db");

    let p_clean = vec![b'C'; 600];
    let p_pin = vec![b'P'; 600];
    let p_dirty = vec![b'D'; 600];
    server.seed_file(
        DriveFile::regular("f_clean", "Clean.bin", ""),
        p_clean.clone(),
    );
    server.seed_file(DriveFile::regular("f_pin", "Pinned.bin", ""), p_pin.clone());
    server.seed_file(DriveFile::regular("f_dirty", "Dirty.bin", ""), p_dirty);

    let mut client = DiskSyncClient::open(
        &root,
        &db,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig {
            sync_mode: SyncMode::StreamFiles,
            ..SyncPlanConfig::default()
        },
    )
    .unwrap();
    client.sync_once().unwrap();
    assert_eq!(client.db().cache_usage_summary().unwrap().stub_count, 3);

    let h = client.hydrate("f_clean", None).unwrap();
    assert_eq!(h.sha256_hex, sha256_hex(&p_clean));
    client.pin_offline("Pinned.bin").unwrap();
    client.hydrate("Dirty.bin", None).unwrap();

    // Unsynced local edit on disk must be detected & protected even with limit=0!
    fs::write(root.join("Dirty.bin"), b"unsynced local edit").unwrap();
    let evict = client.evict_cache(0).unwrap();
    assert_eq!(evict.evicted_file_ids, vec!["f_clean"]);
    assert_eq!(evict.protected_pinned_ids, vec!["f_pin"]);
    assert_eq!(evict.protected_dirty_ids, vec!["f_dirty"]);
    assert!(parse_cloud_stub(&fs::read(root.join("Clean.bin")).unwrap()).is_some());
    assert_eq!(fs::read(root.join("Pinned.bin")).unwrap(), p_pin);
    assert_eq!(
        fs::read_to_string(root.join("Dirty.bin")).unwrap(),
        "unsynced local edit"
    );
    assert_eq!(
        client.db().get_item("f_clean").unwrap().unwrap().residency,
        FileResidency::CloudStub
    );
}

#[test]
fn live_http_range_download_resume_and_version_change_restart() {
    use gdrive_desktop_core::{sha256_hex, DownloadResumeRequest, SyncDb};

    let server = LiveMockDriveServer::start().expect("start mock server");
    let http = fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY);
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("range.db");
    let dest = tmp.path().join("Artifact.bin");
    let part = tmp.path().join(".Artifact.bin.gdrive.part");

    let v1: Vec<u8> = (0..98_304).map(|i| ((i * 19 + 5) % 251) as u8).collect();
    let seeded_v1 = server.seed_file(
        DriveFile::regular("f_art", "Artifact.bin", "").with_version(1),
        v1.clone(),
    );

    let mut db = SyncDb::open(&db_path).unwrap();
    let err = http.download_file_resumable(
        Some(&mut db),
        &DownloadResumeRequest {
            file_id: "f_art".into(),
            dest_path: dest.clone(),
            part_path: Some(part.clone()),
            expected_size: Some(seeded_v1.size),
            expected_version: seeded_v1.version,
            expected_md5: seeded_v1.md5_checksum.clone(),
            expected_sha256: seeded_v1.sha256_checksum.clone(),
            crash_after_bytes: Some(32_768),
        },
    );
    assert!(matches!(
        err,
        Err(GDriveError::SimulatedDownloadCrash {
            bytes_downloaded: 32_768
        })
    ));

    // Resume cleanly via HTTP 206 Partial Content.
    let dl = http
        .download_file_resumable(
            Some(&mut db),
            &DownloadResumeRequest {
                file_id: "f_art".into(),
                dest_path: dest.clone(),
                part_path: Some(part.clone()),
                expected_size: Some(seeded_v1.size),
                expected_version: seeded_v1.version,
                expected_md5: seeded_v1.md5_checksum,
                expected_sha256: seeded_v1.sha256_checksum,
                crash_after_bytes: None,
            },
        )
        .unwrap();
    assert_eq!(dl.resumed_from_offset, 32_768);
    assert!(!dl.restarted_due_to_version_change);
    assert_eq!(dl.sha256_hex, sha256_hex(&v1));
    assert!(server.range_requests_served() >= 1);

    // Now test mid-download version bump forcing a clean restart from byte 0!
    let dest2 = tmp.path().join("ArtifactV2.bin");
    let part2 = tmp.path().join(".ArtifactV2.bin.gdrive.part");
    let _ = http.download_file_resumable(
        Some(&mut db),
        &DownloadResumeRequest {
            file_id: "f_art".into(),
            dest_path: dest2.clone(),
            part_path: Some(part2.clone()),
            expected_size: Some(v1.len() as u64),
            expected_version: Some(1),
            expected_md5: Some(md5_hex(&v1)),
            expected_sha256: Some(sha256_hex(&v1)),
            crash_after_bytes: Some(16_384),
        },
    );
    let v2: Vec<u8> = (0..40_960).map(|i| ((i * 7 + 91) % 251) as u8).collect();
    let seeded_v2 = server.seed_file(
        DriveFile::regular("f_art", "Artifact.bin", "").with_version(2),
        v2.clone(),
    );
    let dl2 = http
        .download_file_resumable(
            Some(&mut db),
            &DownloadResumeRequest {
                file_id: "f_art".into(),
                dest_path: dest2.clone(),
                part_path: Some(part2),
                expected_size: Some(seeded_v2.size),
                expected_version: seeded_v2.version,
                expected_md5: seeded_v2.md5_checksum,
                expected_sha256: seeded_v2.sha256_checksum,
                crash_after_bytes: None,
            },
        )
        .unwrap();
    assert!(dl2.restarted_due_to_version_change);
    assert_eq!(dl2.resumed_from_offset, 0);
    assert_eq!(fs::read(&dest2).unwrap(), v2);
}

#[test]
fn live_oauth2_401_refresh_persists_0600_and_redacts_secrets() {
    use gdrive_desktop_core::{OAuthRefreshConfig, TokenStore};

    let server = LiveMockDriveServer::start().expect("start mock server");
    server.configure_oauth(
        Some("fresh_tok_999".into()),
        Some((
            "rt_init_111".into(),
            "fresh_tok_999".into(),
            Some("rt_rot_222".into()),
        )),
    );
    server.seed_file(DriveFile::regular("f1", "Auth.txt", ""), b"ok".to_vec());

    let tmp = TempDir::new().unwrap();
    let store_path = tmp.path().join("oauth_tokens.json");
    let mut cfg = DriveHttpConfig::with_base_url(server.base_url());
    cfg.access_token = Some("expired_tok_000".into());
    cfg.oauth_refresh = Some(OAuthRefreshConfig {
        token_endpoint: format!("{}/oauth2/v4/token", server.base_url()),
        client_id: "cid".into(),
        client_secret: Some("csec_hidden_xyz".into()),
        refresh_token: Some("rt_init_111".into()),
        token_store_path: Some(store_path.clone()),
        account_id: Some("user@example.com".into()),
    });

    let http = DriveHttpClient::new(cfg).unwrap();
    let files = http.list_all_files(Some(10)).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(http.token_refreshes_performed(), 1);
    assert_eq!(server.unauthorized_401_count(), 1);

    let store = TokenStore::new(&store_path);
    let saved = store.load().unwrap();
    assert_eq!(saved.access_token, "fresh_tok_999");
    assert_eq!(saved.refresh_token.as_deref(), Some("rt_rot_222"));
    #[cfg(unix)]
    assert_eq!(store.file_mode().unwrap(), 0o600);
}

#[test]
fn live_workspace_stale_export_resync_and_convert_upload() {
    use gdrive_desktop_core::{
        resolve_upload_conversion, SyncDb, UploadInitRequest, MIME_GOOGLE_DOC,
    };

    let server = LiveMockDriveServer::start().expect("start mock server");
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("ws_root");
    let db_path = tmp.path().join("ws.db");

    let mut doc = DriveFile::regular("doc_live", "Guide", "")
        .with_mime_type(MIME_GOOGLE_DOC)
        .with_modified_time("2026-01-01T00:00:00Z")
        .with_version(1);
    doc.md5_checksum = None;
    server.seed_file(doc.clone(), b"v1 content".to_vec());

    let mut plan_cfg = SyncPlanConfig::default();
    plan_cfg.tree_config.workspace_policy = WorkspacePolicy::portable_export();
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        plan_cfg,
    )
    .unwrap();

    client.sync_once().unwrap();
    assert!(fs::read_to_string(root.join("Guide.md"))
        .unwrap()
        .contains("v1 content"));

    doc.version = Some(2);
    server.seed_file(doc, b"v2 refreshed markdown".to_vec());
    let r2 = client.sync_once().unwrap();
    assert_eq!(r2.downloads, 1);
    assert!(fs::read_to_string(root.join("Guide.md"))
        .unwrap()
        .contains("v2 refreshed markdown"));

    // Verify `convert: true` upload maps Markdown into native Google Doc.
    let upload_src = tmp.path().join("Notes.md");
    fs::write(&upload_src, b"# Hello Workspace").unwrap();
    let hint = resolve_upload_conversion("Notes.md", true).unwrap();
    let mut up_db = SyncDb::open_in_memory().unwrap();
    let uploaded = client
        .http()
        .upload_file_resumable(
            &mut up_db,
            &UploadInitRequest {
                file_id: None,
                name: "Notes.md".into(),
                mime_type: hint.source_mime_type,
                parent_id: None,
                drive_id: None,
                total_size: 17,
                convert: true,
            },
            &upload_src,
            None,
        )
        .unwrap();
    assert_eq!(uploaded.mime_type, MIME_GOOGLE_DOC);
    assert_eq!(uploaded.name, "Notes");
    assert_eq!(server.convert_uploads_served(), 1);
}

#[test]
fn live_three_client_chaos_convergence_zero_data_loss() {
    use gdrive_desktop_core::{
        hash_file_streaming, FileMetadataPatch, SharedDrive, SharedDriveRole,
    };
    use std::collections::{BTreeMap, BTreeSet};

    let server = LiveMockDriveServer::start().expect("start mock server");
    server.register_shared_drive(
        SharedDrive::new("sd_eng", "Engineering").with_role(SharedDriveRole::Organizer),
    );
    server.seed_file(
        DriveFile::folder("dir_alpha", "Alpha")
            .with_drive("sd_eng")
            .with_parent("sd_eng"),
        vec![],
    );
    server.seed_file(
        DriveFile::folder("dir_beta", "Beta")
            .with_drive("sd_eng")
            .with_parent("sd_eng"),
        vec![],
    );
    server.seed_file(
        DriveFile::regular("f_shared", "Design.md", "")
            .with_drive("sd_eng")
            .with_parent("dir_alpha"),
        b"design v1".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_trash_restore", "Archive.txt", ""),
        b"archive original payload".to_vec(),
    );

    let tmp = TempDir::new().unwrap();
    let dir_a = tmp.path().join("client_a");
    let dir_b = tmp.path().join("client_b");
    let dir_c = tmp.path().join("client_c");
    let db_a = tmp.path().join("a.db");
    let db_b = tmp.path().join("b.db");
    let db_c = tmp.path().join("c.db");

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
    let mut client_c = DiskSyncClient::open(
        &dir_c,
        &db_c,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();

    // Round 1: Initial bootstrap across all 3 clients.
    client_a.sync_once().unwrap();
    client_b.sync_once().unwrap();
    client_c.sync_once().unwrap();

    // Chaos Step 1: Interleaved duplicate-name creations by A and B in My Drive!
    let report_a_bytes = b"CLIENT_A_REPORT_DATA_UNIQUE".to_vec();
    let report_b_bytes = b"CLIENT_B_REPORT_DATA_UNIQUE".to_vec();
    fs::write(dir_a.join("My Drive/Report.pdf"), &report_a_bytes).unwrap();
    fs::write(dir_b.join("My Drive/Report.pdf"), &report_b_bytes).unwrap();

    // Chaos Step 2: Concurrent Shared Drive edit by A + B (edit-edit conflict -> zero data loss)
    // plus Client C creating a large 600 KiB file that crashes mid-upload!
    let design_a_bytes = b"DESIGN_EDIT_FROM_CLIENT_A".to_vec();
    let design_b_bytes = b"DESIGN_EDIT_FROM_CLIENT_B".to_vec();
    fs::write(
        dir_a.join("Shared Drives/Engineering/Alpha/Design.md"),
        &design_a_bytes,
    )
    .unwrap();
    fs::write(
        dir_b.join("Shared Drives/Engineering/Alpha/Design.md"),
        &design_b_bytes,
    )
    .unwrap();

    let big_c_bytes: Vec<u8> = (0..(600 * 1024))
        .map(|i| ((i * 29 + 13) % 251) as u8)
        .collect();
    fs::write(dir_c.join("My Drive/BigCapture.bin"), &big_c_bytes).unwrap();

    // Client A syncs first (uploads Report.pdf #1 + Design.md A edit).
    client_a.sync_once().unwrap();

    // Client C crashes mid-upload after 1 chunk (256 KiB)!
    let crash_res = client_c.sync_once_with_crash(Some(1));
    assert!(matches!(
        crash_res,
        Err(GDriveError::SimulatedCrash { chunks_uploaded: 1 })
    ));

    // Client B syncs: uploads Report.pdf #2 (duplicate name disambiguated!) + preserves Design.md conflict copy!
    let b_sync = client_b.sync_once().unwrap();
    assert!(b_sync.conflicts_preserved >= 1);

    // Chaos Step 3: Remote folder move (Design.md Alpha -> Beta) + remote trash & restore of Archive.txt!
    let _ = client_a
        .http()
        .patch_file_metadata(
            "f_shared",
            &FileMetadataPatch {
                add_parents: vec!["dir_beta".into()],
                remove_parents: vec!["dir_alpha".into()],
                ..FileMetadataPatch::default()
            },
        )
        .unwrap();
    server.trash_file("f_trash_restore").unwrap();
    client_b.sync_once().unwrap();
    // Now restore Archive.txt remotely AND expire pageTokens with 410 Gone for Client A!
    server.untrash_file("f_trash_restore").unwrap();
    let head = server.current_head_token();
    server.expire_tokens_before(None, head, 410);

    // Client C recovers from mid-upload crash via 308 probe and finishes BigCapture.bin!
    client_c.sync_once().unwrap();
    assert!(server.status_probe_count() >= 1);

    // Client A hits 410 Gone, performs full resync recovery, and picks up everything!
    let a_resync = client_a.sync_once().unwrap();
    assert!(a_resync.full_resync_triggered);

    // Convergence rounds across all 3 clients until quiescent.
    for _ in 0..3 {
        client_a.sync_once().unwrap();
        client_b.sync_once().unwrap();
        client_c.sync_once().unwrap();
    }

    // Final idempotent verification round: ZERO actions on all 3 clients!
    let fa = client_a.sync_once().unwrap();
    let fb = client_b.sync_once().unwrap();
    let fc = client_c.sync_once().unwrap();
    assert_eq!(
        fa.actions_planned, 0,
        "A should be converged: {:?}",
        fa.actions
    );
    assert_eq!(
        fb.actions_planned, 0,
        "B should be converged: {:?}",
        fb.actions
    );
    assert_eq!(
        fc.actions_planned, 0,
        "C should be converged: {:?}",
        fc.actions
    );

    // Verify ALL 3 clients converged to identical materialized paths and identical on-disk MD5 hashes!
    assert_eq!(fa.materialized_paths, fb.materialized_paths);
    assert_eq!(fb.materialized_paths, fc.materialized_paths);

    let collect_hashes = |root: &std::path::Path, paths: &BTreeMap<String, String>| {
        let mut out = BTreeMap::new();
        for (fid, rel) in paths {
            let full = root.join(rel);
            if full.is_file() {
                let (_, md5) = hash_file_streaming(&full).unwrap();
                out.insert(fid.clone(), (rel.clone(), md5));
            }
        }
        out
    };
    let hashes_a = collect_hashes(&dir_a, &fa.materialized_paths);
    let hashes_b = collect_hashes(&dir_b, &fb.materialized_paths);
    let hashes_c = collect_hashes(&dir_c, &fc.materialized_paths);
    assert_eq!(hashes_a, hashes_b);
    assert_eq!(hashes_b, hashes_c);

    // ZERO SILENT DATA LOSS: every single created/edited/restored payload hash survives on all 3 disks!
    let surviving_md5s: BTreeSet<String> = hashes_a.values().map(|(_, m)| m.clone()).collect();
    for expected_bytes in [
        &report_a_bytes,
        &report_b_bytes,
        &design_a_bytes,
        &design_b_bytes,
        &big_c_bytes,
        &b"archive original payload".to_vec(),
    ] {
        let expected_md5 = md5_hex(expected_bytes);
        assert!(
            surviving_md5s.contains(&expected_md5),
            "expected payload hash {expected_md5} missing after 3-client chaos convergence!"
        );
    }

    // Verify moved Shared Drive file is in Beta on all 3 clients!
    assert_eq!(
        fa.materialized_paths.get("f_shared").map(String::as_str),
        Some("Shared Drives/Engineering/Beta/Design.md")
    );
    assert!(dir_a.join("My Drive/Archive.txt").is_file());
    assert!(dir_b.join("My Drive/Archive.txt").is_file());
    assert!(dir_c.join("My Drive/Archive.txt").is_file());
}

#[test]
fn live_conflict_resolver_strategies_keep_local_remote_and_both() {
    use gdrive_desktop_core::ConflictResolutionStrategy;

    let server = LiveMockDriveServer::start().expect("start mock server");
    server.seed_file(
        DriveFile::regular("f_loc", "KeepLocal.txt", ""),
        b"v1".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_rem", "KeepRemote.txt", ""),
        b"v1".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_both", "KeepBoth.txt", ""),
        b"v1".to_vec(),
    );

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("client");
    let db_path = tmp.path().join("client.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    client.sync_once().unwrap();

    // Create 3 concurrent edit-edit conflicts!
    for (fid, fname) in [
        ("f_loc", "KeepLocal.txt"),
        ("f_rem", "KeepRemote.txt"),
        ("f_both", "KeepBoth.txt"),
    ] {
        fs::write(root.join(fname), format!("LOCAL_{fid}")).unwrap();
        server.seed_file(
            DriveFile::regular(fid, fname, ""),
            format!("REMOTE_{fid}").into_bytes(),
        );
    }

    let sync_rep = client.sync_once().unwrap();
    assert_eq!(sync_rep.conflicts_preserved, 3);
    assert_eq!(client.list_conflicts(false).unwrap().len(), 3);

    // 1. keep-local: promotes LOCAL_f_loc to canonical path & Drive v3, removes conflict copy!
    let r_loc = client
        .resolve_conflict("KeepLocal.txt", ConflictResolutionStrategy::KeepLocal)
        .unwrap();
    assert!(r_loc.uploaded_to_remote);
    assert!(r_loc.removed_local_conflict_copy);
    assert!(r_loc.trashed_remote_conflict_copy);
    assert_eq!(
        fs::read_to_string(root.join("KeepLocal.txt")).unwrap(),
        "LOCAL_f_loc"
    );
    assert_eq!(server.get_content("f_loc").unwrap(), b"LOCAL_f_loc");

    // 2. keep-remote: keeps REMOTE_f_rem and removes conflict copy!
    let r_rem = client
        .resolve_conflict("f_rem", ConflictResolutionStrategy::KeepRemote)
        .unwrap();
    assert!(r_rem.removed_local_conflict_copy);
    assert!(r_rem.trashed_remote_conflict_copy);
    assert_eq!(
        fs::read_to_string(root.join("KeepRemote.txt")).unwrap(),
        "REMOTE_f_rem"
    );
    assert_eq!(server.get_content("f_rem").unwrap(), b"REMOTE_f_rem");

    // 3. keep-both: keeps both files cleanly and marks conflict resolved!
    let r_both = client
        .resolve_conflict("f_both", ConflictResolutionStrategy::KeepBoth)
        .unwrap();
    assert!(!r_both.removed_local_conflict_copy);
    assert!(root.join(&r_both.local_rel_path).is_file());
    assert!(root.join(&r_both.conflict_copy_rel_path).is_file());

    assert!(client.list_conflicts(false).unwrap().is_empty());
    assert_eq!(client.list_conflicts(true).unwrap().len(), 3);
}

#[test]
fn live_revisions_list_keep_forever_and_restore_with_dirty_backup() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.seed_file(
        DriveFile::regular("f_hist", "Ledger.txt", ""),
        b"rev1-opening-balance".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_hist", "Ledger.txt", ""),
        b"rev2-mid-year".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_hist", "Ledger.txt", ""),
        b"rev3-current-head".to_vec(),
    );

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("rev_client");
    let db_path = tmp.path().join("rev.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    client.sync_once().unwrap();

    // List all 3 revisions via Drive v3 HTTP API.
    let revs = client.list_revisions("Ledger.txt").unwrap();
    assert_eq!(revs.len(), 3);
    assert_eq!(revs[0].id, "rev_1");
    assert_eq!(revs[2].id, "rev_3");

    // Toggle `keepForever` on rev_1!
    let pinned_rev = client
        .set_revision_keep_forever("f_hist", "rev_1", true)
        .unwrap();
    assert!(pinned_rev.keep_forever);
    let revs_after_pin = client.list_revisions("f_hist").unwrap();
    assert!(revs_after_pin[0].keep_forever);

    // Dirty the local file BEFORE restoring rev_1 -> MUST back up unsynced edits!
    fs::write(root.join("Ledger.txt"), b"UNSYNCED_DIRTY_LOCAL_EDIT").unwrap();
    let restored = client
        .restore_revision("Ledger.txt", "rev_1", true)
        .unwrap();
    assert_eq!(restored.revision_id, "rev_1");
    assert!(restored.pushed_to_remote);
    assert_eq!(
        fs::read_to_string(root.join("Ledger.txt")).unwrap(),
        "rev1-opening-balance"
    );
    assert_eq!(
        server.get_content("f_hist").unwrap(),
        b"rev1-opening-balance"
    );

    let backup_rel = restored
        .dirty_backup_rel_path
        .expect("dirty local edit must be backed up before restore!");
    assert_eq!(
        fs::read_to_string(root.join(&backup_rel)).unwrap(),
        "UNSYNCED_DIRTY_LOCAL_EDIT"
    );

    // Server now has rev_4 holding the restored payload!
    assert_eq!(client.list_revisions("f_hist").unwrap().len(), 4);
}

#[test]
fn live_quota_exceeded_pauses_uploads_keeps_downloads_and_auto_resumes_after_delete() {
    let server = LiveMockDriveServer::start().expect("start mock server");
    server.set_storage_quota_limit(Some(100));
    server.set_about_user(Some("Quota User".into()), Some("quota@example.com".into()));
    server.seed_file(
        DriveFile::regular("f_big", "ExistingBig.bin", ""),
        vec![b'A'; 80],
    );

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("quota_client");
    let db_path = tmp.path().join("quota.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    client.sync_once().unwrap();

    // Create a 50-byte local file (80 + 50 = 130 > 100 quota limit!) -> triggers 403 storageQuotaExceeded!
    let pending_bytes = vec![b'P'; 50];
    fs::write(root.join("PendingUpload.bin"), &pending_bytes).unwrap();
    let r_paused = client.sync_once().unwrap();
    assert_eq!(r_paused.quota_paused_uploads, 1);
    assert_eq!(r_paused.quota_paused_drives, vec!["my_drive"]);
    assert!(client.db().is_drive_quota_paused(None).unwrap());
    // Local file MUST remain untouched on disk (zero data loss)!
    assert_eq!(
        fs::read(root.join("PendingUpload.bin")).unwrap(),
        pending_bytes
    );

    // While paused, remote downloads MUST still work cleanly!
    server.seed_file(
        DriveFile::regular("f_small_dl", "RemoteNote.txt", ""),
        b"tiny download".to_vec(),
    );
    let q_count_before = server.quota_exceeded_count();
    let r_dl = client.sync_once().unwrap();
    assert_eq!(r_dl.downloads, 1);
    assert_eq!(r_dl.quota_paused_uploads, 1);
    assert_eq!(
        server.quota_exceeded_count(),
        q_count_before,
        "paused drive should not hammer server with doomed uploads"
    );
    assert_eq!(
        fs::read_to_string(root.join("RemoteNote.txt")).unwrap(),
        "tiny download"
    );

    // User deletes ExistingBig.bin locally -> TrashRemote frees 80 bytes -> PendingUpload.bin auto-resumes!
    fs::remove_file(root.join("ExistingBig.bin")).unwrap();
    let r_resumed = client.sync_once().unwrap();
    assert_eq!(r_resumed.quota_resumed_drives, vec!["my_drive"]);
    assert_eq!(r_resumed.uploads, 1);
    assert!(!client.db().is_drive_quota_paused(None).unwrap());
    let about = client.http().get_about().unwrap();
    assert_eq!(about.storage_quota.limit, Some(100));
    assert_eq!(about.storage_quota.usage_in_drive, 63); // 13 (RemoteNote) + 50 (PendingUpload)
}

#[test]
fn live_vfs_http_roundtrip_hydration_range_write_flush_and_rbac() {
    use gdrive_desktop_core::{
        CasStore, DriveVfs, VfsConfig, VfsErrno, VfsHydrationMode, VfsOpenFlags, ROOT_INODE,
    };

    let server = LiveMockDriveServer::start().unwrap();
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "Legal").with_role(SharedDriveRole::Reader),
    );
    server.seed_file(
        DriveFile::regular("f1", "Report.pdf", ""),
        b"PDF-ONE-PAYLOAD-0123456789".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f2", "Report.pdf", ""),
        b"PDF-ONE-PAYLOAD-0123456789".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_ro", "Immutable.txt", "").with_drive("sd_ro"),
        b"cannot-modify-me".to_vec(),
    );

    let tmp = TempDir::new().unwrap();
    let cas = CasStore::open(&tmp.path().join("cas")).unwrap();
    let mut vfs = DriveVfs::mount_live(
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        VfsConfig::default(),
        cas,
    )
    .unwrap();

    // Exact duplicate disambiguation across lookup & readdir.
    let my_drive = vfs.resolve_path("My Drive").unwrap();
    let a1 = vfs.lookup(my_drive, "Report.pdf").unwrap();
    let a2 = vfs.lookup(my_drive, "Report (f2).pdf").unwrap();
    assert_eq!(a1.file_id.as_deref(), Some("f1"));
    assert_eq!(a2.file_id.as_deref(), Some("f2"));

    // Transparent Stream Files hydration + CAS deduplication (2 files -> 1 physical blob!).
    assert_eq!(
        vfs.read(a1.ino, 0, 64).unwrap(),
        b"PDF-ONE-PAYLOAD-0123456789"
    );
    assert_eq!(
        vfs.read(a2.ino, 0, 64).unwrap(),
        b"PDF-ONE-PAYLOAD-0123456789"
    );
    assert_eq!(vfs.cas_stats().unique_blobs, 1);

    // COW edit + flush on f2 updates only f2 on server!
    let fh = vfs.open(a2.ino, VfsOpenFlags::read_write()).unwrap();
    vfs.write_fh(fh, 0, b"PDF-TWO").unwrap();
    let fl = vfs.flush(a2.ino).unwrap();
    vfs.release(fh).unwrap();
    assert!(fl.uploaded_to_remote);
    assert_eq!(
        server.get_content("f2").unwrap(),
        b"PDF-TWO-PAYLOAD-0123456789"
    );
    assert_eq!(
        server.get_content("f1").unwrap(),
        b"PDF-ONE-PAYLOAD-0123456789"
    );

    // Read-only Shared Drive returns EACCES with zero 403s on server.
    let ro_ino = vfs
        .resolve_path("Shared Drives/Legal/Immutable.txt")
        .unwrap();
    assert_eq!(vfs.read(ro_ino, 0, 64).unwrap(), b"cannot-modify-me");
    assert_eq!(
        vfs.write(ro_ino, 0, b"x").err().map(|e| e.errno),
        Some(VfsErrno::Eacces)
    );
    assert_eq!(server.permission_denied_count(), 0);

    // RangeHttp partial read mode hits HTTP 206 Partial Content!
    let cas_r = CasStore::open(&tmp.path().join("cas_range")).unwrap();
    let mut vfs_range = DriveVfs::mount_live(
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        VfsConfig {
            tree_config: TreeConfig::default(),
            hydration_mode: VfsHydrationMode::RangeHttp,
        },
        cas_r,
    )
    .unwrap();
    let r_ino = vfs_range.resolve_path("My Drive/Report.pdf").unwrap();
    assert_eq!(vfs_range.read(r_ino, 8, 7).unwrap(), b"PAYLOAD");
    assert!(server.range_requests_served() >= 1);
    let _ = ROOT_INODE;
}

#[test]
fn live_http_comments_labels_app_properties_and_cross_drive_shortcuts() {
    use gdrive_desktop_core::{
        diff_properties, CasStore, CommentAuthor, CommentExportFormat, CommentExportOptions,
        DriveComment, DriveLabelField, DriveVfs, FileMetadataPatch, LabelModification, VfsConfig,
        VfsErrno, MIME_GOOGLE_DOC,
    };
    use std::collections::BTreeMap;

    let server = LiveMockDriveServer::start().unwrap();
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "Archive").with_role(SharedDriveRole::Reader),
    );
    server.seed_file(
        DriveFile::regular("doc_1", "Spec", "")
            .with_mime_type(MIME_GOOGLE_DOC)
            .with_app_property("env", "staging"),
        b"spec-text".to_vec(),
    );
    server.seed_comment(
        "doc_1",
        DriveComment {
            id: "c_1".into(),
            created_time: "2026-06-01T00:00:00Z".into(),
            modified_time: "2026-06-01T00:00:00Z".into(),
            author: CommentAuthor {
                display_name: "Reviewer".into(),
                email_address: None,
                me: false,
            },
            content: "Looks solid".into(),
            html_content: None,
            resolved: false,
            deleted: false,
            quoted_file_content: None,
            anchor: None,
            replies: Vec::new(),
        },
    );
    server.seed_file(
        DriveFile::regular("ro_target", "Contract.pdf", "").with_drive("sd_ro"),
        b"contract-bytes".to_vec(),
    );
    server.seed_file(
        DriveFile::shortcut("sc_xdrive", "ContractLink", "ro_target", None),
        Vec::new(),
    );

    let http = fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY);
    let tmp = TempDir::new().unwrap();

    // 1. Export Workspace doc + comments sidecar.
    let (_, sidecar, count) = http
        .export_workspace_with_comments(
            "doc_1",
            "Spec",
            MIME_GOOGLE_DOC,
            Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            &tmp.path().join("Spec.docx"),
            CommentExportFormat::Markdown,
            &CommentExportOptions::default(),
        )
        .unwrap();
    assert_eq!(count, 1);
    assert!(fs::read_to_string(sidecar.unwrap())
        .unwrap()
        .contains("Looks solid"));

    // 2. Sync appProperties (update + delete) & modifyLabels.
    let mut cur = BTreeMap::new();
    cur.insert("env".into(), "staging".into());
    let mut desired = BTreeMap::new();
    desired.insert("release".into(), "pass6".into());
    let patched = http
        .patch_file_metadata(
            "doc_1",
            &FileMetadataPatch {
                app_properties: diff_properties(&cur, &desired),
                ..FileMetadataPatch::default()
            },
        )
        .unwrap();
    assert!(!patched.app_properties.contains_key("env"));
    assert_eq!(
        patched.app_properties.get("release").map(String::as_str),
        Some("pass6")
    );

    let mut lfields = BTreeMap::new();
    lfields.insert(
        "tier".into(),
        DriveLabelField {
            id: "tier".into(),
            value_type: "text".into(),
            values: vec!["P0".into()],
        },
    );
    let labels = http
        .modify_labels(
            "doc_1",
            &[LabelModification {
                label_id: "lbl_ops".into(),
                remove_label: false,
                field_modifications: lfields,
            }],
        )
        .unwrap();
    assert_eq!(labels.labels.len(), 1);

    // 3. Cross-drive shortcut read succeeds while write enforces target Shared Drive Reader EACCES!
    let cas = CasStore::open(&tmp.path().join("cas")).unwrap();
    let mut vfs = DriveVfs::mount_live(http, VfsConfig::default(), cas).unwrap();
    let sc_ino = vfs.resolve_path("My Drive/ContractLink").unwrap();
    assert_eq!(vfs.read(sc_ino, 0, 64).unwrap(), b"contract-bytes");
    assert_eq!(
        vfs.write(sc_ino, 0, b"nope").err().map(|e| e.errno),
        Some(VfsErrno::Eacces)
    );
}

#[test]
fn live_pass7_search_share_trash_scrub_and_mass_delete_breaker() {
    use gdrive_desktop_core::{
        PermissionGrantRequest, PermissionRole, PermissionType, ScrubOptions,
    };

    let server = LiveMockDriveServer::start().unwrap();
    for i in 0..4 {
        server.seed_file(
            DriveFile::regular(format!("f_{i}"), format!("Doc_{i}.pdf"), "")
                .with_mime_type("application/pdf")
                .with_starred(i == 0)
                .with_owners(vec!["owner@example.com".into()])
                .with_app_property("env", if i == 0 { "prod" } else { "dev" }),
            format!("doc-body-content-{i}").into_bytes(),
        );
    }

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("sync");
    let db_path = tmp.path().join("sync.db");
    let cfg = SyncPlanConfig {
        max_delete_percent: Some(25),
        ..SyncPlanConfig::default()
    };
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        cfg,
    )
    .unwrap();
    client.sync_once().unwrap();

    // 1. Sub-ms local q= search
    let prod = client
        .search_local(
            "appProperties has { key='env' and value='prod' } and 'owner@example.com' in owners and starred = true",
        )
        .unwrap();
    assert_eq!(prod.len(), 1);
    assert_eq!(prod[0].file_id, "f_0");

    // 2. Live share grant / list / revoke
    let perm = client
        .grant_permission(
            "f_0",
            &PermissionGrantRequest {
                permission_type: PermissionType::User,
                role: PermissionRole::Commenter,
                email_address: Some("reviewer@example.com".into()),
                domain: None,
                allow_file_discovery: None,
            },
        )
        .unwrap();
    assert_eq!(client.list_permissions("f_0").unwrap().len(), 1);
    client.revoke_permission("f_0", &perm.id).unwrap();
    assert!(client.list_permissions("f_0").unwrap().is_empty());

    // 3. Bit-rot scrub + auto-rehydrate
    fs::write(root.join("Doc_0.pdf"), b"BIT-ROT").unwrap();
    let scrub_rep = client
        .scrub(&ScrubOptions {
            cas_dir: None,
            repair: true,
            rehydrate: true,
        })
        .unwrap();
    assert_eq!(scrub_rep.rehydrated_ids, vec!["f_0"]);
    assert_eq!(
        fs::read_to_string(root.join("Doc_0.pdf")).unwrap(),
        "doc-body-content-0"
    );

    // 4. Mass-delete circuit breaker trips on 2/4 (50% > 25%), then override succeeds + trash restore!
    server.trash_file("f_2");
    server.trash_file("f_3");
    assert!(matches!(
        client.sync_once(),
        Err(GDriveError::MassDeleteCircuitBreaker { .. })
    ));
    assert!(root.join("Doc_2.pdf").is_file());
    client.set_allow_mass_delete(true);
    client.sync_once().unwrap();
    let restored = client.restore_from_trash("f_2").unwrap();
    assert_eq!(restored.file_id, "f_2");
    assert_eq!(
        fs::read_to_string(root.join(&restored.restored_rel_path)).unwrap(),
        "doc-body-content-2"
    );
}

#[test]
fn live_pass9_semantic_merge_gdriveignore_and_migrate_mode_e2e() {
    use gdrive_desktop_core::{parse_cloud_stub, MigrateModeOptions, SyncMode};

    let server = LiveMockDriveServer::start().unwrap();
    server.seed_file(
        DriveFile::regular("f_cfg", "config.json", "").with_mime_type("application/json"),
        br#"{"app":"drive","pool":4,"debug":false}"#.to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_tbl", "metrics.csv", "").with_mime_type("text/csv"),
        b"id,owner,status\n1,alice,open\n2,bob,open\n".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_doc", "notes.md", "").with_mime_type("text/markdown"),
        b"# Notes\n\n## Alpha\nline a\n\n## Beta\nline b\n".to_vec(),
    );

    let tmp = TempDir::new().unwrap();
    let root_a = tmp.path().join("client_a");
    let root_b = tmp.path().join("client_b");
    let cfg_a = SyncPlanConfig {
        semantic_auto_merge: true,
        ..SyncPlanConfig::default()
    };
    let cfg_b = SyncPlanConfig {
        semantic_auto_merge: true,
        ..SyncPlanConfig::default()
    };

    let mut client_a = DiskSyncClient::open(
        &root_a,
        root_a.join(".gdrive-sync.db"),
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        cfg_a,
    )
    .unwrap();
    let mut client_b = DiskSyncClient::open(
        &root_b,
        root_b.join(".gdrive-sync.db"),
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        cfg_b,
    )
    .unwrap();

    // Initial convergence.
    client_a.sync_once().unwrap();
    client_b.sync_once().unwrap();

    // 1. Disjoint concurrent edits across JSON, CSV, and Markdown -> ZERO `.conflict` copies!
    fs::write(
        root_a.join("config.json"),
        br#"{"app":"drive","pool":16,"debug":false}"#,
    )
    .unwrap();
    fs::write(
        root_a.join("metrics.csv"),
        b"id,owner,status\n1,alice,done\n2,bob,open\n",
    )
    .unwrap();
    fs::write(
        root_a.join("notes.md"),
        b"# Notes\n\n## Alpha\nline a from A\n\n## Beta\nline b\n",
    )
    .unwrap();
    client_a.sync_once().unwrap();

    fs::write(
        root_b.join("config.json"),
        br#"{"app":"drive","pool":4,"debug":true}"#,
    )
    .unwrap();
    fs::write(
        root_b.join("metrics.csv"),
        b"id,owner,status\n1,alice,open\n2,bob,done\n",
    )
    .unwrap();
    fs::write(
        root_b.join("notes.md"),
        b"# Notes\n\n## Alpha\nline a\n\n## Beta\nline b from B\n",
    )
    .unwrap();
    let rep_b = client_b.sync_once().unwrap();
    assert_eq!(rep_b.conflicts_auto_merged, 3);
    assert_eq!(rep_b.conflicts_preserved, 0);
    assert!(client_b.list_conflicts(false).unwrap().is_empty());

    // Client A pulls merged state and both match byte-for-byte.
    client_a.sync_once().unwrap();
    let merged_cfg: serde_json::Value =
        serde_json::from_slice(&fs::read(root_a.join("config.json")).unwrap()).unwrap();
    assert_eq!(merged_cfg["pool"], 16);
    assert_eq!(merged_cfg["debug"], true);
    let merged_csv = fs::read_to_string(root_a.join("metrics.csv")).unwrap();
    assert!(merged_csv.contains("1,alice,done"));
    assert!(merged_csv.contains("2,bob,done"));
    let merged_md = fs::read_to_string(root_a.join("notes.md")).unwrap();
    assert!(merged_md.contains("line a from A"));
    assert!(merged_md.contains("line b from B"));

    // 2. `.gdriveignore` + `max-size` skips ignored/oversized local files cleanly.
    fs::write(
        root_a.join(".gdriveignore"),
        "*.tmp_ign\nbuild/\nmax-size: 512B\n",
    )
    .unwrap();
    fs::create_dir_all(root_a.join("build")).unwrap();
    fs::write(root_a.join("skip.tmp_ign"), b"ignored").unwrap();
    fs::write(root_a.join("build/artifact.o"), b"ignored-dir").unwrap();
    fs::write(root_a.join("too_big.bin"), vec![0xAB; 600]).unwrap();
    fs::write(root_a.join("small_ok.txt"), b"allowed").unwrap();
    let ign_rep = client_a.sync_once().unwrap();
    assert_eq!(ign_rep.uploads, 1);
    assert!(ign_rep
        .ignored_local_paths
        .contains(&"skip.tmp_ign".to_string()));
    assert!(ign_rep
        .ignored_local_paths
        .contains(&"too_big.bin".to_string()));

    // 3. Crash-safe Mirror -> Stream (--pin config.json) -> Mirror online migration!
    let mut crash_opts = MigrateModeOptions::to_stream().with_pin("config.json");
    crash_opts.crash_after_files = Some(2);
    assert!(matches!(
        client_a.migrate_mode(&crash_opts),
        Err(GDriveError::SimulatedMigrationCrash { files_migrated: 2 })
    ));

    let resumed = client_a
        .migrate_mode(&MigrateModeOptions::to_stream().with_pin("config.json"))
        .unwrap();
    assert!(resumed.completed);
    assert!(resumed.resumed_from_crash);
    assert_eq!(client_a.sync_mode(), SyncMode::StreamFiles);
    assert!(parse_cloud_stub(&fs::read(root_a.join("config.json")).unwrap()).is_none());
    assert!(parse_cloud_stub(&fs::read(root_a.join("notes.md")).unwrap()).is_some());

    let back = client_a
        .migrate_mode(&MigrateModeOptions::to_mirror())
        .unwrap();
    assert!(back.completed);
    assert_eq!(client_a.sync_mode(), SyncMode::Mirror);
    assert_eq!(
        fs::read_to_string(root_a.join("notes.md")).unwrap(),
        merged_md
    );
}

#[test]
fn live_pass10_zero_knowledge_vault_and_shared_drive_acl_e2e() {
    use gdrive_desktop_core::{
        verify_zero_knowledge_no_leak, EncryptedFolderOverlay, EncryptedVault, FastCdcConfig,
        FilenameEncoding, SharedDrive, SharedDriveRole, UploadInitRequest, VaultChunkingMode,
        VaultInitOptions, LOCAL_COPIES_DIR_NAME,
    };

    let server = LiveMockDriveServer::start().unwrap();
    server.register_shared_drive(
        SharedDrive::new("sd_viewer", "HR Policies").with_role(SharedDriveRole::Reader),
    );
    let mut hr_doc = DriveFile::regular("f_hr", "Handbook.md", "");
    hr_doc.drive_id = Some("sd_viewer".into());
    server.seed_file(hr_doc, b"# HR Handbook v1".to_vec());

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("client");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    client.sync_once().unwrap();

    // 1. Encrypt subfolder file and upload opaque ciphertext + encrypted filename to Drive v3 HTTP.
    let opts = VaultInitOptions {
        filename_encoding: FilenameEncoding::Base32,
        chunking_mode: VaultChunkingMode::FastCdc,
        chunk_size_bytes: 1024,
        kdf_iterations: 1_000,
        fastcdc_config: Some(FastCdcConfig {
            min_size: 256,
            avg_size: 1024,
            max_size: 4096,
            normalization_level: 1,
        }),
        explicit_salt: Some([0x77u8; 32]),
        vault_id: None,
    };
    let (vault, manifest) =
        EncryptedVault::init_new("My Drive/Vault", "live-zk-pass!", &opts).unwrap();
    let mut overlay = EncryptedFolderOverlay::new();
    overlay.mount(vault).unwrap();
    let secret = b"ZERO_KNOWLEDGE_BOARD_MINUTES_2026_CONFIDENTIAL";
    let enc_obj = overlay
        .encrypt_for_drive("My Drive/Vault/BoardMinutes.txt", secret)
        .unwrap();

    let ct_file = tmp.path().join("ct.bin");
    fs::write(&ct_file, &enc_obj.ciphertext).unwrap();
    let http_up = fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY);
    let uploaded = http_up
        .upload_file_resumable(
            client.db_mut(),
            &UploadInitRequest {
                file_id: None,
                name: enc_obj.remote_name.clone(),
                mime_type: "application/octet-stream".into(),
                parent_id: None,
                drive_id: None,
                total_size: enc_obj.ciphertext.len() as u64,
                convert: false,
            },
            &ct_file,
            None,
        )
        .unwrap();

    let server_bytes = server.get_content(&uploaded.id).unwrap();
    let server_file = server.snapshot_files().get(&uploaded.id).cloned().unwrap();
    verify_zero_knowledge_no_leak(
        "My Drive/Vault",
        &format!("My Drive/Vault/{}", server_file.name),
        &server_bytes,
        "My Drive/Vault/BoardMinutes.txt",
        secret,
    )
    .unwrap();

    // Peer unlocks with right passphrase -> exact plaintext; wrong passphrase -> rejected.
    let peer = EncryptedVault::unlock(manifest.clone(), "live-zk-pass!").unwrap();
    assert!(EncryptedVault::unlock(manifest, "wrong-pass!").is_err());
    let (pt, _) = peer.decrypt_bytes(&server_bytes).unwrap();
    assert_eq!(pt, secret);

    // 2. Edit + delete inside Viewer Shared Drive -> PermissionDeniedReadOnly, draft preserved, 0 HTTP 403s!
    let hr_path = root.join("Shared Drives/HR Policies/Handbook.md");
    fs::write(&hr_path, b"# Unauthorized Draft").unwrap();
    let rep1 = client.sync_once().unwrap();
    assert_eq!(rep1.permission_denied_actions.len(), 1);
    assert_eq!(server.permission_denied_count(), 0);
    assert_eq!(fs::read(&hr_path).unwrap(), b"# HR Handbook v1");
    assert_eq!(
        fs::read(
            root.join(LOCAL_COPIES_DIR_NAME)
                .join("Shared Drives/HR Policies/Handbook (conflict copy f_hr).md")
        )
        .unwrap(),
        b"# Unauthorized Draft"
    );

    // Local delete in Viewer Shared Drive -> restored cleanly, remote NOT trashed, 0 HTTP 403s!
    fs::remove_file(&hr_path).unwrap();
    let rep2 = client.sync_once().unwrap();
    assert_eq!(rep2.permission_denied_actions.len(), 1);
    assert_eq!(server.permission_denied_count(), 0);
    assert_eq!(fs::read(&hr_path).unwrap(), b"# HR Handbook v1");
    assert!(!server.snapshot_files().get("f_hr").unwrap().trashed);
}

#[test]
fn live_pass10_scheduled_throttle_and_prometheus_metrics_scrape_e2e() {
    use gdrive_desktop_core::{
        collect_sync_status, collect_sync_telemetry, render_full_prometheus_metrics,
        validate_prometheus_text_format, CasStore, FileResidency, MetricsCounters,
        PrometheusMetricsExporter, ScheduledThrottler, SyncDb, ThrottleScheduleConfig,
        TransferDirection,
    };
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("obs_root");
    let db_path = root.join(".gdrive-sync.db");
    fs::create_dir_all(&root).unwrap();

    // 1. Configure scheduled throttler + pause in SQLite WAL, verify reload across restart.
    let mut db = SyncDb::open(&db_path).unwrap();
    let sched = ThrottleScheduleConfig::daytime_workhours_preset(
        Some(128_000),
        Some(512_000),
        None,
        None,
        0,
    )
    .unwrap();
    let t1 = ScheduledThrottler::new(sched).unwrap();
    let paused = t1.pause_all(Some("backup-window".into()), 1_700_000_000, None);
    db.save_throttle_state(&paused).unwrap();
    drop(db);

    let mut db2 = SyncDb::open(&db_path).unwrap();
    let t2 = ScheduledThrottler::from_persisted(db2.load_throttle_state().unwrap(), 1_700_000_005)
        .unwrap();
    assert!(t2
        .reserve_at(TransferDirection::Upload, 1024, 0, 1_700_000_005)
        .is_paused());
    let snap = t2.status_at(1_700_000_005);

    // 2. Seed CAS dedup + telemetry and scrape live HTTP /metrics.
    let mut cas = CasStore::open(&root.join(".gdrive-cas")).unwrap();
    cas.put_and_attach("a", &[0x99u8; 4096], FileResidency::Cached, 100)
        .unwrap();
    cas.put_and_attach("b", &[0x99u8; 4096], FileResidency::Cached, 100)
        .unwrap();
    let mut telem = collect_sync_telemetry(&db2, Some(&snap), Some(&cas.stats()), None).unwrap();
    telem.bytes_uploaded_total = 262_144;
    telem.conflicts_resolved_total = 3;
    telem.sync_errors_total = 1;
    let status = collect_sync_status(&root, &db_path, &mut db2, None).unwrap();
    let body = render_full_prometheus_metrics(&status, &MetricsCounters::default(), &telem);

    let exporter = PrometheusMetricsExporter::start("127.0.0.1:0", body, Some(1)).unwrap();
    let mut stream = TcpStream::connect(exporter.local_addr()).unwrap();
    write!(
        stream,
        "GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    exporter.wait();

    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    let payload = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    assert!(validate_prometheus_text_format(payload).unwrap() >= 25);
    assert!(payload.contains("gdrive_sync_bytes_uploaded_total 262144"));
    assert!(payload.contains("gdrive_sync_conflicts_resolved_total 3"));
    assert!(payload.contains("gdrive_cas_dedup_ratio 0.500000"));
    assert!(payload.contains("gdrive_sync_errors_total 1"));
    assert!(payload.contains("gdrive_throttle_paused 1"));
}

#[test]
fn live_pass11_lan_peer_fastcdc_zero_wan_download_and_fault_rejection() {
    use gdrive_desktop_core::{
        CdcChunkStore, FastCdcConfig, GDriveError, LanPeerConfig, LanPullAuditContext,
        LanSyncClient, LanSyncServer, SyncDb,
    };

    let tmp = TempDir::new().unwrap();
    let server = LiveMockDriveServer::start().unwrap();

    // Seed a 180 KiB binary file on Drive v3 HTTP server.
    let mut payload_v1 = Vec::with_capacity(180 * 1024);
    let mut s: u64 = 0x55aa_1122_3344_7788;
    while payload_v1.len() < 180 * 1024 {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        payload_v1.extend_from_slice(&s.to_le_bytes());
    }
    let fid = "f_lan_big";
    let df = DriveFile::regular(fid, "ModelWeights.bin", md5_hex(&payload_v1))
        .with_size(payload_v1.len() as u64);
    server.seed_file(df, payload_v1.clone());

    // Peer A syncs from Drive HTTP and indexes into its local FastCDC CAS store.
    let peer_a_root = tmp.path().join("peer_a");
    let peer_a_db = peer_a_root.join(".gdrive-sync.db");
    let mut client_a = DiskSyncClient::open(
        &peer_a_root,
        &peer_a_db,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        SyncPlanConfig::default(),
    )
    .unwrap();
    let rep_a = client_a.sync_once().unwrap();
    assert_eq!(rep_a.downloads, 1);

    let cas_a = peer_a_root.join(".gdrive-cas");
    let cdc_cfg = FastCdcConfig::compact();
    let mut store_a = CdcChunkStore::open(&cas_a, cdc_cfg).unwrap();
    let a_bytes = fs::read(peer_a_root.join("ModelWeights.bin")).unwrap();
    store_a.put_file(fid, &a_bytes).unwrap();
    store_a.save_index().unwrap();

    // Start Peer A authenticated LAN server.
    let lan_srv = LanSyncServer::start(
        &cas_a,
        cdc_cfg,
        LanPeerConfig::loopback("peer-a", "corp-ws", "workspace-lan-secret"),
    )
    .unwrap();

    // Peer B pulls via LAN without making ANY Drive HTTP media request!
    let peer_b_root = tmp.path().join("peer_b");
    fs::create_dir_all(&peer_b_root).unwrap();
    let mut store_b = CdcChunkStore::open(&peer_b_root.join(".gdrive-cas"), cdc_cfg).unwrap();
    let mut db_b = SyncDb::open(&peer_b_root.join(".gdrive-sync.db")).unwrap();

    let lan_client = LanSyncClient::new("peer-b", "corp-ws", "workspace-lan-secret", 10).unwrap();
    let out_b = peer_b_root.join("ModelWeights.bin");
    let audit_ctx = LanPullAuditContext {
        actor: "peer-b@corp.example",
        logical_path: "ModelWeights.bin",
    };
    let pulled = lan_client
        .pull_file_by_id_audited(
            lan_srv.addr(),
            &mut store_b,
            &mut db_b,
            fid,
            &audit_ctx,
            Some(&out_b),
        )
        .unwrap();

    assert!(pulled.report.fully_reconstructed);
    assert_eq!(pulled.report.drive_api_bytes_downloaded, 0);
    assert_eq!(pulled.report.wan_offload_bps, 10_000);
    assert_eq!(fs::read(&out_b).unwrap(), payload_v1);
    assert!(pulled.audit_entry.is_some());
    assert!(db_b.verify_compliance_audit_chain(None).unwrap().valid);

    // Wrong-key rogue Peer C is strictly rejected.
    let rogue = LanSyncClient::new("peer-c", "corp-ws", "wrong-key", 5).unwrap();
    let mut store_c = CdcChunkStore::open(&tmp.path().join("cas_c"), cdc_cfg).unwrap();
    assert!(matches!(
        rogue.pull_file_by_id(lan_srv.addr(), &mut store_c, fid, None),
        Err(GDriveError::Auth { .. })
    ));

    lan_srv.shutdown();
}

#[test]
fn live_pass11_compliance_audit_chain_full_sync_lifecycle_and_tamper_detection() {
    use gdrive_desktop_core::{
        AuditAction, AuditExportFormat, AuditQueryFilter, EncryptedVault, FileCapabilities,
        SharedDrive, SharedDriveRole, VaultInitOptions,
    };

    let tmp = TempDir::new().unwrap();
    let server = LiveMockDriveServer::start().unwrap();

    server.register_shared_drive(
        SharedDrive::new("sd_ro", "LegalArchive").with_role(SharedDriveRole::Reader),
    );
    let mut ro_doc =
        DriveFile::regular("f_ro", "Contract.txt", md5_hex(b"canonical-contract")).with_size(18);
    ro_doc.drive_id = Some("sd_ro".into());
    ro_doc.parents = vec!["sd_ro".into()];
    ro_doc.capabilities = Some(FileCapabilities::read_only());
    server.seed_file(ro_doc, b"canonical-contract".to_vec());

    let json_base = br#"{"env":"prod","replicas":2}"#;
    server.seed_file(
        DriveFile::regular("f_cfg", "config.json", md5_hex(json_base))
            .with_size(json_base.len() as u64),
        json_base.to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_trash", "obsolete.txt", md5_hex(b"old")).with_size(3),
        b"old".to_vec(),
    );

    let root = tmp.path().join("sync_root");
    let db_path = root.join(".gdrive-sync.db");
    let cfg = SyncPlanConfig {
        semantic_auto_merge: true,
        ..SyncPlanConfig::default()
    };
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http_client(&server.base_url(), MIN_CHUNK_GRANULARITY),
        cfg,
    )
    .unwrap();
    client
        .db_mut()
        .set_account_id("compliance@example.com")
        .unwrap();

    // Round 1: initial downloads.
    client.sync_once().unwrap();

    // Round 2: new local upload + read-only edit (acl_denied) + remote trash + 3-way JSON semantic merge!
    fs::write(root.join("My Drive/new_report.txt"), b"report-v1").unwrap();
    fs::write(
        root.join("Shared Drives/LegalArchive/Contract.txt"),
        b"illegal-edit",
    )
    .unwrap();
    fs::write(
        root.join("My Drive/config.json"),
        br#"{"env":"prod","replicas":5}"#,
    )
    .unwrap();
    let remote_cfg = br#"{"env":"prod","replicas":2,"region":"eu-west"}"#;
    server.seed_file(
        DriveFile::regular("f_cfg", "config.json", md5_hex(remote_cfg))
            .with_size(remote_cfg.len() as u64),
        remote_cfg.to_vec(),
    );
    server.trash_file("f_trash");

    client.sync_once().unwrap();

    // Also record a zero-knowledge `vault_encrypt` into the same hash chain.
    let (vault, _) = EncryptedVault::init_new(
        "Secrets",
        "audit-vault-pass",
        &VaultInitOptions {
            kdf_iterations: 1_000,
            ..VaultInitOptions::default()
        },
    )
    .unwrap();
    vault
        .encrypt_bytes_audited(
            client.db_mut(),
            "compliance@example.com",
            "Secrets/keys.txt",
            b"sensitive-material",
        )
        .unwrap();

    // Verify all expected compliance actions exist and chain verifies 100%!
    let all = client
        .db()
        .query_compliance_audit(&AuditQueryFilter::default())
        .unwrap();
    let seen_actions: std::collections::BTreeSet<AuditAction> =
        all.iter().map(|e| e.action).collect();
    assert!(seen_actions.contains(&AuditAction::Download));
    assert!(seen_actions.contains(&AuditAction::Upload));
    assert!(seen_actions.contains(&AuditAction::Trash));
    assert!(seen_actions.contains(&AuditAction::SemanticMerge));
    assert!(seen_actions.contains(&AuditAction::AclDenied));
    assert!(seen_actions.contains(&AuditAction::VaultEncrypt));

    let verify_ok = client.db().verify_compliance_audit_chain(None).unwrap();
    assert!(verify_ok.valid, "violations: {:?}", verify_ok.violations);
    assert_eq!(verify_ok.total_entries, all.len());

    let csv = client
        .db()
        .export_compliance_audit(&AuditQueryFilter::default(), AuditExportFormat::Csv)
        .unwrap();
    assert!(csv.lines().count() == all.len() + 1);

    // Tamper with a historical row -> verify_compliance_audit_chain MUST catch it!
    drop(client);
    let raw = rusqlite::Connection::open(&db_path).unwrap();
    raw.execute_batch("DROP TRIGGER trg_compliance_audit_no_update;")
        .unwrap();
    raw.execute(
        "UPDATE compliance_audit_log SET actor = 'attacker' WHERE seq = 1",
        [],
    )
    .unwrap();
    let reopened = gdrive_desktop_core::SyncDb::open(&db_path).unwrap();
    let verify_bad = reopened.verify_compliance_audit_chain(None).unwrap();
    assert!(!verify_bad.valid);
    assert!(!verify_bad.violations.is_empty());
}

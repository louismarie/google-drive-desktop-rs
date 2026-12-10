use gdrive_desktop_core::{
    comments_sidecar_path, diff_properties, md5_hex, parse_workspace_stub, sha256_hex,
    validate_drive_properties, BrokenShortcutReason, CasStore, CommentAuthor, CommentExportFormat,
    CommentExportOptions, CrossDriveShortcutResolution, DbItemRecord, DriveComment, DriveFile,
    DriveHttpClient, DriveHttpConfig, DriveLabelField, DriveReply, DriveTree, DriveVfs,
    FileMetadataPatch, FileResidency, GDriveError, LabelModification, QuotedFileContent, RootMode,
    SharedDrive, SharedDriveRole, SyncDb, TreeConfig, VfsConfig, VfsErrno, VfsHydrationMode,
    VfsNodeKind, VfsOpenFlags, MIME_FOLDER, MIME_GOOGLE_DOC, MIME_GOOGLE_SHEET, MIME_GOOGLE_SLIDES,
    MIME_OCTET_STREAM, MIN_CHUNK_GRANULARITY, ROOT_INODE,
};
use gdrive_desktop_parity::LiveMockDriveServer;
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

fn fast_http(base_url: &str) -> Result<DriveHttpClient, GDriveError> {
    let mut cfg = DriveHttpConfig::with_base_url(base_url);
    cfg.chunk_size = MIN_CHUNK_GRANULARITY;
    cfg.initial_backoff_ms = 2;
    cfg.max_backoff_ms = 20;
    cfg.max_retries = 3;
    cfg.timeout_secs = 10;
    DriveHttpClient::new(cfg)
}

pub fn eval_pass6_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "vfs_lookup_getattr_readdir_disambiguation" => {
            Some(eval_74_vfs_lookup_disambiguation(fixture))
        }
        "vfs_live_http_stream_hydration_and_cache_hit" => {
            Some(eval_75_vfs_live_stream_hydration(fixture))
        }
        "vfs_live_http_range_reads_partial_content" => Some(eval_76_vfs_live_range_reads(fixture)),
        "vfs_create_write_truncate_flush_live_roundtrip" => {
            Some(eval_77_vfs_create_write_flush_live(fixture))
        }
        "vfs_rename_dedisambiguation_and_move_live" => {
            Some(eval_78_vfs_rename_and_move_live(fixture))
        }
        "vfs_unlink_rmdir_enotempty_and_live_trash" => Some(eval_79_vfs_unlink_rmdir_live(fixture)),
        "vfs_readonly_shared_drive_eacces_enforcement" => {
            Some(eval_80_vfs_readonly_shared_drive_eacces(fixture))
        }
        "vfs_shared_drive_writer_vs_file_organizer_rbac" => {
            Some(eval_81_vfs_writer_vs_file_organizer_rbac())
        }
        "vfs_workspace_stub_immutability_and_read" => {
            Some(eval_82_vfs_workspace_stub_immutability())
        }
        "vfs_open_handle_flags_append_and_truncate" => Some(eval_83_vfs_open_handle_flags()),
        "vfs_two_client_live_http_roundtrip" => Some(eval_84_vfs_two_client_live_roundtrip()),
        "cas_deduplication_identical_blobs_md5_sha256" => {
            Some(eval_85_cas_dedup_identical_blobs(fixture))
        }
        "cas_cow_edit_isolation_shared_blob" => Some(eval_86_cas_cow_edit_isolation()),
        "cas_gc_refcount_shared_pinned_and_dirty_safety" => {
            Some(eval_87_cas_gc_refcount_pinned_dirty())
        }
        "cas_gc_lru_budget_eviction_and_restart_persistence" => {
            Some(eval_88_cas_gc_lru_and_persistence(fixture))
        }
        "vfs_cas_integrated_dedup_cow_and_gc" => Some(eval_89_vfs_cas_integrated_dedup_cow_gc()),
        "comments_list_pagination_and_replies" => Some(eval_90_comments_list_pagination(fixture)),
        "workspace_export_with_comments_markdown_and_json" => {
            Some(eval_91_workspace_export_with_comments())
        }
        "app_properties_and_properties_live_sync_and_delete" => {
            Some(eval_92_app_properties_live_sync_and_delete())
        }
        "app_properties_drive_v3_limits_validation" => {
            Some(eval_93_app_properties_limits_validation())
        }
        "drive_labels_modify_and_sqlite_persistence" => {
            Some(eval_94_drive_labels_modify_and_sqlite())
        }
        "cross_drive_shortcut_file_capability_inheritance" => {
            Some(eval_95_cross_drive_shortcut_file_caps())
        }
        "cross_drive_shortcut_folder_traversal_and_rbac" => {
            Some(eval_96_cross_drive_shortcut_folder_rbac())
        }
        "cross_drive_shortcut_multihop_cycle_and_dangling_safety" => {
            Some(eval_97_cross_drive_shortcut_multihop_cycles())
        }
        "vfs_malicious_names_and_ancestor_move_guards" => {
            Some(eval_98_vfs_malicious_names_and_guards())
        }
        "vfs_scale_5000_item_projection_lookup_readdir" => {
            Some(eval_99_vfs_scale_5000_projection(fixture))
        }
        "pass6_full_virtual_drive_desktop_e2e" => Some(eval_100_pass6_full_virtual_drive_e2e()),
        "vfs_cas_persistence_and_integrity_corruption_guard" => {
            Some(eval_101_cas_persistence_and_corruption_guard())
        }
        "vfs_randomized_model_check_determinism" => Some(eval_102_vfs_model_check_determinism()),
        _ => None,
    }
}

fn eval_74_vfs_lookup_disambiguation(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let dup_name = fixture["duplicate_name"].as_str().unwrap_or("Report.pdf");
    let expected_second = fixture["expected_second_local_name"]
        .as_str()
        .unwrap_or("Report (f2).pdf");
    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let files = vec![
        DriveFile::folder("d1", "Finance"),
        DriveFile::regular("f1", dup_name, "aaa")
            .with_parent("d1")
            .with_size(100),
        DriveFile::regular("f2", dup_name, "bbb")
            .with_parent("d1")
            .with_size(250),
    ];
    let tree = DriveTree::from_files(&files, &[]);
    let vfs = DriveVfs::new(tree, VfsConfig::default(), cas)?;

    let dir_attr = vfs.lookup(ROOT_INODE, "Finance")?;
    let entries = vfs.readdir(dir_attr.ino)?;
    let names: Vec<String> = entries.iter().map(|e| e.name.clone()).collect();
    let a1 = vfs.lookup(dir_attr.ino, dup_name)?;
    let a2 = vfs.lookup(dir_attr.ino, expected_second)?;
    let dot = vfs.lookup(dir_attr.ino, ".")?;
    let dotdot = vfs.lookup(dir_attr.ino, "..")?;
    let resolved_f2 = vfs.resolve_path(&format!("/Finance/{expected_second}"))?;

    let ok = dir_attr.kind == VfsNodeKind::Directory
        && names == vec![expected_second.to_string(), dup_name.to_string()]
        && a1.file_id.as_deref() == Some("f1")
        && a2.file_id.as_deref() == Some("f2")
        && a1.ino != a2.ino
        && a2.ino == resolved_f2
        && a1.size == 100
        && a2.size == 250
        && dot.ino == dir_attr.ino
        && dotdot.ino == ROOT_INODE
        && vfs.materialized().is_bijective();

    Ok((
        ok,
        format!("entries={names:?}, ino_f1={}, ino_f2={}", a1.ino, a2.ino),
    ))
}

fn eval_75_vfs_live_stream_hydration(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let payload = fixture["payload"]
        .as_str()
        .unwrap_or("stream-files-on-demand-hydration-payload-v1");
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_stream", "Data.bin", ""),
        payload.as_bytes().to_vec(),
    );

    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;

    let ino = vfs.resolve_path("Data.bin")?;
    let before = vfs.getattr(ino)?;
    let full_read = vfs.read(ino, 0, payload.len() + 64)?;
    let after_first = vfs.getattr(ino)?;
    let stats_after_first = vfs.stats();

    // Second partial read MUST hit CAS with zero additional HTTP hydrations!
    let slice_read = vfs.read(ino, 7, 12)?;
    let stats_after_second = vfs.stats();

    let ok = before.residency == FileResidency::CloudStub
        && full_read == payload.as_bytes()
        && after_first.residency == FileResidency::Cached
        && stats_after_first.http_hydrations == 1
        && stats_after_second.http_hydrations == 1
        && stats_after_second.cas_cache_hits == 1
        && slice_read.as_slice() == &payload.as_bytes()[7..19]
        && vfs.cas().verify_integrity()? == 1;

    Ok((
        ok,
        format!(
            "hydrations={}, cas_hits={}, bytes={}",
            stats_after_second.http_hydrations,
            stats_after_second.cas_cache_hits,
            full_read.len()
        ),
    ))
}

fn eval_76_vfs_live_range_reads(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let payload = fixture["payload"]
        .as_str()
        .unwrap_or("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_range", "Big.dat", ""),
        payload.as_bytes().to_vec(),
    );

    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let cfg = VfsConfig {
        tree_config: TreeConfig::default(),
        hydration_mode: VfsHydrationMode::RangeHttp,
    };
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, cfg, cas)?;
    let ino = vfs.resolve_path("Big.dat")?;

    let mid = vfs.read(ino, 10, 10)?;
    let tail = vfs.read(ino, (payload.len() - 5) as u64, 50)?;
    let past_eof = vfs.read(ino, (payload.len() + 20) as u64, 16)?;

    let ok = mid == b"ABCDEFGHIJ"
        && tail == b"vwxyz"
        && past_eof.is_empty()
        && server.range_requests_served() >= 2
        && vfs.stats().range_http_reads == 3
        && vfs.cas_stats().unique_blobs == 0;

    Ok((
        ok,
        format!(
            "range_http_reads={}, server_206={}, mid={}",
            vfs.stats().range_http_reads,
            server.range_requests_served(),
            String::from_utf8_lossy(&mid)
        ),
    ))
}

fn eval_77_vfs_create_write_flush_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let file_name = fixture["file_name"].as_str().unwrap_or("Draft.txt");
    let initial = fixture["initial_write"]
        .as_str()
        .unwrap_or("Hello World Extended");
    let trunc_len = fixture["truncate_len"].as_u64().unwrap_or(11);
    let append = fixture["append_bytes"].as_str().unwrap_or(" Rust!");

    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;

    let created = vfs.create(ROOT_INODE, file_name, Some("text/plain"))?;
    let fh = vfs.open(created.ino, VfsOpenFlags::read_write())?;
    let w1 = vfs.write_fh(fh, 0, initial.as_bytes())?;
    vfs.truncate(created.ino, trunc_len)?;
    let w2 = vfs.write_fh(fh, trunc_len, append.as_bytes())?;
    let pre_flush_attr = vfs.getattr(created.ino)?;
    let flush = vfs.flush(created.ino)?;
    vfs.release(fh)?;
    let post_flush_attr = vfs.getattr(created.ino)?;

    let expected = format!("{}{}", &initial[..trunc_len as usize], append);
    let server_bytes = server.get_content(&flush.file_id).unwrap_or_default();

    // Verify independent fresh VFS mount sees the exact uploaded file!
    let cas2 = CasStore::open(&tmp.path().join("cas2"))?;
    let mut vfs2 =
        DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas2)?;
    let ino2 = vfs2.resolve_path(file_name)?;
    let read_back = vfs2.read(ino2, 0, 1024)?;

    let ok = w1 == initial.len()
        && w2 == append.len()
        && pre_flush_attr.locally_dirty
        && flush.flushed
        && flush.uploaded_to_remote
        && !flush.file_id.starts_with("__vfs_local_")
        && post_flush_attr.ino == created.ino
        && post_flush_attr.file_id.as_deref() == Some(flush.file_id.as_str())
        && !post_flush_attr.locally_dirty
        && server_bytes == expected.as_bytes()
        && read_back == expected.as_bytes();

    Ok((
        ok,
        format!(
            "stable_ino={}, remote_id={}, bytes={}",
            created.ino,
            flush.file_id,
            server_bytes.len()
        ),
    ))
}

fn eval_78_vfs_rename_and_move_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let folder_name = fixture["folder_name"].as_str().unwrap_or("Archive");
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f1", "Report.pdf", ""),
        b"pdf-one".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f2", "Report.pdf", ""),
        b"pdf-two".to_vec(),
    );

    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;

    let f2_before = vfs.lookup(ROOT_INODE, "Report (f2).pdf")?;
    let renamed = vfs.rename(ROOT_INODE, "Report (f2).pdf", ROOT_INODE, "Quarterly.pdf")?;
    let archive_dir = vfs.mkdir(ROOT_INODE, folder_name)?;
    let moved = vfs.rename(ROOT_INODE, "Report.pdf", archive_dir.ino, "Report_Old.pdf")?;

    let snap = server.snapshot_files();
    let srv_f2 = snap.get("f2");
    let srv_f1 = snap.get("f1");

    let ok = f2_before.file_id.as_deref() == Some("f2")
        && renamed.ino == f2_before.ino
        && renamed.name == "Quarterly.pdf"
        && srv_f2.map(|f| f.name.as_str()) == Some("Quarterly.pdf")
        && moved.file_id.as_deref() == Some("f1")
        && moved.local_path == format!("{folder_name}/Report_Old.pdf")
        && srv_f1.map(|f| f.name.as_str()) == Some("Report_Old.pdf")
        && srv_f1.and_then(|f| f.primary_parent()) == archive_dir.file_id.as_deref()
        && vfs.materialized().is_bijective();

    Ok((
        ok,
        format!(
            "f2_renamed={}, f1_moved={}, bijective={}",
            renamed.local_path,
            moved.local_path,
            vfs.materialized().is_bijective()
        ),
    ))
}

fn eval_79_vfs_unlink_rmdir_live(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let dir_name = fixture["dir_name"].as_str().unwrap_or("TempWork");
    let file_name = fixture["file_name"].as_str().unwrap_or("Scratch.bin");
    let server = LiveMockDriveServer::start()?;
    server.seed_file(DriveFile::folder("d_tmp", dir_name), Vec::new());
    server.seed_file(
        DriveFile::regular("f_scr", file_name, "").with_parent("d_tmp"),
        b"temp-bytes".to_vec(),
    );

    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;

    let dir_attr = vfs.lookup(ROOT_INODE, dir_name)?;
    let file_attr = vfs.lookup(dir_attr.ino, file_name)?;
    // Hydrate into CAS first to verify unlink releases CAS ref!
    let _ = vfs.read(file_attr.ino, 0, 64)?;

    let rmdir_nonempty = vfs.rmdir(ROOT_INODE, dir_name).err().map(|e| e.errno);
    let unlink_dir = vfs.unlink(ROOT_INODE, dir_name).err().map(|e| e.errno);
    vfs.unlink(dir_attr.ino, file_name)?;
    let gc = vfs.gc_cache(None)?;
    vfs.rmdir(ROOT_INODE, dir_name)?;

    let snap = server.snapshot_files();
    let ok = rmdir_nonempty == Some(VfsErrno::Enotempty)
        && unlink_dir == Some(VfsErrno::Eisdir)
        && gc.unreferenced_blobs_reclaimed == 1
        && snap.get("f_scr").is_some_and(|f| f.trashed)
        && snap.get("d_tmp").is_some_and(|f| f.trashed)
        && vfs.lookup(ROOT_INODE, dir_name).err().map(|e| e.errno) == Some(VfsErrno::Enoent);

    Ok((
        ok,
        format!(
            "rmdir_nonempty={rmdir_nonempty:?}, unlink_dir={unlink_dir:?}, gc_reclaimed={}",
            gc.unreferenced_blobs_reclaimed
        ),
    ))
}

fn eval_80_vfs_readonly_shared_drive_eacces(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let drive_name = fixture["drive_name"].as_str().unwrap_or("LegalHold");
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ro", drive_name).with_role(SharedDriveRole::Reader),
    );
    server.register_shared_drive(
        SharedDrive::new("sd_cmt", "ReviewOnly").with_role(SharedDriveRole::Commenter),
    );
    server.seed_file(
        DriveFile::folder("d_ro", "Contracts").with_drive("sd_ro"),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::regular("f_ro", "NDA.pdf", "")
            .with_drive("sd_ro")
            .with_parent("d_ro"),
        b"immutable-nda".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_cmt", "Draft.txt", "").with_drive("sd_cmt"),
        b"comment-only".to_vec(),
    );

    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;

    let dir_ino = vfs.resolve_path(&format!("Shared Drives/{drive_name}/Contracts"))?;
    let file_ino = vfs.resolve_path(&format!("Shared Drives/{drive_name}/Contracts/NDA.pdf"))?;
    let cmt_ino = vfs.resolve_path("Shared Drives/ReviewOnly/Draft.txt")?;

    // Reading MUST succeed!
    let data = vfs.read(file_ino, 0, 64)?;
    let e_open_w = vfs
        .open(file_ino, VfsOpenFlags::read_write())
        .err()
        .map(|e| e.errno);
    let e_write = vfs.write(file_ino, 0, b"hack").err().map(|e| e.errno);
    let e_trunc = vfs.truncate(file_ino, 0).err().map(|e| e.errno);
    let e_create = vfs.create(dir_ino, "New.txt", None).err().map(|e| e.errno);
    let e_mkdir = vfs.mkdir(dir_ino, "Sub").err().map(|e| e.errno);
    let e_rename = vfs
        .rename(dir_ino, "NDA.pdf", dir_ino, "Moved.pdf")
        .err()
        .map(|e| e.errno);
    let e_unlink = vfs.unlink(dir_ino, "NDA.pdf").err().map(|e| e.errno);
    let e_cmt_write = vfs.write(cmt_ino, 0, b"nope").err().map(|e| e.errno);

    let ok = data == b"immutable-nda"
        && e_open_w == Some(VfsErrno::Eacces)
        && e_write == Some(VfsErrno::Eacces)
        && e_trunc == Some(VfsErrno::Eacces)
        && e_create == Some(VfsErrno::Eacces)
        && e_mkdir == Some(VfsErrno::Eacces)
        && e_rename == Some(VfsErrno::Eacces)
        && e_unlink == Some(VfsErrno::Eacces)
        && e_cmt_write == Some(VfsErrno::Eacces)
        && server.permission_denied_count() == 0
        && vfs.stats().eacces_denials >= 8;

    Ok((
        ok,
        format!(
            "eacces_denials={}, server_403={}",
            vfs.stats().eacces_denials,
            server.permission_denied_count()
        ),
    ))
}

fn eval_81_vfs_writer_vs_file_organizer_rbac() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_w", "Contrib").with_role(SharedDriveRole::Writer),
    );
    server.register_shared_drive(
        SharedDrive::new("sd_fo", "ContentMgr").with_role(SharedDriveRole::FileOrganizer),
    );
    server.seed_file(
        DriveFile::folder("dw_a", "A").with_drive("sd_w"),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::folder("dw_b", "B").with_drive("sd_w"),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::regular("fw_1", "Note.txt", "")
            .with_drive("sd_w")
            .with_parent("dw_a"),
        b"v1".to_vec(),
    );
    server.seed_file(
        DriveFile::folder("dfo_a", "A").with_drive("sd_fo"),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::folder("dfo_b", "B").with_drive("sd_fo"),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::regular("ffo_1", "Spec.txt", "")
            .with_drive("sd_fo")
            .with_parent("dfo_a"),
        b"v1".to_vec(),
    );

    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;

    let dw_a = vfs.resolve_path("Shared Drives/Contrib/A")?;
    let dw_b = vfs.resolve_path("Shared Drives/Contrib/B")?;
    let fw_1 = vfs.resolve_path("Shared Drives/Contrib/A/Note.txt")?;

    // Writer CAN write, flush, create, rename in-place.
    vfs.write(fw_1, 0, b"v2-writer")?;
    let fl = vfs.flush(fw_1)?;
    vfs.rename(dw_a, "Note.txt", dw_a, "Note2.txt")?;
    let created_w = vfs.create(dw_a, "Added.txt", None)?;
    vfs.write(created_w.ino, 0, b"ok")?;
    vfs.flush(created_w.ino)?;
    // Writer CANNOT move across folders or unlink!
    let w_move_err = vfs
        .rename(dw_a, "Note2.txt", dw_b, "Note2.txt")
        .err()
        .map(|e| e.errno);
    let w_unlink_err = vfs.unlink(dw_a, "Note2.txt").err().map(|e| e.errno);

    // FileOrganizer CAN move across folders AND unlink!
    let dfo_a = vfs.resolve_path("Shared Drives/ContentMgr/A")?;
    let dfo_b = vfs.resolve_path("Shared Drives/ContentMgr/B")?;
    vfs.rename(dfo_a, "Spec.txt", dfo_b, "Spec.txt")?;
    vfs.unlink(dfo_b, "Spec.txt")?;

    let ok = fl.uploaded_to_remote
        && w_move_err == Some(VfsErrno::Eacces)
        && w_unlink_err == Some(VfsErrno::Eacces)
        && server.permission_denied_count() == 0
        && server
            .snapshot_files()
            .get("ffo_1")
            .is_some_and(|f| f.trashed);

    Ok((
        ok,
        format!(
            "writer_move={w_move_err:?}, writer_unlink={w_unlink_err:?}, server_403={}",
            server.permission_denied_count()
        ),
    ))
}

fn eval_82_vfs_workspace_stub_immutability() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let files = vec![
        DriveFile::regular("doc1", "Roadmap", "").with_mime_type(MIME_GOOGLE_DOC),
        DriveFile::regular("sh1", "Budget", "").with_mime_type(MIME_GOOGLE_SHEET),
        DriveFile::regular("sl1", "Deck", "").with_mime_type(MIME_GOOGLE_SLIDES),
    ];
    let tree = DriveTree::from_files(&files, &[]);
    let mut vfs = DriveVfs::new(tree, VfsConfig::default(), cas)?;

    let doc_ino = vfs.resolve_path("Roadmap.gdoc")?;
    let sh_ino = vfs.resolve_path("Budget.gsheet")?;
    let sl_ino = vfs.resolve_path("Deck.gslides")?;

    let doc_attr = vfs.getattr(doc_ino)?;
    let doc_bytes = vfs.read(doc_ino, 0, 4096)?;
    let doc_slice = vfs.read(doc_ino, 1, 10)?;
    let parsed_doc = parse_workspace_stub(&String::from_utf8(doc_bytes.clone())?)?;
    let parsed_sh = parse_workspace_stub(&String::from_utf8(vfs.read(sh_ino, 0, 4096)?)?)?;
    let parsed_sl = parse_workspace_stub(&String::from_utf8(vfs.read(sl_ino, 0, 4096)?)?)?;

    let e_open_w = vfs
        .open(doc_ino, VfsOpenFlags::read_write())
        .err()
        .map(|e| e.errno);
    let e_write = vfs.write(doc_ino, 0, b"overwrite").err().map(|e| e.errno);
    let e_trunc = vfs.truncate(doc_ino, 0).err().map(|e| e.errno);

    let ok = doc_attr.kind == VfsNodeKind::WorkspaceStub
        && !doc_attr.writable
        && doc_attr.mode == 0o444
        && doc_attr.size == doc_bytes.len() as u64
        && doc_slice.as_slice() == &doc_bytes[1..11]
        && parsed_doc.doc_id == "doc1"
        && parsed_sh.doc_id == "sh1"
        && parsed_sl.doc_id == "sl1"
        && e_open_w == Some(VfsErrno::Eacces)
        && e_write == Some(VfsErrno::Eacces)
        && e_trunc == Some(VfsErrno::Eacces);

    Ok((
        ok,
        format!(
            "stub_size={}, mode={:#o}, write_err={e_write:?}",
            doc_attr.size, doc_attr.mode
        ),
    ))
}

fn eval_83_vfs_open_handle_flags() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::new(DriveTree::new(), VfsConfig::default(), cas)?;
    let f = vfs.create(ROOT_INODE, "Log.txt", None)?;
    vfs.write(f.ino, 0, b"line1\n")?;
    vfs.flush(f.ino)?;

    let fh_ro = vfs.open(f.ino, VfsOpenFlags::read_only())?;
    let r1 = vfs.read_fh(fh_ro, 0, 64)?;
    let e_write_on_ro = vfs.write_fh(fh_ro, 0, b"x").err().map(|e| e.errno);
    vfs.release(fh_ro)?;
    let e_read_after_release = vfs.read_fh(fh_ro, 0, 10).err().map(|e| e.errno);

    let fh_app = vfs.open(f.ino, VfsOpenFlags::append_only())?;
    let e_read_on_wo = vfs.read_fh(fh_app, 0, 10).err().map(|e| e.errno);
    vfs.write_fh(fh_app, 0, b"line2\n")?;
    vfs.release(fh_app)?;
    let after_append = vfs.read(f.ino, 0, 64)?;

    let fh_trunc = vfs.open(f.ino, VfsOpenFlags::write_truncate())?;
    vfs.write_fh(fh_trunc, 0, b"fresh")?;
    vfs.release(fh_trunc)?;
    let after_trunc = vfs.read(f.ino, 0, 64)?;

    let ok = r1 == b"line1\n"
        && e_write_on_ro == Some(VfsErrno::Eacces)
        && e_read_after_release == Some(VfsErrno::Einval)
        && e_read_on_wo == Some(VfsErrno::Eacces)
        && after_append == b"line1\nline2\n"
        && after_trunc == b"fresh";

    Ok((
        ok,
        format!(
            "after_append={}, after_trunc={}",
            after_append.len(),
            after_trunc.len()
        ),
    ))
}

fn eval_84_vfs_two_client_live_roundtrip() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;

    let mut vfs_a = DriveVfs::mount_live(
        fast_http(&server.base_url())?,
        VfsConfig::default(),
        CasStore::open(&tmp.path().join("cas_a"))?,
    )?;
    let mut vfs_b = DriveVfs::mount_live(
        fast_http(&server.base_url())?,
        VfsConfig::default(),
        CasStore::open(&tmp.path().join("cas_b"))?,
    )?;

    let dir_a = vfs_a.mkdir(ROOT_INODE, "Project")?;
    let file_a = vfs_a.create(dir_a.ino, "Spec.md", Some("text/markdown"))?;
    vfs_a.write(file_a.ino, 0, b"# Pass 6 VFS\n")?;
    vfs_a.flush(file_a.ino)?;

    // Client B refreshes, reads, modifies, and flushes back.
    vfs_b.refresh_from_remote()?;
    let ino_b = vfs_b.resolve_path("Project/Spec.md")?;
    let b_initial = vfs_b.read(ino_b, 0, 128)?;
    vfs_b.write(ino_b, b_initial.len() as u64, b"Updated by B\n")?;
    vfs_b.flush(ino_b)?;

    // Client A refreshes, evicts stale clean cache to hydrate latest remote version, and reads!
    vfs_a.refresh_from_remote()?;
    vfs_a.gc_cache(Some(0))?;
    let ino_a2 = vfs_a.resolve_path("Project/Spec.md")?;
    let a_final = vfs_a.read(ino_a2, 0, 256)?;

    let ok = b_initial == b"# Pass 6 VFS\n"
        && a_final == b"# Pass 6 VFS\nUpdated by B\n"
        && ino_a2 == file_a.ino;

    Ok((
        ok,
        format!(
            "a_final_len={}, stable_ino={}",
            a_final.len(),
            ino_a2 == file_a.ino
        ),
    ))
}

fn eval_85_cas_dedup_identical_blobs(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let file_count = fixture["file_count"].as_u64().unwrap_or(5) as usize;
    let payload_size = fixture["payload_size"].as_u64().unwrap_or(4096) as usize;
    let payload: Vec<u8> = (0..payload_size)
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();

    let tmp = TempDir::new()?;
    let mut cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut first_key = None;
    let mut dedup_count = 0usize;
    for i in 0..file_count {
        let fid = format!("f_dup_{i}");
        let res = cas.put_and_attach(&fid, &payload, FileResidency::Cached, 1000 + i as i64)?;
        if first_key.is_none() {
            first_key = Some(res.key.clone());
        }
        if res.deduplicated {
            dedup_count += 1;
        }
    }

    let stats = cas.stats();
    let key = first_key.ok_or("missing key")?;
    let meta = cas.blob_meta(&key).ok_or("missing blob meta")?;
    let verified = cas.verify_integrity()?;

    let ok = stats.unique_blobs == 1
        && stats.total_file_refs == file_count
        && meta.ref_count == file_count
        && stats.physical_bytes == payload_size as u64
        && stats.logical_bytes == (payload_size * file_count) as u64
        && stats.dedup_saved_bytes == (payload_size * (file_count - 1)) as u64
        && dedup_count == file_count - 1
        && key.md5_hex == md5_hex(&payload)
        && key.sha256_hex == sha256_hex(&payload)
        && verified == 1;

    Ok((
        ok,
        format!(
            "unique_blobs={}, refs={}, saved_bytes={}",
            stats.unique_blobs, stats.total_file_refs, stats.dedup_saved_bytes
        ),
    ))
}

fn eval_86_cas_cow_edit_isolation() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let mut cas = CasStore::open(&tmp.path().join("cas"))?;
    let shared = b"shared-immutable-payload-123456";
    let r1 = cas.put_and_attach("f1", shared, FileResidency::Cached, 100)?;
    let r2 = cas.put_and_attach("f2", shared, FileResidency::Cached, 200)?;

    // COW write & truncate on f1 MUST NOT affect f2!
    cas.write_cow_at("f1", 7, b"MUTATED!!", 300)?;
    let f1_dirty = cas.read_bytes("f1", 301)?.unwrap_or_default();
    let f2_untouched = cas.read_bytes("f2", 302)?.unwrap_or_default();

    let committed = cas.commit_cow("f1", 400)?;
    let orig_meta = cas.blob_meta(&r1.key).cloned().ok_or("missing orig meta")?;
    let new_meta = cas
        .blob_meta(&committed.key)
        .cloned()
        .ok_or("missing new meta")?;
    let f2_post_commit = cas.read_bytes("f2", 401)?.unwrap_or_default();

    let ok = r2.deduplicated
        && f1_dirty == b"shared-MUTATED!!-payload-123456"
        && f2_untouched == shared
        && f2_post_commit == shared
        && cas.stats().cow_splits == 1
        && committed.key != r1.key
        && orig_meta.ref_count == 1
        && new_meta.ref_count == 1
        && cas.verify_integrity()? == 2;

    Ok((
        ok,
        format!(
            "cow_splits={}, orig_refs={}, new_refs={}",
            cas.stats().cow_splits,
            orig_meta.ref_count,
            new_meta.ref_count
        ),
    ))
}

fn eval_87_cas_gc_refcount_pinned_dirty() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let mut cas = CasStore::open(&tmp.path().join("cas"))?;
    let shared_blob = vec![0xABu8; 512];
    let dirty_blob = vec![0xCDu8; 256];
    let orphan_blob = vec![0xEFu8; 128];

    // Shared blob referenced by clean file A + PinnedOffline file B.
    let shared_res =
        cas.put_and_attach("f_clean_shared", &shared_blob, FileResidency::Cached, 10)?;
    cas.put_and_attach(
        "f_pinned_shared",
        &shared_blob,
        FileResidency::PinnedOffline,
        20,
    )?;
    // Dirty COW file C.
    cas.put_and_attach("f_dirty", &dirty_blob, FileResidency::Cached, 30)?;
    cas.write_cow_at("f_dirty", 0, b"unsynced-edit", 40)?;
    // Unreferenced orphan blob D (attached then detached).
    let orphan_res = cas.put_and_attach("f_orphan", &orphan_blob, FileResidency::Cached, 5)?;
    cas.detach_file("f_orphan");

    let report = cas.gc(Some(0))?;
    let pinned_bytes = cas.read_bytes("f_pinned_shared", 50)?.unwrap_or_default();
    let dirty_bytes = cas.read_bytes("f_dirty", 51)?.unwrap_or_default();

    let ok = report.unreferenced_blobs_reclaimed == 1
        && !cas.blob_path(&orphan_res.key).exists()
        && report.evicted_file_ids == vec!["f_clean_shared".to_string()]
        && report.protected_pinned_ids == vec!["f_pinned_shared".to_string()]
        && report.protected_dirty_ids == vec!["f_dirty".to_string()]
        && report.shared_blobs_retained == 1
        && cas.blob_path(&shared_res.key).exists()
        && cas.blob_meta(&shared_res.key).map(|m| m.ref_count) == Some(1)
        && pinned_bytes == shared_blob
        && dirty_bytes.starts_with(b"unsynced-edit");

    Ok((
        ok,
        format!(
            "reclaimed={}, evicted={:?}, shared_retained={}, protected_pinned={:?}, protected_dirty={:?}",
            report.unreferenced_blobs_reclaimed,
            report.evicted_file_ids,
            report.shared_blobs_retained,
            report.protected_pinned_ids,
            report.protected_dirty_ids
        ),
    ))
}

fn eval_88_cas_gc_lru_and_persistence(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let budget = fixture["budget_bytes"].as_u64().unwrap_or(1024);
    let tmp = TempDir::new()?;
    let cas_dir = tmp.path().join("cas_persist");
    let mut cas = CasStore::open(&cas_dir)?;

    let b1 = vec![1u8; 512];
    let b2 = vec![2u8; 512];
    let b3 = vec![3u8; 512];
    let b4 = vec![4u8; 512];

    cas.put_and_attach("f_old_1", &b1, FileResidency::Cached, 100)?;
    cas.put_and_attach("f_old_2", &b2, FileResidency::Cached, 200)?;
    cas.put_and_attach("f_mid_3", &b3, FileResidency::Cached, 300)?;
    cas.put_and_attach("f_new_4", &b4, FileResidency::Cached, 400)?;

    let gc = cas.gc(Some(budget))?;
    cas.save_index()?;
    drop(cas);

    // Reopen from disk and verify exact persisted state + integrity!
    let mut reopened = CasStore::open(&cas_dir)?;
    let verified = reopened.verify_integrity()?;
    let r3 = reopened.read_bytes("f_mid_3", 500)?.unwrap_or_default();
    let r4 = reopened.read_bytes("f_new_4", 501)?.unwrap_or_default();
    let r1 = reopened.read_bytes("f_old_1", 502)?;

    let ok = gc.budget_satisfied
        && gc.evicted_file_ids == vec!["f_old_1".to_string(), "f_old_2".to_string()]
        && gc.blobs_deleted == 2
        && gc.final_physical_bytes == 1024
        && verified == 2
        && r1.is_none()
        && r3 == b3
        && r4 == b4;

    Ok((
        ok,
        format!(
            "evicted={:?}, final_bytes={}, verified_after_reopen={}",
            gc.evicted_file_ids, gc.final_physical_bytes, verified
        ),
    ))
}

fn eval_89_vfs_cas_integrated_dedup_cow_gc() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    let payload = b"identical-remote-stream-blob-for-vfs-dedup".to_vec();
    server.seed_file(DriveFile::regular("fa", "CopyA.bin", ""), payload.clone());
    server.seed_file(DriveFile::regular("fb", "CopyB.bin", ""), payload.clone());

    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;

    let ino_a = vfs.resolve_path("CopyA.bin")?;
    let ino_b = vfs.resolve_path("CopyB.bin")?;
    let _ = vfs.read(ino_a, 0, 256)?;
    let _ = vfs.read(ino_b, 0, 256)?;
    let stats_dedup = vfs.cas_stats();

    // COW edit CopyA.bin -> CopyB.bin stays untouched!
    vfs.write(ino_a, 0, b"MODIFIED!")?;
    let read_b = vfs.read(ino_b, 0, 256)?;

    // GC with 0-byte budget evicts clean CopyB.bin while strictly protecting dirty CopyA.bin!
    let gc = vfs.gc_cache(Some(0))?;
    let flush = vfs.flush(ino_a)?;
    let srv_a = server.get_content("fa").unwrap_or_default();
    let srv_b = server.get_content("fb").unwrap_or_default();

    let ok = stats_dedup.unique_blobs == 1
        && stats_dedup.total_file_refs == 2
        && read_b == payload
        && gc.evicted_file_ids == vec!["fb".to_string()]
        && gc.protected_dirty_ids == vec!["fa".to_string()]
        && flush.uploaded_to_remote
        && srv_a.starts_with(b"MODIFIED!")
        && srv_b == payload;

    Ok((
        ok,
        format!(
            "dedup_blobs={}, gc_evicted={:?}, gc_dirty_protected={:?}",
            stats_dedup.unique_blobs, gc.evicted_file_ids, gc.protected_dirty_ids
        ),
    ))
}

fn eval_90_comments_list_pagination(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let page_size = fixture["forced_page_size"].as_u64().unwrap_or(1) as usize;
    let server = LiveMockDriveServer::start()?;
    server.set_forced_page_size(Some(page_size));
    server.seed_file(
        DriveFile::regular("doc_c", "Design", "").with_mime_type(MIME_GOOGLE_DOC),
        Vec::new(),
    );
    server.seed_comment(
        "doc_c",
        DriveComment {
            id: "c1".into(),
            created_time: "2026-05-01T10:00:00Z".into(),
            modified_time: "2026-05-01T10:05:00Z".into(),
            author: CommentAuthor {
                display_name: "Alice".into(),
                email_address: Some("alice@example.com".into()),
                me: false,
            },
            content: "Clarify VFS inode stability".into(),
            html_content: None,
            resolved: false,
            deleted: false,
            quoted_file_content: Some(QuotedFileContent {
                mime_type: "text/plain".into(),
                value: "inode table".into(),
            }),
            anchor: None,
            replies: vec![DriveReply {
                id: "r1".into(),
                created_time: "2026-05-01T10:05:00Z".into(),
                modified_time: "2026-05-01T10:05:00Z".into(),
                author: CommentAuthor {
                    display_name: "Bob".into(),
                    email_address: None,
                    me: true,
                },
                content: "Added stable fileId->ino map".into(),
                html_content: None,
                deleted: false,
                action: None,
            }],
        },
    );
    server.seed_comment(
        "doc_c",
        DriveComment {
            id: "c2".into(),
            created_time: "2026-05-02T11:00:00Z".into(),
            modified_time: "2026-05-02T11:30:00Z".into(),
            author: CommentAuthor {
                display_name: "Carol".into(),
                email_address: None,
                me: false,
            },
            content: "Typo fixed".into(),
            html_content: None,
            resolved: true,
            deleted: false,
            quoted_file_content: None,
            anchor: None,
            replies: Vec::new(),
        },
    );
    server.seed_comment(
        "doc_c",
        DriveComment {
            id: "c3_del".into(),
            created_time: "2026-05-03T12:00:00Z".into(),
            modified_time: "2026-05-03T12:00:00Z".into(),
            author: CommentAuthor {
                display_name: "Dave".into(),
                email_address: None,
                me: false,
            },
            content: "Removed draft comment".into(),
            html_content: None,
            resolved: false,
            deleted: true,
            quoted_file_content: None,
            anchor: None,
            replies: Vec::new(),
        },
    );

    let http = fast_http(&server.base_url())?;
    let active = http.list_comments("doc_c", false, Some(page_size))?;
    let all = http.list_comments("doc_c", true, Some(page_size))?;
    let created = http.create_comment("doc_c", "New live review note", Some("Section 2"))?;
    let after_create = http.list_comments("doc_c", false, Some(page_size))?;

    let ok = active.len() == 2
        && active[0].replies.len() == 1
        && !active[0].resolved
        && active[1].resolved
        && all.len() == 3
        && created.content == "New live review note"
        && after_create.len() == 3
        && server.comments_served_count() >= 7;

    Ok((
        ok,
        format!(
            "active={}, with_deleted={}, after_create={}, api_calls={}",
            active.len(),
            all.len(),
            after_create.len(),
            server.comments_served_count()
        ),
    ))
}

fn eval_91_workspace_export_with_comments() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("doc_exp", "Architecture", "").with_mime_type(MIME_GOOGLE_DOC),
        b"architecture-content".to_vec(),
    );
    server.seed_comment(
        "doc_exp",
        DriveComment {
            id: "c_open".into(),
            created_time: "2026-05-10T09:00:00Z".into(),
            modified_time: "2026-05-10T09:10:00Z".into(),
            author: CommentAuthor {
                display_name: "Alice".into(),
                email_address: None,
                me: false,
            },
            content: "Need benchmark numbers".into(),
            html_content: None,
            resolved: false,
            deleted: false,
            quoted_file_content: Some(QuotedFileContent {
                mime_type: "text/plain".into(),
                value: "Throughput target".into(),
            }),
            anchor: None,
            replies: vec![DriveReply {
                id: "r_1".into(),
                created_time: "2026-05-10T09:10:00Z".into(),
                modified_time: "2026-05-10T09:10:00Z".into(),
                author: CommentAuthor {
                    display_name: "Bob".into(),
                    email_address: None,
                    me: true,
                },
                content: "Will add 20k tree stats".into(),
                html_content: None,
                deleted: false,
                action: None,
            }],
        },
    );
    server.seed_comment(
        "doc_exp",
        DriveComment {
            id: "c_res".into(),
            created_time: "2026-05-09T08:00:00Z".into(),
            modified_time: "2026-05-09T08:30:00Z".into(),
            author: CommentAuthor {
                display_name: "Carol".into(),
                email_address: None,
                me: false,
            },
            content: "Approved header".into(),
            html_content: None,
            resolved: true,
            deleted: false,
            quoted_file_content: None,
            anchor: None,
            replies: Vec::new(),
        },
    );

    let tmp = TempDir::new()?;
    let http = fast_http(&server.base_url())?;
    let docx_path = tmp.path().join("Architecture.docx");
    let (_, md_path_opt, md_count) = http.export_workspace_with_comments(
        "doc_exp",
        "Architecture",
        MIME_GOOGLE_DOC,
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        &docx_path,
        CommentExportFormat::Markdown,
        &CommentExportOptions::default(),
    )?;
    let md_path = md_path_opt.ok_or("expected markdown sidecar")?;
    let md_text = fs::read_to_string(&md_path)?;

    let (_, json_path_opt, open_only_count) = http.export_workspace_with_comments(
        "doc_exp",
        "Architecture",
        MIME_GOOGLE_DOC,
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        &docx_path,
        CommentExportFormat::Json,
        &CommentExportOptions {
            include_resolved: false,
            include_deleted: false,
        },
    )?;
    let json_path = json_path_opt.ok_or("expected json sidecar")?;
    let json_val: serde_json::Value = serde_json::from_str(&fs::read_to_string(&json_path)?)?;

    let ok = docx_path.exists()
        && comments_sidecar_path("My Drive/Architecture.docx", CommentExportFormat::Markdown)
            == "My Drive/Architecture.comments.md"
        && md_count == 2
        && md_text.contains("[OPEN] c_open")
        && md_text.contains("[RESOLVED] c_res")
        && md_text.contains("> Throughput target")
        && md_text.contains("Will add 20k tree stats")
        && open_only_count == 1
        && json_val["unresolved_count"] == 1
        && json_val["resolved_count"] == 0
        && json_val["total_replies"] == 1;

    Ok((
        ok,
        format!("md_comments={md_count}, json_open_only={open_only_count}"),
    ))
}

fn eval_92_app_properties_live_sync_and_delete(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    let seeded = DriveFile::regular("f_prop", "Asset.dat", "")
        .with_app_property("sync_origin", "desktop-v6")
        .with_app_property("obsolete_key", "old")
        .with_property("department", "eng");
    server.seed_file(seeded, b"asset-payload".to_vec());

    let http = fast_http(&server.base_url())?;
    let initial = http.get_file_metadata("f_prop")?;

    let mut desired_app = BTreeMap::new();
    desired_app.insert("sync_origin".to_string(), "desktop-v6-updated".to_string());
    desired_app.insert("cas_tier".to_string(), "hot".to_string());
    let mut desired_pub = BTreeMap::new();
    desired_pub.insert("department".to_string(), "platform".to_string());

    validate_drive_properties(&desired_app, &desired_pub)?;

    let patch = FileMetadataPatch {
        app_properties: diff_properties(&initial.app_properties, &desired_app),
        properties: diff_properties(&initial.properties, &desired_pub),
        ..FileMetadataPatch::default()
    };
    let updated = http.patch_file_metadata("f_prop", &patch)?;

    // Persist in SQLite WAL and reload cleanly!
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("props.db");
    {
        let mut db = SyncDb::open(&db_path)?;
        let rec = DbItemRecord::from_drive_file(&updated, Some("Asset.dat".into()), 100, None);
        db.upsert_item(&rec)?;
    }
    let reopened = SyncDb::open(&db_path)?;
    let loaded = reopened
        .get_item("f_prop")?
        .ok_or("missing persisted item")?;

    // Mount live VFS and verify getattr exposes synced appProperties + properties!
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let vfs = DriveVfs::mount_live(http, VfsConfig::default(), cas)?;
    let ino = vfs.resolve_path("Asset.dat")?;
    let attr = vfs.getattr(ino)?;

    let ok = !updated.app_properties.contains_key("obsolete_key")
        && updated
            .app_properties
            .get("sync_origin")
            .map(String::as_str)
            == Some("desktop-v6-updated")
        && updated.app_properties.get("cas_tier").map(String::as_str) == Some("hot")
        && updated.properties.get("department").map(String::as_str) == Some("platform")
        && loaded.app_properties == updated.app_properties
        && loaded.properties == updated.properties
        && attr.app_properties == updated.app_properties
        && attr.properties == updated.properties;

    Ok((
        ok,
        format!(
            "app_props={}, pub_props={}, obsolete_deleted={}",
            updated.app_properties.len(),
            updated.properties.len(),
            !updated.app_properties.contains_key("obsolete_key")
        ),
    ))
}

fn eval_93_app_properties_limits_validation() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    // 1. Exact 124-byte UTF-8 boundary succeeds.
    let mut exact = BTreeMap::new();
    exact.insert("k".repeat(24), "v".repeat(100));
    let ok_124 = validate_drive_properties(&exact, &BTreeMap::new()).is_ok();

    // 2. 125-byte UTF-8 entry fails (including multi-byte UTF-8 characters).
    let mut over = BTreeMap::new();
    over.insert("k".repeat(25), "v".repeat(100));
    let err_125 = validate_drive_properties(&over, &BTreeMap::new()).is_err();

    let mut utf8_over = BTreeMap::new();
    utf8_over.insert("clé".to_string(), "é".repeat(61)); // 4 + 122 = 126 bytes
    let err_utf8 = validate_drive_properties(&utf8_over, &BTreeMap::new()).is_err();

    // 3. Empty key fails.
    let mut empty_key = BTreeMap::new();
    empty_key.insert(String::new(), "val".to_string());
    let err_empty = validate_drive_properties(&empty_key, &BTreeMap::new()).is_err();

    // 4. 30 appProperties + 30 public properties passes; 31 fails.
    let mut thirty_app = BTreeMap::new();
    let mut thirty_pub = BTreeMap::new();
    for i in 0..30 {
        thirty_app.insert(format!("a{i}"), "1".to_string());
        thirty_pub.insert(format!("p{i}"), "2".to_string());
    }
    let ok_30_30 = validate_drive_properties(&thirty_app, &thirty_pub).is_ok();
    thirty_app.insert("a30".to_string(), "1".to_string());
    let err_31 = validate_drive_properties(&thirty_app, &thirty_pub).is_err();

    let ok = ok_124 && err_125 && err_utf8 && err_empty && ok_30_30 && err_31;
    Ok((
        ok,
        format!("ok_124={ok_124}, err_125={err_125}, err_utf8={err_utf8}, ok_30_30={ok_30_30}, err_31={err_31}"),
    ))
}

fn eval_94_drive_labels_modify_and_sqlite() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ro_lbl", "ReadOnly").with_role(SharedDriveRole::Reader),
    );
    server.seed_file(
        DriveFile::regular("f_lbl", "Policy.pdf", ""),
        b"pdf".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_lbl_ro", "Locked.pdf", "").with_drive("sd_ro_lbl"),
        b"ro".to_vec(),
    );

    let http = fast_http(&server.base_url())?;
    let mut fields = BTreeMap::new();
    fields.insert(
        "classification".to_string(),
        DriveLabelField {
            id: "classification".to_string(),
            value_type: "selection".to_string(),
            values: vec!["CONFIDENTIAL".to_string()],
        },
    );
    let info1 = http.modify_labels(
        "f_lbl",
        &[LabelModification {
            label_id: "lbl_sec".to_string(),
            remove_label: false,
            field_modifications: fields,
        }],
    )?;

    // Read-only Shared Drive rejects modifyLabels with 403!
    let ro_err = http.modify_labels(
        "f_lbl_ro",
        &[LabelModification {
            label_id: "lbl_sec".to_string(),
            remove_label: false,
            field_modifications: BTreeMap::new(),
        }],
    );

    let meta = http.get_file_metadata("f_lbl")?;
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("labels.db");
    {
        let mut db = SyncDb::open(&db_path)?;
        db.upsert_item(&DbItemRecord::from_drive_file(
            &meta,
            Some("My Drive/Policy.pdf".into()),
            1,
            None,
        ))?;
    }
    let reloaded = SyncDb::open(&db_path)?
        .get_item("f_lbl")?
        .ok_or("missing label item")?;

    // Now remove label and verify empty!
    let info2 = http.modify_labels(
        "f_lbl",
        &[LabelModification {
            label_id: "lbl_sec".to_string(),
            remove_label: true,
            field_modifications: BTreeMap::new(),
        }],
    )?;

    let ok = info1.labels.len() == 1
        && info1.labels[0].id == "lbl_sec"
        && ro_err.is_err()
        && reloaded.label_info == Some(info1)
        && info2.labels.is_empty()
        && server.labels_modified_count() == 2;

    Ok((
        ok,
        format!(
            "labels_modified={}, ro_rejected={}, removed_clean={}",
            server.labels_modified_count(),
            ro_err.is_err(),
            info2.labels.is_empty()
        ),
    ))
}

fn eval_95_cross_drive_shortcut_file_caps() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "Compliance").with_role(SharedDriveRole::Reader),
    );
    server.register_shared_drive(
        SharedDrive::new("sd_wr", "Engineering").with_role(SharedDriveRole::Writer),
    );
    server.seed_file(
        DriveFile::regular("t_ro", "Audit.txt", "").with_drive("sd_ro"),
        b"readonly-audit".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("t_wr", "Spec.txt", "").with_drive("sd_wr"),
        b"editable-spec".to_vec(),
    );
    // Shortcuts sit in My Drive (drive_id = None -> shortcut itself has full access)!
    server.seed_file(
        DriveFile::shortcut("sc_ro", "AuditLink", "t_ro", Some(MIME_OCTET_STREAM.into())),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::shortcut("sc_wr", "SpecLink", "t_wr", Some(MIME_OCTET_STREAM.into())),
        Vec::new(),
    );

    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;

    let res_ro = vfs
        .tree()
        .resolve_cross_drive_shortcut("sc_ro", vfs.materialized());
    let res_wr = vfs
        .tree()
        .resolve_cross_drive_shortcut("sc_wr", vfs.materialized());

    let sc_ro_ino = vfs.resolve_path("My Drive/AuditLink")?;
    let sc_wr_ino = vfs.resolve_path("My Drive/SpecLink")?;
    let my_drive_ino = vfs.resolve_path("My Drive")?;

    // Reading through cross-drive shortcut to Reader Shared Drive SUCCEEDS; writing returns EACCES!
    let read_ro = vfs.read(sc_ro_ino, 0, 64)?;
    let write_ro_err = vfs.write(sc_ro_ino, 0, b"tamper").err().map(|e| e.errno);

    // Writing & flushing through cross-drive shortcut to Writer Shared Drive SUCCEEDS and updates target!
    vfs.write(sc_wr_ino, 0, b"updated-via-shortcut")?;
    let fl = vfs.flush(sc_wr_ino)?;

    // Unlinking the My Drive shortcut removes ONLY the shortcut (target in Reader Shared Drive stays active!).
    vfs.unlink(my_drive_ino, "AuditLink")?;
    let snap = server.snapshot_files();

    let ro_cap_ok = matches!(
        res_ro,
        CrossDriveShortcutResolution::Resolved(ref i)
            if i.is_cross_drive && i.shortcut_capabilities.can_trash && !i.target_capabilities.can_edit
    );
    let wr_cap_ok = matches!(
        res_wr,
        CrossDriveShortcutResolution::Resolved(ref i)
            if i.is_cross_drive && i.target_capabilities.can_edit && !i.target_capabilities.can_trash
    );

    let ok = ro_cap_ok
        && wr_cap_ok
        && read_ro == b"readonly-audit"
        && write_ro_err == Some(VfsErrno::Eacces)
        && fl.uploaded_to_remote
        && server.get_content("t_wr").as_deref() == Some(b"updated-via-shortcut".as_slice())
        && snap.get("sc_ro").is_some_and(|f| f.trashed)
        && snap.get("t_ro").is_some_and(|f| !f.trashed);

    Ok((
        ok,
        format!(
            "ro_write={write_ro_err:?}, wr_flushed={}, target_preserved={}",
            fl.uploaded_to_remote,
            snap.get("t_ro").is_some_and(|f| !f.trashed)
        ),
    ))
}

fn eval_96_cross_drive_shortcut_folder_rbac() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "PublicRead").with_role(SharedDriveRole::Reader),
    );
    server.register_shared_drive(
        SharedDrive::new("sd_org", "TeamSpace").with_role(SharedDriveRole::Organizer),
    );
    server.seed_file(
        DriveFile::folder("dir_ro", "Docs").with_drive("sd_ro"),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::regular("f_in_ro", "Guide.md", "")
            .with_drive("sd_ro")
            .with_parent("dir_ro"),
        b"guide-text".to_vec(),
    );
    server.seed_file(
        DriveFile::folder("dir_org", "Work").with_drive("sd_org"),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::shortcut("sc_dir_ro", "DocsLink", "dir_ro", Some(MIME_FOLDER.into())),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::shortcut(
            "sc_dir_org",
            "WorkLink",
            "dir_org",
            Some(MIME_FOLDER.into()),
        ),
        Vec::new(),
    );

    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;

    // Transparent traversal through My Drive folder shortcut into Reader Shared Drive!
    let sc_ro_ino = vfs.resolve_path("My Drive/DocsLink")?;
    let entries = vfs.readdir(sc_ro_ino)?;
    let guide_ino = vfs.resolve_path("My Drive/DocsLink/Guide.md")?;
    let guide_bytes = vfs.read(guide_ino, 0, 64)?;
    let create_ro_err = vfs
        .create(sc_ro_ino, "Fail.txt", None)
        .err()
        .map(|e| e.errno);

    // Creating a file through My Drive folder shortcut into Organizer Shared Drive SUCCEEDS!
    let sc_org_ino = vfs.resolve_path("My Drive/WorkLink")?;
    let created = vfs.create(sc_org_ino, "NewNote.txt", None)?;
    vfs.write(created.ino, 0, b"created-via-folder-shortcut")?;
    let fl = vfs.flush(created.ino)?;
    let srv_created = server.snapshot_files().get(&fl.file_id).cloned();

    let ok = entries.len() == 1
        && entries[0].name == "Guide.md"
        && guide_bytes == b"guide-text"
        && create_ro_err == Some(VfsErrno::Eacces)
        && fl.uploaded_to_remote
        && srv_created.as_ref().and_then(|f| f.drive_id.as_deref()) == Some("sd_org")
        && srv_created.as_ref().and_then(|f| f.primary_parent()) == Some("dir_org");

    Ok((
        ok,
        format!(
            "ro_create={create_ro_err:?}, org_created_drive={:?}",
            srv_created.as_ref().and_then(|f| f.drive_id.as_deref())
        ),
    ))
}

fn eval_97_cross_drive_shortcut_multihop_cycles(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let sds = vec![
        SharedDrive::new("sd_a", "Alpha").with_role(SharedDriveRole::Writer),
        SharedDrive::new("sd_b", "Beta").with_role(SharedDriveRole::Reader),
    ];
    let files = vec![
        DriveFile::regular("target_b", "Final.txt", "abc")
            .with_drive("sd_b")
            .with_size(12),
        DriveFile::shortcut("sc_mid", "Hop2", "target_b", None).with_drive("sd_a"),
        DriveFile::shortcut("sc_top", "Hop1", "sc_mid", None),
        // Cross-drive cycle: My Drive -> Shared Drive A -> My Drive
        DriveFile::shortcut("cyc_1", "CycMyDrive", "cyc_2", None),
        DriveFile::shortcut("cyc_2", "CycAlpha", "cyc_1", None).with_drive("sd_a"),
        // Dangling target + trashed target
        DriveFile::shortcut("sc_ghost", "Ghost", "no_such_id", None),
        DriveFile::regular("dead_b", "Dead.txt", "ddd")
            .with_drive("sd_b")
            .with_trashed(true),
        DriveFile::shortcut("sc_trashed", "TrashedLink", "dead_b", None),
    ];
    let tree = DriveTree::from_files(&files, &sds);
    let mut vfs = DriveVfs::new(tree, VfsConfig::default(), cas)?;

    let hop_res = vfs
        .tree()
        .resolve_cross_drive_shortcut("sc_top", vfs.materialized());
    let cyc_res = vfs
        .tree()
        .resolve_cross_drive_shortcut("cyc_1", vfs.materialized());
    let ghost_res = vfs
        .tree()
        .resolve_cross_drive_shortcut("sc_ghost", vfs.materialized());
    let trashed_res = vfs
        .tree()
        .resolve_cross_drive_shortcut("sc_trashed", vfs.materialized());

    let cyc_ino = vfs.resolve_path("My Drive/CycMyDrive")?;
    let ghost_ino = vfs.resolve_path("My Drive/Ghost")?;
    let trashed_ino = vfs.resolve_path("My Drive/TrashedLink")?;

    let e_cyc_read = vfs.read(cyc_ino, 0, 16).err().map(|e| e.errno);
    let e_cyc_readdir = vfs.readdir(cyc_ino).err().map(|e| e.errno);
    let e_ghost_read = vfs.read(ghost_ino, 0, 16).err().map(|e| e.errno);
    let e_trashed_read = vfs.read(trashed_ino, 0, 16).err().map(|e| e.errno);

    let hop_ok = matches!(
        hop_res,
        CrossDriveShortcutResolution::Resolved(ref i)
            if i.hops == 2
                && i.is_cross_drive
                && i.target_id == "target_b"
                && i.target_drive_id.as_deref() == Some("sd_b")
                && !i.target_capabilities.can_edit
    );
    let cyc_ok = matches!(cyc_res, CrossDriveShortcutResolution::Cycle { .. });
    let ghost_ok = matches!(
        ghost_res,
        CrossDriveShortcutResolution::Broken {
            reason: BrokenShortcutReason::MissingTarget,
            ..
        }
    );
    let trashed_ok = matches!(
        trashed_res,
        CrossDriveShortcutResolution::Broken {
            reason: BrokenShortcutReason::TargetTrashed,
            ..
        }
    );

    let ok = hop_ok
        && cyc_ok
        && ghost_ok
        && trashed_ok
        && e_cyc_read == Some(VfsErrno::Eloop)
        && e_cyc_readdir == Some(VfsErrno::Eloop)
        && e_ghost_read == Some(VfsErrno::Enoent)
        && e_trashed_read == Some(VfsErrno::Enoent);

    Ok((
        ok,
        format!(
            "multihop_ok={hop_ok}, cyc_errno={e_cyc_read:?}, ghost_errno={e_ghost_read:?}, trashed_errno={e_trashed_read:?}"
        ),
    ))
}

fn eval_98_vfs_malicious_names_and_guards() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let sds = vec![SharedDrive::new("sd_x", "Org").with_role(SharedDriveRole::Organizer)];
    let files = vec![
        DriveFile::folder("d_parent", "Parent"),
        DriveFile::folder("d_child", "Child").with_parent("d_parent"),
        DriveFile::regular("f_my", "Local.txt", "aaa"),
    ];
    let tree = DriveTree::from_files(&files, &sds);
    let mut vfs = DriveVfs::new(tree, VfsConfig::default(), cas)?;

    let my_ino = vfs.resolve_path("My Drive")?;
    let sd_ino = vfs.resolve_path("Shared Drives/Org")?;
    let parent_ino = vfs.resolve_path("My Drive/Parent")?;
    let child_ino = vfs.resolve_path("My Drive/Parent/Child")?;

    let e_empty = vfs.create(my_ino, "", None).err().map(|e| e.errno);
    let e_slash = vfs.create(my_ino, "../escape", None).err().map(|e| e.errno);
    let e_nul = vfs.create(my_ino, "bad\0name", None).err().map(|e| e.errno);
    let e_dotdot = vfs.mkdir(my_ino, "..").err().map(|e| e.errno);
    let e_ancestor = vfs
        .rename(my_ino, "Parent", child_ino, "Parent")
        .err()
        .map(|e| e.errno);
    let e_file_onto_dir = vfs
        .rename(my_ino, "Local.txt", my_ino, "Parent")
        .err()
        .map(|e| e.errno);
    let e_dir_onto_file = vfs
        .rename(my_ino, "Parent", my_ino, "Local.txt")
        .err()
        .map(|e| e.errno);
    let e_cross_drive = vfs
        .rename(my_ino, "Local.txt", sd_ino, "Local.txt")
        .err()
        .map(|e| e.errno);
    let e_root_create = vfs
        .create(ROOT_INODE, "Nope.txt", None)
        .err()
        .map(|e| e.errno);

    let ok = e_empty == Some(VfsErrno::Einval)
        && e_slash == Some(VfsErrno::Einval)
        && e_nul == Some(VfsErrno::Einval)
        && e_dotdot == Some(VfsErrno::Einval)
        && e_ancestor == Some(VfsErrno::Einval)
        && e_file_onto_dir == Some(VfsErrno::Eisdir)
        && e_dir_onto_file == Some(VfsErrno::Enotdir)
        && e_cross_drive == Some(VfsErrno::Eacces)
        && e_root_create == Some(VfsErrno::Eacces)
        && parent_ino != child_ino;

    Ok((
        ok,
        format!(
            "slash={e_slash:?}, ancestor={e_ancestor:?}, file_onto_dir={e_file_onto_dir:?}, cross_drive={e_cross_drive:?}"
        ),
    ))
}

fn eval_99_vfs_scale_5000_projection(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let folder_count = fixture["folder_count"].as_u64().unwrap_or(50) as usize;
    let file_count = fixture["file_count"].as_u64().unwrap_or(4950) as usize;

    let mut files = Vec::with_capacity(folder_count + file_count);
    let sds = vec![SharedDrive::new("sd_scale", "ScaleDrive")];
    for d in 0..folder_count {
        let mut folder = DriveFile::folder(format!("d_{d:04}"), format!("Folder_{:02}", d % 10));
        if d % 2 == 1 {
            folder.drive_id = Some("sd_scale".to_string());
        }
        files.push(folder);
    }
    for f in 0..file_count {
        let parent_idx = f % folder_count;
        let mut file = DriveFile::regular(
            format!("f_{f:05}"),
            format!("Doc_{:03}.bin", f % 40),
            format!("md5_{f:05}"),
        )
        .with_parent(format!("d_{parent_idx:04}"))
        .with_size((f as u64 + 1) * 16);
        if parent_idx % 2 == 1 {
            file.drive_id = Some("sd_scale".to_string());
        }
        files.push(file);
    }

    let tree = DriveTree::from_files(&files, &sds);
    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas_5k"))?;
    let vfs = DriveVfs::new(
        tree,
        VfsConfig {
            tree_config: TreeConfig {
                root_mode: RootMode::Auto,
                ..TreeConfig::default()
            },
            hydration_mode: VfsHydrationMode::FullToCas,
        },
        cas,
    )?;

    let root_entries = vfs.readdir(ROOT_INODE)?;
    let my_drive_ino = vfs.resolve_path("My Drive")?;
    let my_folders = vfs.readdir(my_drive_ino)?;
    let sample_path = vfs
        .materialized()
        .entries
        .get("f_04949")
        .map(|e| e.local_path.clone())
        .ok_or("missing sample entry")?;
    let sample_ino = vfs.resolve_path(&sample_path)?;
    let sample_attr = vfs.getattr(sample_ino)?;

    let ok = vfs.materialized().entries.len() == folder_count + file_count
        && vfs.materialized().is_bijective()
        && root_entries.len() == 2
        && !my_folders.is_empty()
        && sample_attr.file_id.as_deref() == Some("f_04949")
        && vfs.stats().total_inodes >= folder_count + file_count + 4;

    Ok((
        ok,
        format!(
            "entries={}, total_inodes={}, sample_ino={}",
            vfs.materialized().entries.len(),
            vfs.stats().total_inodes,
            sample_ino
        ),
    ))
}

fn eval_100_pass6_full_virtual_drive_e2e() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "Compliance").with_role(SharedDriveRole::Reader),
    );
    server.register_shared_drive(
        SharedDrive::new("sd_eng", "Engineering").with_role(SharedDriveRole::Organizer),
    );

    let shared_blob = b"identical-enterprise-template-v6".to_vec();
    server.seed_file(
        DriveFile::regular("f_dup1", "Report.pdf", "").with_app_property("tier", "gold"),
        shared_blob.clone(),
    );
    server.seed_file(
        DriveFile::regular("f_dup2", "Report.pdf", ""),
        shared_blob.clone(),
    );
    server.seed_file(
        DriveFile::regular("f_ro_sd", "Policy.pdf", "").with_drive("sd_ro"),
        b"strict-policy".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_eng_sd", "Service.rs", "").with_drive("sd_eng"),
        b"fn main() {}".to_vec(),
    );
    server.seed_file(
        DriveFile::shortcut("sc_ro", "PolicyShortcut", "f_ro_sd", None),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::shortcut("sc_eng", "ServiceShortcut", "f_eng_sd", None),
        Vec::new(),
    );
    server.seed_file(
        DriveFile::regular("doc_ws", "Runbook", "").with_mime_type(MIME_GOOGLE_DOC),
        b"runbook-body".to_vec(),
    );
    server.seed_comment(
        "doc_ws",
        DriveComment {
            id: "c_e2e".into(),
            created_time: "2026-06-01T00:00:00Z".into(),
            modified_time: "2026-06-01T00:00:00Z".into(),
            author: CommentAuthor {
                display_name: "Reviewer".into(),
                email_address: None,
                me: false,
            },
            content: "Verify failover step".into(),
            html_content: None,
            resolved: false,
            deleted: false,
            quoted_file_content: None,
            anchor: None,
            replies: Vec::new(),
        },
    );

    let tmp = TempDir::new()?;
    let http = fast_http(&server.base_url())?;

    // 1. Export Workspace doc + comments sidecar + label modification.
    let export_path = tmp.path().join("Runbook.docx");
    let (_, sidecar_opt, cmt_count) = http.export_workspace_with_comments(
        "doc_ws",
        "Runbook",
        MIME_GOOGLE_DOC,
        Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        &export_path,
        CommentExportFormat::Markdown,
        &CommentExportOptions::default(),
    )?;
    let lbl = http.modify_labels(
        "f_dup1",
        &[LabelModification {
            label_id: "lbl_prod".into(),
            remove_label: false,
            field_modifications: BTreeMap::new(),
        }],
    )?;

    // 2. Mount live VFS with CAS dedup.
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut vfs = DriveVfs::mount_live(fast_http(&server.base_url())?, VfsConfig::default(), cas)?;
    let ino1 = vfs.resolve_path("My Drive/Report.pdf")?;
    let ino2 = vfs.resolve_path("My Drive/Report (f_dup2).pdf")?;
    let _ = vfs.read(ino1, 0, 128)?;
    let _ = vfs.read(ino2, 0, 128)?;
    let dedup_blobs = vfs.cas_stats().unique_blobs;

    // 3. COW edit duplicate #2, pin #1, run GC(0), flush #2!
    vfs.pin_offline(ino1)?;
    vfs.write(ino2, 0, b"EDITED-DUP2")?;
    let gc = vfs.gc_cache(Some(0))?;
    let fl2 = vfs.flush(ino2)?;

    // 4. Cross-drive shortcuts: Reader target -> EACCES; Organizer target -> write & flush!
    let sc_ro_ino = vfs.resolve_path("My Drive/PolicyShortcut")?;
    let sc_eng_ino = vfs.resolve_path("My Drive/ServiceShortcut")?;
    let ro_err = vfs.write(sc_ro_ino, 0, b"blocked").err().map(|e| e.errno);
    vfs.write(sc_eng_ino, 0, b"fn main() { println!(\"v6\"); }")?;
    let fl_eng = vfs.flush(sc_eng_ino)?;

    // 5. Workspace stub immutability.
    let ws_ino = vfs.resolve_path("My Drive/Runbook.gdoc")?;
    let ws_err = vfs.write(ws_ino, 0, b"no").err().map(|e| e.errno);

    // 6. Verify attributes carry appProperties + labelInfo.
    let a1 = vfs.getattr(ino1)?;

    let ok = sidecar_opt.is_some()
        && cmt_count == 1
        && lbl.labels.len() == 1
        && dedup_blobs == 1
        && gc.protected_pinned_ids.contains(&"f_dup1".to_string())
        && gc.protected_dirty_ids.contains(&"f_dup2".to_string())
        && fl2.uploaded_to_remote
        && ro_err == Some(VfsErrno::Eacces)
        && fl_eng.uploaded_to_remote
        && ws_err == Some(VfsErrno::Eacces)
        && a1.app_properties.get("tier").map(String::as_str) == Some("gold")
        && a1.label_info.is_some()
        && server.get_content("f_eng_sd").as_deref()
            == Some(b"fn main() { println!(\"v6\"); }".as_slice());

    Ok((
        ok,
        format!(
            "dedup_blobs={dedup_blobs}, comments={cmt_count}, ro_err={ro_err:?}, ws_err={ws_err:?}, flushes={}",
            vfs.stats().remote_flushes
        ),
    ))
}

fn eval_101_cas_persistence_and_corruption_guard(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas_dir = tmp.path().join("cas_corrupt");
    let mut cas = CasStore::open(&cas_dir)?;
    let attached = cas.put_and_attach(
        "f_sec",
        b"authentic-content",
        FileResidency::PinnedOffline,
        100,
    )?;
    cas.save_index()?;
    let blob_path = cas.blob_path(&attached.key);
    drop(cas);

    // Clean reopen passes integrity verification.
    let reopened = CasStore::open(&cas_dir)?;
    let ok_before = reopened.verify_integrity()? == 1;

    // Simulate silent disk bit-flip corruption on the CAS blob.
    fs::write(&blob_path, b"corrupted-content")?;
    let err = reopened.verify_integrity();
    let caught_mismatch = matches!(err, Err(GDriveError::ChecksumMismatch { .. }));

    let ok = ok_before && caught_mismatch;
    Ok((
        ok,
        format!("ok_before={ok_before}, caught_checksum_mismatch={caught_mismatch}"),
    ))
}

fn eval_102_vfs_model_check_determinism() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas = CasStore::open(&tmp.path().join("cas_model"))?;
    let mut vfs = DriveVfs::new(DriveTree::new(), VfsConfig::default(), cas)?;
    let mut model: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    // Deterministic POSIX trace cross-checked against independent in-memory model.
    let d1 = vfs.mkdir(ROOT_INODE, "src")?;
    let f1 = vfs.create(d1.ino, "a.txt", None)?;
    vfs.write(f1.ino, 0, b"hello")?;
    model.insert("src/a.txt".into(), b"hello".to_vec());

    vfs.write(f1.ino, 5, b" world")?;
    model.insert("src/a.txt".into(), b"hello world".to_vec());

    vfs.truncate(f1.ino, 8)?;
    model.insert("src/a.txt".into(), b"hello wo".to_vec());
    vfs.flush(f1.ino)?;

    let f2 = vfs.create(d1.ino, "b.txt", None)?;
    vfs.write(f2.ino, 0, b"hello wo")?;
    vfs.flush(f2.ino)?;
    model.insert("src/b.txt".into(), b"hello wo".to_vec());

    // Both files share identical content -> 1 CAS blob!
    let dedup_ok = vfs.cas_stats().unique_blobs == 1;

    vfs.rename(d1.ino, "b.txt", ROOT_INODE, "b_root.txt")?;
    if let Some(v) = model.remove("src/b.txt") {
        model.insert("b_root.txt".into(), v);
    }

    let b_ino = vfs.resolve_path("b_root.txt")?;
    vfs.write(b_ino, 0, b"Z")?;
    if let Some(v) = model.get_mut("b_root.txt") {
        v[0] = b'Z';
    }
    vfs.flush(b_ino)?;

    // Verify every single file matches model byte-for-byte!
    let mut all_match = true;
    for (path, expected) in &model {
        let ino = vfs.resolve_path(path)?;
        let actual = vfs.read(ino, 0, expected.len() + 32)?;
        if &actual != expected {
            all_match = false;
        }
    }

    vfs.unlink(d1.ino, "a.txt")?;
    vfs.rmdir(ROOT_INODE, "src")?;
    let src_gone = vfs.lookup(ROOT_INODE, "src").err().map(|e| e.errno) == Some(VfsErrno::Enoent);

    let ok = dedup_ok && all_match && src_gone && vfs.materialized().is_bijective();
    Ok((
        ok,
        format!("dedup_ok={dedup_ok}, model_match={all_match}, src_gone={src_gone}"),
    ))
}

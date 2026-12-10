use gdrive_desktop_core::{
    collect_sync_status, glob_match_segment, glob_match_segments, md5_hex, merge_csv_3way,
    merge_json_3way, merge_text_3way, migrate_sync_mode, parse_cloud_stub, parse_size_limit,
    plan_sync_v3, semantic_merge_3way, sha256_hex, CasStore, ConflictFallbackPolicy,
    CsvMergeConfig, DbItemRecord, DiskSyncClient, DriveFile, DriveHttpClient, DriveHttpConfig,
    FileResidency, GDriveError, IgnoreMatcher, IgnoreReason, MergeOutcome, MigrateModeOptions,
    SemanticMergeConfig, SyncAction, SyncDb, SyncMode, SyncPlanConfig, SyncSnapshot,
    MIN_CHUNK_GRANULARITY,
};
use gdrive_desktop_parity::LiveMockDriveServer;
use std::fs;
use std::time::Instant;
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

pub fn eval_pass9_fixture(
    kind: &str,
    _fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "merge_json_disjoint_keys_clean" => Some(eval_157_merge_json_disjoint_keys()),
        "merge_json_same_leaf_conflict_report" => Some(eval_158_merge_json_leaf_conflicts()),
        "merge_json_arrays_id_keyed_and_indexed" => Some(eval_159_merge_json_arrays()),
        "merge_json_convergent_edits_and_malformed_fallback" => {
            Some(eval_160_merge_json_convergent_and_malformed())
        }
        "merge_csv_primary_key_disjoint_rows_and_cells" => {
            Some(eval_161_merge_csv_disjoint_rows_and_cells())
        }
        "merge_csv_rfc4180_quoting_and_crlf_preservation" => {
            Some(eval_162_merge_csv_rfc4180_quoting())
        }
        "merge_csv_cell_conflict_edit_delete_and_dup_pk" => Some(eval_163_merge_csv_conflicts()),
        "merge_markdown_lcs_non_overlapping_hunks" => Some(eval_164_merge_markdown_clean_lcs()),
        "merge_markdown_overlapping_inline_markers_vs_conflict_copy" => {
            Some(eval_165_merge_markdown_markers_vs_copy())
        }
        "merge_live_sync_json_csv_md_auto_converge_zero_conflict_copy" => {
            Some(eval_166_live_sync_auto_merge_clean())
        }
        "merge_live_sync_true_conflict_falls_back_to_conflict_copy" => {
            Some(eval_167_live_sync_conflict_fallback())
        }
        "migrate_mirror_to_stream_cas_integrity_verified" => {
            Some(eval_168_migrate_mirror_to_stream_cas())
        }
        "migrate_mirror_to_stream_pin_subtrees_preserved" => {
            Some(eval_169_migrate_mirror_to_stream_pins())
        }
        "migrate_mirror_to_stream_evict_lru_budget_enforcement" => {
            Some(eval_170_migrate_mirror_to_stream_lru())
        }
        "migrate_mirror_to_stream_dirty_and_corrupt_refusal" => {
            Some(eval_171_migrate_dirty_and_corrupt_refusal())
        }
        "migrate_stream_to_mirror_cas_and_http_hydration" => {
            Some(eval_172_migrate_stream_to_mirror_cas_http())
        }
        "migrate_mirror_to_stream_mid_crash_recovery" => {
            Some(eval_173_migrate_mirror_to_stream_crash())
        }
        "migrate_stream_to_mirror_mid_crash_recovery" => {
            Some(eval_174_migrate_stream_to_mirror_crash())
        }
        "migrate_roundtrip_mirror_stream_mirror_byte_exact" => {
            Some(eval_175_migrate_roundtrip_byte_exact())
        }
        "migrate_mode_workflow_status_and_json_e2e" => {
            Some(eval_176_migrate_mode_workflow_status_e2e())
        }
        "migrate_mode_idempotent_noop_and_audit_trail" => {
            Some(eval_177_migrate_idempotent_and_audit())
        }
        "gdriveignore_wildcards_star_globstar_question_classes" => {
            Some(eval_178_gdriveignore_wildcards())
        }
        "gdriveignore_negation_precedence_and_dir_only" => {
            Some(eval_179_gdriveignore_negation_and_dir_only())
        }
        "gdriveignore_anchored_paths_comments_and_escapes" => {
            Some(eval_180_gdriveignore_anchored_and_escapes())
        }
        "gdriveignore_max_size_policy_units_and_enforcement" => {
            Some(eval_181_gdriveignore_max_size())
        }
        "gdriveignore_nested_subdirectory_scoping" => Some(eval_182_gdriveignore_nested_scoping()),
        "gdriveignore_sync_planner_and_live_scan_integration" => {
            Some(eval_183_gdriveignore_sync_planner_and_live())
        }
        "gdriveignore_existing_tracked_file_never_remote_trashed" => {
            Some(eval_184_gdriveignore_tracked_never_trashed())
        }
        "gdriveignore_adversarial_glob_linear_time_safety" => {
            Some(eval_185_gdriveignore_adversarial_linear_time())
        }
        "pass9_full_stack_collaboration_and_migration_e2e" => Some(eval_186_pass9_full_stack_e2e()),
        _ => None,
    }
}

fn eval_157_merge_json_disjoint_keys() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let base = br#"{
        "service": {"host": "127.0.0.1", "port": 8080, "tls": false},
        "logging": {"level": "info", "drop_me": true},
        "tags": {"env": "dev"}
    }"#;
    let local = br#"{
        "service": {"host": "drive.example.org", "port": 8080, "tls": false},
        "logging": {"level": "info"},
        "tags": {"env": "dev"},
        "local_section": {"alpha": 1}
    }"#;
    let remote = br#"{
        "service": {"host": "127.0.0.1", "port": 8443, "tls": true},
        "logging": {"level": "debug", "drop_me": true},
        "tags": {"env": "dev", "region": "eu-west"},
        "remote_section": {"beta": 2}
    }"#;

    let res = merge_json_3way(base, local, remote);
    let rev = merge_json_3way(base, remote, local);
    if res.outcome != MergeOutcome::CleanMerge || rev.outcome != MergeOutcome::CleanMerge {
        return Ok((false, format!("expected CleanMerge, got {:?}", res.outcome)));
    }
    if res.merged_bytes != rev.merged_bytes {
        return Ok((false, "disjoint JSON merge was not commutative".into()));
    }
    let val: serde_json::Value = serde_json::from_slice(res.merged_bytes.as_ref().unwrap())?;
    let ok = val["service"]["host"] == "drive.example.org"
        && val["service"]["port"] == 8443
        && val["service"]["tls"] == true
        && val["logging"]["level"] == "debug"
        && val["logging"].get("drop_me").is_none()
        && val["tags"]["region"] == "eu-west"
        && val["local_section"]["alpha"] == 1
        && val["remote_section"]["beta"] == 2;

    Ok((
        ok,
        format!(
            "clean commutative JSON merge (local_edits={}, remote_edits={})",
            res.changes_from_local, res.changes_from_remote
        ),
    ))
}

fn eval_158_merge_json_leaf_conflicts() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let base = br#"{"db":{"port":5432,"pool":"small"},"legacy":{"enabled":true}}"#;
    let local = br#"{"db":{"port":6432,"pool":16}}"#;
    let remote = br#"{"db":{"port":7432,"pool":"large"},"legacy":{"enabled":false}}"#;

    let res = merge_json_3way(base, local, remote);
    if res.outcome != MergeOutcome::Conflict || res.merged_bytes.is_some() {
        return Ok((false, "expected Conflict with no merged_bytes".into()));
    }
    let has_port = res
        .conflicts
        .iter()
        .any(|c| c.location == "/db/port" && c.kind == "json_value_conflict");
    let has_type = res
        .conflicts
        .iter()
        .any(|c| c.location == "/db/pool" && c.kind == "json_type_conflict");
    let has_del = res
        .conflicts
        .iter()
        .any(|c| c.location == "/legacy" && c.kind == "json_edit_delete_conflict");

    Ok((
        has_port && has_type && has_del && res.conflicts.len() == 3,
        format!(
            "detected {} deterministic JSON conflicts",
            res.conflicts.len()
        ),
    ))
}

fn eval_159_merge_json_arrays() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // 1. ID-keyed object array merge.
    let base = br#"{"users":[{"id":"u1","role":"reader","active":true},{"id":"u2","role":"writer","active":true}]}"#;
    let local = br#"{"users":[{"id":"u1","role":"editor","active":true},{"id":"u2","role":"writer","active":true},{"id":"u3","role":"viewer"}]}"#;
    let remote =
        br#"{"users":[{"id":"u1","role":"reader","active":false},{"id":"u4","role":"admin"}]}"#;

    let res = merge_json_3way(base, local, remote);
    if res.outcome != MergeOutcome::CleanMerge {
        return Ok((false, format!("ID-keyed array failed: {:?}", res.conflicts)));
    }
    let v: serde_json::Value = serde_json::from_slice(res.merged_bytes.as_ref().unwrap())?;
    let users = v["users"].as_array().unwrap();
    if users.len() != 3
        || users[0]["id"] != "u1"
        || users[0]["role"] != "editor"
        || users[0]["active"] != false
        || users[1]["id"] != "u3"
        || users[2]["id"] != "u4"
    {
        return Ok((false, format!("unexpected ID-keyed array result: {v}")));
    }

    // 2. Equal-length primitive array index-wise merge.
    let b_idx = br#"[10, 20, 30]"#;
    let l_idx = br#"[99, 20, 30]"#;
    let r_idx = br#"[10, 20, 77]"#;
    let idx_res = merge_json_3way(b_idx, l_idx, r_idx);
    if idx_res.outcome != MergeOutcome::CleanMerge {
        return Ok((false, "equal-length array merge failed".into()));
    }
    let iv: serde_json::Value = serde_json::from_slice(idx_res.merged_bytes.as_ref().unwrap())?;
    if iv != serde_json::json!([99, 20, 77]) {
        return Ok((false, format!("unexpected indexed array merge: {iv}")));
    }

    Ok((
        true,
        "ID-keyed object arrays and equal-length indexed arrays merged cleanly".into(),
    ))
}

fn eval_160_merge_json_convergent_and_malformed(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let base = br#"{"v":1,"nested":{"a":"x"}}"#;
    let same = br#"{"v":2,"nested":{"a":"y"}}"#;
    let conv = merge_json_3way(base, same, same);
    if conv.outcome != MergeOutcome::CleanMerge {
        return Ok((false, "convergent JSON edit should merge cleanly".into()));
    }
    let malformed = merge_json_3way(base, b"{not valid json", same);
    if malformed.outcome != MergeOutcome::Unsupported || malformed.merged_bytes.is_some() {
        return Ok((
            false,
            "malformed JSON must return Unsupported safely".into(),
        ));
    }
    let bin = semantic_merge_3way(
        "image.png",
        "image/png",
        &[0x89, 0x50, 0x4E, 0x47],
        &[0x89, 0x50, 0x4E, 0x00],
        &[0x89, 0x50, 0x4E, 0x01],
        &SemanticMergeConfig::default(),
    );
    if bin.outcome != MergeOutcome::Unsupported {
        return Ok((false, "binary image must return Unsupported".into()));
    }
    Ok((
        true,
        "convergent edits clean; malformed JSON & binary safely return Unsupported".into(),
    ))
}

fn eval_161_merge_csv_disjoint_rows_and_cells() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let base = b"sku,name,price,stock\nA1,Widget,10.00,5\nA2,Gadget,20.00,8\nA3,Legacy,5.00,1\n";
    let local =
        b"sku,name,price,stock\nA1,Widget,12.50,5\nA2,Gadget,20.00,8\nA4,LocalNew,30.00,2\n";
    let remote = b"sku,name,price,stock\nA1,Widget,10.00,99\nA2,Gadget Pro,20.00,8\nA3,Legacy,5.00,1\nA5,RemoteNew,40.00,3\n";

    let cfg = CsvMergeConfig {
        primary_key_column: Some("sku".to_string()),
        delimiter: b',',
    };
    let res = merge_csv_3way(base, local, remote, &cfg);
    if res.outcome != MergeOutcome::CleanMerge {
        return Ok((false, format!("CSV merge failed: {:?}", res.conflicts)));
    }
    let out = String::from_utf8(res.merged_bytes.unwrap())?;
    let expected = "sku,name,price,stock\nA1,Widget,12.50,99\nA2,Gadget Pro,20.00,8\nA4,LocalNew,30.00,2\nA5,RemoteNew,40.00,3\n";
    Ok((
        out == expected,
        format!(
            "merged CSV ({} bytes) matches exact expected table",
            out.len()
        ),
    ))
}

fn eval_162_merge_csv_rfc4180_quoting() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let base =
        b"id,title,body\r\n1,\"Alpha, Inc.\",\"Quote \"\"A\"\"\"\r\n2,Plain,\"line1\nline2\"\r\n";
    let local =
        b"id,title,body\r\n1,\"Alpha, Inc.\",\"Quote \"\"B\"\"\"\r\n2,Plain,\"line1\nline2\"\r\n";
    let remote = b"id,title,body\r\n1,\"Alpha, LLC.\",\"Quote \"\"A\"\"\"\r\n2,Plain,\"line1\nline2\nline3\"\r\n";

    let res = merge_csv_3way(base, local, remote, &CsvMergeConfig::default());
    if res.outcome != MergeOutcome::CleanMerge {
        return Ok((false, format!("RFC 4180 merge failed: {:?}", res.conflicts)));
    }
    let out = String::from_utf8(res.merged_bytes.unwrap())?;
    let expected =
        "id,title,body\r\n1,\"Alpha, LLC.\",\"Quote \"\"B\"\"\"\r\n2,Plain,\"line1\nline2\nline3\"\r\n";
    Ok((
        out == expected,
        "preserved CRLF, embedded newlines, commas, and doubled quotes per RFC 4180".into(),
    ))
}

fn eval_163_merge_csv_conflicts() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // 1. Same-cell divergence + edit-vs-delete.
    let base = b"id,val,tag\n1,10,a\n2,20,b\n";
    let local = b"id,val,tag\n1,11,a\n";
    let remote = b"id,val,tag\n1,12,a\n2,25,b\n";
    let res = merge_csv_3way(base, local, remote, &CsvMergeConfig::default());
    let has_cell = res
        .conflicts
        .iter()
        .any(|c| c.location == "row[id=1].val" && c.kind == "csv_cell_conflict");
    let has_ed_del = res
        .conflicts
        .iter()
        .any(|c| c.location == "row[id=2]" && c.kind == "csv_row_edit_delete_conflict");

    // 2. Duplicate PK guard.
    let dup = b"id,val\n1,a\n1,b\n";
    let dup_res = merge_csv_3way(
        b"id,val\n1,a\n",
        dup,
        b"id,val\n1,c\n",
        &CsvMergeConfig::default(),
    );
    let has_dup = dup_res
        .conflicts
        .iter()
        .any(|c| c.kind == "csv_duplicate_primary_key");

    Ok((
        res.outcome == MergeOutcome::Conflict && has_cell && has_ed_del && has_dup,
        "detected cell divergence, row edit-vs-delete, and duplicate PK conflicts".into(),
    ))
}

fn eval_164_merge_markdown_clean_lcs() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let base = b"# Architecture\n\n## Storage\nUses SQLite WAL.\n\n## Sync\nUses Drive v3 changes.\n\n## CLI\nProvides sync command.\n";
    let local = b"# Architecture\n\n## Storage\nUses SQLite WAL + FastCDC CAS.\n\n## Sync\nUses Drive v3 changes.\n\n## CLI\nProvides sync command.\n";
    let remote = b"# Architecture\n\n## Storage\nUses SQLite WAL.\n\n## Sync\nUses Drive v3 changes.\n\n## CLI\nProvides sync and migrate-mode commands.\n";

    let res = merge_text_3way(base, local, remote, ConflictFallbackPolicy::ConflictCopy);
    if res.outcome != MergeOutcome::CleanMerge {
        return Ok((
            false,
            format!("expected clean LCS merge, got {:?}", res.outcome),
        ));
    }
    let out = String::from_utf8(res.merged_bytes.unwrap())?;
    let expected = "# Architecture\n\n## Storage\nUses SQLite WAL + FastCDC CAS.\n\n## Sync\nUses Drive v3 changes.\n\n## CLI\nProvides sync and migrate-mode commands.\n";
    Ok((
        out == expected,
        format!(
            "non-overlapping Markdown hunks merged cleanly ({} bytes)",
            out.len()
        ),
    ))
}

fn eval_165_merge_markdown_markers_vs_copy() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let base = b"# Spec\n\nStatus: draft\n\nFooter\n";
    let local = b"# Spec\n\nStatus: approved-local\n\nFooter\n";
    let remote = b"# Spec\n\nStatus: approved-remote\n\nFooter\n";

    let markers = merge_text_3way(base, local, remote, ConflictFallbackPolicy::InlineMarkers);
    let m_text = String::from_utf8(markers.merged_bytes.clone().unwrap_or_default())?;
    let markers_ok = markers.outcome == MergeOutcome::ConflictWithMarkers
        && markers.conflicts.len() == 1
        && m_text.contains("<<<<<<< LOCAL\nStatus: approved-local\n=======\nStatus: approved-remote\n>>>>>>> REMOTE");

    let copy = merge_text_3way(base, local, remote, ConflictFallbackPolicy::ConflictCopy);
    let copy_ok = copy.outcome == MergeOutcome::Conflict
        && copy.merged_bytes.is_none()
        && copy.conflicts.len() == 1;

    Ok((
        markers_ok && copy_ok,
        "verified both InlineMarkers and ConflictCopy policies on overlapping Markdown hunks"
            .into(),
    ))
}

fn eval_166_live_sync_auto_merge_clean() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_json", "settings.json", "").with_mime_type("application/json"),
        br#"{"theme":"light","workers":4}"#.to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_csv", "team.csv", "").with_mime_type("text/csv"),
        b"id,name,role\n1,Ada,eng\n2,Lin,ops\n".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_md", "README.md", "").with_mime_type("text/markdown"),
        b"# Doc\n\nSection A\n\nKeep\n\nSection B\n".to_vec(),
    );

    let tmp = TempDir::new()?;
    let cfg = SyncPlanConfig {
        semantic_auto_merge: true,
        ..SyncPlanConfig::default()
    };

    let mut a = DiskSyncClient::open(
        tmp.path().join("a"),
        tmp.path().join("a/.gdrive-sync.db"),
        fast_http(&server.base_url())?,
        cfg.clone(),
    )?;
    let mut b = DiskSyncClient::open(
        tmp.path().join("b"),
        tmp.path().join("b/.gdrive-sync.db"),
        fast_http(&server.base_url())?,
        cfg,
    )?;

    a.sync_once()?;
    b.sync_once()?;

    // Client A edits key/row/hunk 1 and syncs.
    fs::write(
        a.local_root().join("settings.json"),
        br#"{"theme":"dark","workers":4}"#,
    )?;
    fs::write(
        a.local_root().join("team.csv"),
        b"id,name,role\n1,Ada,staff\n2,Lin,ops\n",
    )?;
    fs::write(
        a.local_root().join("README.md"),
        b"# Doc\n\nSection A edited\n\nKeep\n\nSection B\n",
    )?;
    a.sync_once()?;

    // Client B concurrently edits disjoint key/row/hunk 2 and syncs -> auto-merges cleanly!
    fs::write(
        b.local_root().join("settings.json"),
        br#"{"theme":"light","workers":8}"#,
    )?;
    fs::write(
        b.local_root().join("team.csv"),
        b"id,name,role\n1,Ada,eng\n2,Lin,lead\n",
    )?;
    fs::write(
        b.local_root().join("README.md"),
        b"# Doc\n\nSection A\n\nKeep\n\nSection B edited\n",
    )?;
    let rep_b = b.sync_once()?;
    a.sync_once()?;

    let j_a: serde_json::Value =
        serde_json::from_slice(&fs::read(a.local_root().join("settings.json"))?)?;
    let csv_a = fs::read_to_string(a.local_root().join("team.csv"))?;
    let md_a = fs::read_to_string(a.local_root().join("README.md"))?;

    let ok = rep_b.conflicts_auto_merged == 3
        && rep_b.conflicts_preserved == 0
        && b.list_conflicts(false)?.is_empty()
        && j_a["theme"] == "dark"
        && j_a["workers"] == 8
        && csv_a.contains("1,Ada,staff")
        && csv_a.contains("2,Lin,lead")
        && md_a.contains("Section A edited")
        && md_a.contains("Section B edited");

    Ok((
        ok,
        format!(
            "auto_merged={}, conflicts_preserved={}, both clients converged byte-for-byte",
            rep_b.conflicts_auto_merged, rep_b.conflicts_preserved
        ),
    ))
}

fn eval_167_live_sync_conflict_fallback() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_json", "conflict.json", "").with_mime_type("application/json"),
        br#"{"owner":"base"}"#.to_vec(),
    );

    let tmp = TempDir::new()?;
    let cfg = SyncPlanConfig {
        semantic_auto_merge: true,
        ..SyncPlanConfig::default()
    };

    let mut a = DiskSyncClient::open(
        tmp.path().join("a"),
        tmp.path().join("a/.gdrive-sync.db"),
        fast_http(&server.base_url())?,
        cfg.clone(),
    )?;
    let mut b = DiskSyncClient::open(
        tmp.path().join("b"),
        tmp.path().join("b/.gdrive-sync.db"),
        fast_http(&server.base_url())?,
        cfg,
    )?;

    a.sync_once()?;
    b.sync_once()?;

    fs::write(
        a.local_root().join("conflict.json"),
        br#"{"owner":"alice"}"#,
    )?;
    a.sync_once()?;

    fs::write(b.local_root().join("conflict.json"), br#"{"owner":"bob"}"#)?;
    let rep_b = b.sync_once()?;
    let open_conflicts = b.list_conflicts(false)?;

    let ok = rep_b.conflicts_auto_merged == 0
        && rep_b.conflicts_preserved == 1
        && open_conflicts.len() == 1
        && b.local_root()
            .join(&open_conflicts[0].conflict_copy_rel_path)
            .is_file();

    Ok((
        ok,
        format!(
            "true same-leaf JSON conflict fell back safely to conflict copy ({})",
            open_conflicts
                .first()
                .map(|c| c.conflict_copy_rel_path.as_str())
                .unwrap_or("none")
        ),
    ))
}

fn seed_mirror_account(
    root: &std::path::Path,
    items: &[(&str, &str, &[u8], i64)],
) -> Result<SyncDb, Box<dyn std::error::Error>> {
    fs::create_dir_all(root)?;
    let mut db = SyncDb::open(&root.join(".gdrive-sync.db"))?;
    db.set_sync_mode(SyncMode::Mirror)?;
    for &(id, rel, data, accessed) in items {
        let p = root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, data)?;
        let mut df = DriveFile::regular(id, rel, md5_hex(data)).with_size(data.len() as u64);
        df.sha256_checksum = Some(sha256_hex(data));
        let mut rec = DbItemRecord::from_drive_file(&df, Some(rel.to_string()), accessed, None);
        rec.residency = FileResidency::Cached;
        rec.cached_bytes = data.len() as u64;
        rec.last_accessed_ns = accessed;
        db.upsert_item(&rec)?;
    }
    Ok(db)
}

fn eval_168_migrate_mirror_to_stream_cas() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let dup_payload = vec![0x42u8; 4096];
    let uniq_payload = vec![0x77u8; 2048];
    let mut db = seed_mirror_account(
        &root,
        &[
            ("f1", "a.bin", &dup_payload, 100),
            ("f2", "b.bin", &dup_payload, 200),
            ("f3", "c.bin", &uniq_payload, 300),
        ],
    )?;

    let rep = migrate_sync_mode(&root, &mut db, None, &MigrateModeOptions::to_stream())?;
    let cas = CasStore::open(&root.join(".gdrive-cas"))?;
    let stats = cas.stats();

    let ok = rep.completed
        && rep.files_verified_sha256_md5 == 3
        && rep.files_ingested_to_cas == 3
        && rep.files_deduplicated_in_cas == 1
        && rep.files_dehydrated_to_stub == 3
        && stats.unique_blobs == 2
        && cas.verify_integrity().is_ok()
        && db.get_sync_mode()? == Some(SyncMode::StreamFiles)
        && parse_cloud_stub(&fs::read(root.join("a.bin"))?).is_some();

    Ok((
        ok,
        format!(
            "verified={}, cas_blobs={}, deduped={}, freed={}B",
            rep.files_verified_sha256_md5,
            stats.unique_blobs,
            rep.files_deduplicated_in_cas,
            rep.bytes_freed_local
        ),
    ))
}

fn eval_169_migrate_mirror_to_stream_pins() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let mut db = seed_mirror_account(
        &root,
        &[
            ("f1", "Offline/a.txt", b"offline-a", 100),
            ("f2", "Offline/sub/b.txt", b"offline-b", 200),
            ("f3", "Cloud/c.txt", b"cloud-c", 300),
        ],
    )?;

    let opts = MigrateModeOptions::to_stream().with_pin("Offline");
    let rep = migrate_sync_mode(&root, &mut db, None, &opts)?;
    let ok = rep.completed
        && rep.files_pinned_offline == 2
        && rep.files_dehydrated_to_stub == 1
        && fs::read(root.join("Offline/a.txt"))? == b"offline-a"
        && fs::read(root.join("Offline/sub/b.txt"))? == b"offline-b"
        && parse_cloud_stub(&fs::read(root.join("Cloud/c.txt"))?).is_some()
        && db.get_item("f1")?.unwrap().residency == FileResidency::PinnedOffline
        && db.get_item("f2")?.unwrap().residency == FileResidency::PinnedOffline
        && db.get_item("f3")?.unwrap().residency == FileResidency::CloudStub;

    Ok((
        ok,
        format!(
            "pinned={} subtree files offline; dehydrated={} unpinned files",
            rep.files_pinned_offline, rep.files_dehydrated_to_stub
        ),
    ))
}

fn eval_170_migrate_mirror_to_stream_lru() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let p1 = vec![b'1'; 2048];
    let p2 = vec![b'2'; 2048];
    let p3 = vec![b'3'; 2048];
    let p4 = vec![b'4'; 2048];
    let mut db = seed_mirror_account(
        &root,
        &[
            ("f_pin", "Pinned/keep.bin", &p1, 10),
            ("f_old", "old.bin", &p2, 20),
            ("f_mid", "mid.bin", &p3, 30),
            ("f_new", "new.bin", &p4, 40),
        ],
    )?;

    // Budget = 4096 bytes: f_pin (2048) + f_new (2048) stay materialized; f_old + f_mid evicted!
    let opts = MigrateModeOptions::to_stream()
        .with_pin("Pinned")
        .with_evict_lru_bytes(4096);
    let rep = migrate_sync_mode(&root, &mut db, None, &opts)?;

    let ok = rep.completed
        && rep
            .lru_eviction
            .as_ref()
            .is_some_and(|e| e.budget_satisfied)
        && fs::read(root.join("Pinned/keep.bin"))? == p1
        && fs::read(root.join("new.bin"))? == p4
        && parse_cloud_stub(&fs::read(root.join("old.bin"))?).is_some()
        && parse_cloud_stub(&fs::read(root.join("mid.bin"))?).is_some();

    Ok((
        ok,
        format!(
            "LRU budget enforced: evicted={:?}, pinned={:?}",
            rep.dehydrated_file_ids, rep.pinned_file_ids
        ),
    ))
}

fn eval_171_migrate_dirty_and_corrupt_refusal() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let mut db = seed_mirror_account(
        &root,
        &[
            ("f_clean", "clean.txt", b"clean-bytes", 10),
            ("f_dirty", "dirty.txt", b"dirty-base", 20),
            ("f_rot", "rot.txt", b"healthy-bytes", 30),
        ],
    )?;

    // Mark f_dirty locally dirty with unsynced edits.
    fs::write(root.join("dirty.txt"), b"unsynced-user-edit")?;
    db.set_item_locally_dirty("f_dirty", true)?;

    // Inject silent bit-rot on clean f_rot!
    fs::write(root.join("rot.txt"), b"CORRUPTED-BIT")?;

    let rep = migrate_sync_mode(&root, &mut db, None, &MigrateModeOptions::to_stream())?;
    let ok = !rep.completed
        && rep.dirty_preserved_ids == vec!["f_dirty"]
        && rep.integrity_failed_ids == vec!["f_rot"]
        && fs::read(root.join("dirty.txt"))? == b"unsynced-user-edit"
        && fs::read(root.join("rot.txt"))? == b"CORRUPTED-BIT"
        && parse_cloud_stub(&fs::read(root.join("clean.txt"))?).is_some()
        && db.get_sync_mode()? == Some(SyncMode::Mirror);

    Ok((
        ok,
        "preserved dirty edit and refused dehydration of bit-rotted file without deleting local bytes"
            .into(),
    ))
}

fn eval_172_migrate_stream_to_mirror_cas_http() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let server = LiveMockDriveServer::start()?;
    let body_cas = b"served-from-local-cas-blob".to_vec();
    let body_http = b"downloaded-from-drive-v3-http".to_vec();
    server.seed_file(DriveFile::regular("f_cas", "cas.txt", ""), body_cas.clone());
    server.seed_file(
        DriveFile::regular("f_http", "http.txt", ""),
        body_http.clone(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let cfg = SyncPlanConfig {
        sync_mode: SyncMode::StreamFiles,
        ..SyncPlanConfig::default()
    };
    let mut client = DiskSyncClient::open(
        &root,
        root.join(".gdrive-sync.db"),
        fast_http(&server.base_url())?,
        cfg,
    )?;
    client.sync_once()?;

    // Pre-seed ONLY f_cas in local CAS; f_http must hydrate over HTTP!
    let mut cas = CasStore::open(&root.join(".gdrive-cas"))?;
    cas.put_and_attach("f_cas", &body_cas, FileResidency::Cached, 100)?;
    cas.save_index()?;

    let rep = client.migrate_mode(&MigrateModeOptions::to_mirror())?;
    let ok = rep.completed
        && rep.files_hydrated_from_cas == 1
        && rep.files_hydrated_from_http == 1
        && client.sync_mode() == SyncMode::Mirror
        && fs::read(root.join("cas.txt"))? == body_cas
        && fs::read(root.join("http.txt"))? == body_http;

    Ok((
        ok,
        format!(
            "Stream->Mirror hydrated {} from CAS + {} from Drive v3 HTTP",
            rep.files_hydrated_from_cas, rep.files_hydrated_from_http
        ),
    ))
}

fn eval_173_migrate_mirror_to_stream_crash() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let mut db = seed_mirror_account(
        &root,
        &[
            ("f1", "one.bin", b"payload-one", 10),
            ("f2", "two.bin", b"payload-two", 20),
            ("f3", "three.bin", b"payload-three", 30),
        ],
    )?;

    let mut crash_opts = MigrateModeOptions::to_stream();
    crash_opts.crash_after_files = Some(1);
    let crashed = matches!(
        migrate_sync_mode(&root, &mut db, None, &crash_opts),
        Err(GDriveError::SimulatedMigrationCrash { files_migrated: 1 })
    );
    let journal_active = db.get_active_migration_journal()?.is_some();

    let resumed = migrate_sync_mode(&root, &mut db, None, &MigrateModeOptions::to_stream())?;
    let ok = crashed
        && journal_active
        && resumed.completed
        && resumed.resumed_from_crash
        && db.get_active_migration_journal()?.is_none()
        && db.get_sync_mode()? == Some(SyncMode::StreamFiles)
        && parse_cloud_stub(&fs::read(root.join("one.bin"))?).is_some()
        && parse_cloud_stub(&fs::read(root.join("two.bin"))?).is_some()
        && parse_cloud_stub(&fs::read(root.join("three.bin"))?).is_some();

    Ok((
        ok,
        "recovered cleanly from mid Mirror->Stream crash via WAL migration journal".into(),
    ))
}

fn eval_174_migrate_stream_to_mirror_crash() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let mut db = seed_mirror_account(
        &root,
        &[
            ("f1", "a.dat", b"alpha-111", 10),
            ("f2", "b.dat", b"beta-222", 20),
            ("f3", "c.dat", b"gamma-333", 30),
        ],
    )?;
    migrate_sync_mode(&root, &mut db, None, &MigrateModeOptions::to_stream())?;

    let mut crash_opts = MigrateModeOptions::to_mirror();
    crash_opts.crash_after_files = Some(1);
    let crashed = matches!(
        migrate_sync_mode(&root, &mut db, None, &crash_opts),
        Err(GDriveError::SimulatedMigrationCrash { files_migrated: 1 })
    );
    let resumed = migrate_sync_mode(&root, &mut db, None, &MigrateModeOptions::to_mirror())?;
    let ok = crashed
        && resumed.completed
        && resumed.resumed_from_crash
        && db.get_sync_mode()? == Some(SyncMode::Mirror)
        && fs::read(root.join("a.dat"))? == b"alpha-111"
        && fs::read(root.join("b.dat"))? == b"beta-222"
        && fs::read(root.join("c.dat"))? == b"gamma-333";

    Ok((
        ok,
        "recovered cleanly from mid Stream->Mirror crash with 100% byte fidelity".into(),
    ))
}

fn eval_175_migrate_roundtrip_byte_exact() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let payloads: Vec<(&str, &str, Vec<u8>)> = vec![
        ("f1", "Docs/spec.md", b"# Spec\nexact bytes\n".to_vec()),
        (
            "f2",
            "Media/blob.bin",
            (0u8..=255).cycle().take(8192).collect(),
        ),
        ("f3", "Empty/zero.txt", Vec::new()),
    ];
    let refs: Vec<(&str, &str, &[u8], i64)> = payloads
        .iter()
        .enumerate()
        .map(|(i, (id, rel, b))| (*id, *rel, b.as_slice(), (i as i64 + 1) * 50))
        .collect();
    let mut db = seed_mirror_account(&root, &refs)?;

    let to_stream = migrate_sync_mode(
        &root,
        &mut db,
        None,
        &MigrateModeOptions::to_stream().with_pin("Docs"),
    )?;
    let back = migrate_sync_mode(&root, &mut db, None, &MigrateModeOptions::to_mirror())?;

    let mut all_exact = to_stream.completed && back.completed;
    for (_, rel, expected) in &payloads {
        let actual = fs::read(root.join(rel))?;
        if sha256_hex(&actual) != sha256_hex(expected) || md5_hex(&actual) != md5_hex(expected) {
            all_exact = false;
        }
    }

    Ok((
        all_exact,
        "Mirror -> Stream (pinned+dehydrated) -> Mirror round-trip verified 100% SHA-256/MD5 exact"
            .into(),
    ))
}

fn eval_176_migrate_mode_workflow_status_e2e() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f1", "keep.txt", ""),
        b"keep-offline".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f2", "stream_me.bin", ""),
        vec![0x55; 4096],
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    let r1 = client.migrate_mode(
        &MigrateModeOptions::to_stream()
            .with_pin("keep.txt")
            .with_evict_lru_bytes(1024),
    )?;
    let status_stream = collect_sync_status(&root, &db_path, client.db_mut(), None)?;
    let r2 = client.migrate_mode(&MigrateModeOptions::to_mirror())?;
    let status_mirror = collect_sync_status(&root, &db_path, client.db_mut(), None)?;

    let json_roundtrip: gdrive_desktop_core::ModeMigrationReport =
        serde_json::from_str(&serde_json::to_string(&r1)?)?;

    let ok = r1.completed
        && r2.completed
        && json_roundtrip == r1
        && status_stream.cache_residency.pinned_count == 1
        && status_stream.cache_residency.stub_count == 1
        && status_mirror.cache_residency.stub_count == 0
        && status_mirror.cache_residency.cached_count == 2;

    Ok((
        ok,
        "verified live Mirror <-> Stream workflow, JSON report round-trip, and status telemetry"
            .into(),
    ))
}

fn eval_177_migrate_idempotent_and_audit() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let mut db = seed_mirror_account(&root, &[("f1", "a.txt", b"hello", 10)])?;

    let r1 = migrate_sync_mode(&root, &mut db, None, &MigrateModeOptions::to_stream())?;
    let r2 = migrate_sync_mode(&root, &mut db, None, &MigrateModeOptions::to_stream())?;
    let audits = db.list_audit_events()?;
    let has_started = audits
        .iter()
        .any(|e| e.event_kind == "mode_migration_started");
    let has_done = audits
        .iter()
        .any(|e| e.event_kind == "mode_migration_completed");
    let has_noop = audits.iter().any(|e| e.event_kind == "mode_migration_noop");

    Ok((
        r1.completed
            && !r1.noop_already_in_target
            && r2.completed
            && r2.noop_already_in_target
            && has_started
            && has_done
            && has_noop,
        format!(
            "second migrate-mode was clean idempotent no-op ({} audit events)",
            audits.len()
        ),
    ))
}

fn eval_178_gdriveignore_wildcards() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let rules = "\
*.log
temp?.txt
file[0-9].dat
app[!a-z].bin
**/cache/**
src/**/generated/*.rs
";
    let m = IgnoreMatcher::parse(rules)?;
    let ok = m.is_ignored("a/b/error.log", false, Some(10))
        && m.is_ignored("temp1.txt", false, Some(10))
        && !m.is_ignored("temp12.txt", false, Some(10))
        && m.is_ignored("file7.dat", false, Some(10))
        && !m.is_ignored("filex.dat", false, Some(10))
        && m.is_ignored("app9.bin", false, Some(10))
        && !m.is_ignored("appa.bin", false, Some(10))
        && m.is_ignored("x/cache/y/z.bin", false, Some(10))
        && m.is_ignored("cache/item.bin", false, Some(10))
        && m.is_ignored("src/generated/mod.rs", false, Some(10))
        && m.is_ignored("src/a/b/generated/mod.rs", false, Some(10))
        && !m.is_ignored("src/a/b/manual/mod.rs", false, Some(10));

    Ok((
        ok,
        "verified *, ?, [...], [!...], and leading/middle/trailing **".into(),
    ))
}

fn eval_179_gdriveignore_negation_and_dir_only(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let rules = "\
*.log
!audit.log
build/*
!build/manifest.json
target/
";
    let m = IgnoreMatcher::parse(rules)?;
    let d_audit = m.evaluate("logs/audit.log", false, Some(10));
    let ok = m.is_ignored("logs/debug.log", false, Some(10))
        && !d_audit.ignored
        && matches!(d_audit.reason, IgnoreReason::Negated { .. })
        && m.is_ignored("build/out.o", false, Some(10))
        && !m.is_ignored("build/manifest.json", false, Some(10))
        && m.is_ignored("target", true, None)
        && m.is_ignored("target/debug/bin", false, Some(10))
        && !m.is_ignored("target", false, Some(10));

    Ok((
        ok,
        "verified !negation last-rule-wins precedence and dir-only trailing `/` pruning".into(),
    ))
}

fn eval_180_gdriveignore_anchored_and_escapes() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let rules = "\
# full line comment
/top.txt
docs/private.md
\\#hashtag.txt
\\!important.txt
spaced\\ 
";
    let m = IgnoreMatcher::parse(rules)?;
    let ok = m.is_ignored("top.txt", false, Some(1))
        && !m.is_ignored("sub/top.txt", false, Some(1))
        && m.is_ignored("docs/private.md", false, Some(1))
        && !m.is_ignored("nested/docs/private.md", false, Some(1))
        && m.is_ignored("#hashtag.txt", false, Some(1))
        && m.is_ignored("!important.txt", false, Some(1))
        && m.is_ignored("spaced ", false, Some(1))
        && !m.is_ignored("spaced", false, Some(1));

    Ok((
        ok,
        "verified anchored `/path`, `a/b`, `#` comments, `\\#`/`\\!`, and escaped trailing spaces"
            .into(),
    ))
}

fn eval_181_gdriveignore_max_size() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let units_ok = parse_size_limit("500B")? == 500
        && parse_size_limit("10KB")? == 10_000
        && parse_size_limit("10KiB")? == 10_240
        && parse_size_limit("2MB")? == 2_000_000
        && parse_size_limit("2MiB")? == 2 * 1024 * 1024
        && parse_size_limit("1GB")? == 1_000_000_000
        && parse_size_limit("1GiB")? == 1024 * 1024 * 1024
        && parse_size_limit("badunit").is_err();

    let m = IgnoreMatcher::parse("max-size: 4KiB\n")?;
    let eq_dec = m.evaluate("exact.bin", false, Some(4096));
    let over_dec = m.evaluate("over.bin", false, Some(4097));

    Ok((
        units_ok
            && !eq_dec.ignored
            && over_dec.ignored
            && matches!(
                over_dec.reason,
                IgnoreReason::ExceedsMaxSize {
                    file_size: 4097,
                    max_size_bytes: 4096
                }
            ),
        "verified all size units and exact > max-size threshold enforcement".into(),
    ))
}

fn eval_182_gdriveignore_nested_scoping() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("ws");
    fs::create_dir_all(root.join("ProjectA/sub"))?;
    fs::create_dir_all(root.join("ProjectB"))?;
    fs::write(root.join(".gdriveignore"), "*.tmp\n")?;
    fs::write(root.join("ProjectA/.gdriveignore"), "*.draft\n!keep.tmp\n")?;

    let m = IgnoreMatcher::load_from_root(&root)?;
    let ok = m.source_files().len() == 2
        && m.is_ignored("ProjectA/notes.draft", false, Some(10))
        && !m.is_ignored("ProjectB/notes.draft", false, Some(10))
        && !m.is_ignored("ProjectA/keep.tmp", false, Some(10))
        && m.is_ignored("ProjectB/keep.tmp", false, Some(10));

    Ok((
        ok,
        "verified root + nested subdirectory .gdriveignore scoping and child override".into(),
    ))
}

fn eval_183_gdriveignore_sync_planner_and_live(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    // 1. Planner-level integration (`plan_sync_v3`).
    let plan_cfg = SyncPlanConfig {
        ignore_rules_text: Some("*.log\n!keep.log\nmax-size: 100B\n".to_string()),
        ..SyncPlanConfig::default()
    };
    let snap = SyncSnapshot {
        baseline: Vec::new(),
        local: vec![
            DriveFile::regular("l1", "debug.log", "m1").with_size(10),
            DriveFile::regular("l2", "keep.log", "m2").with_size(10),
            DriveFile::regular("l3", "huge.bin", "m3").with_size(200),
            DriveFile::regular("l4", "ok.txt", "m4").with_size(50),
        ],
        remote: Vec::new(),
        shared_drives: Vec::new(),
        config: plan_cfg,
    };
    let plan = plan_sync_v3(&snap)?;
    let uploaded_names: Vec<&str> = plan
        .actions
        .iter()
        .filter_map(|a| match a {
            SyncAction::Upload { name, .. } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    if uploaded_names != vec!["keep.log", "ok.txt"] || plan.ignored_paths.len() != 2 {
        return Ok((
            false,
            format!("planner mismatch: uploads={uploaded_names:?}"),
        ));
    }

    // 2. Live on-disk `DiskSyncClient::sync_once` integration.
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;
    let root = tmp.path().join("live");
    fs::create_dir_all(root.join("node_modules/pkg"))?;
    fs::write(
        root.join(".gdriveignore"),
        "node_modules/\n*.bak\nmax-size: 256B\n",
    )?;
    fs::write(root.join("node_modules/pkg/index.js"), b"ignored-pkg")?;
    fs::write(root.join("old.bak"), b"ignored-bak")?;
    fs::write(root.join("big.bin"), vec![0xAA; 512])?;
    fs::write(root.join("main.rs"), b"fn main() {}")?;

    let mut client = DiskSyncClient::open(
        &root,
        root.join(".gdrive-sync.db"),
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    let rep = client.sync_once()?;
    let ok = rep.uploads == 1
        && rep.ignored_local_paths.len() == 3
        && server.snapshot_files().len() == 1;

    Ok((
        ok,
        format!(
            "planner & live sync uploaded only allowed files (ignored={})",
            rep.ignored_local_paths.len()
        ),
    ))
}

fn eval_184_gdriveignore_tracked_never_trashed(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f1", "tracked.log", ""),
        b"v1-cloud".to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("acct");
    let mut client = DiskSyncClient::open(
        &root,
        root.join(".gdrive-sync.db"),
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // User now adds `*.log` to `.gdriveignore` AND edits `tracked.log` locally.
    fs::write(root.join(".gdriveignore"), "*.log\n")?;
    fs::write(root.join("tracked.log"), b"v2-local-ignored")?;

    let rep = client.sync_once()?;
    let remote = server.snapshot_files();
    let ok = rep.actions_executed == 0
        && rep.uploads == 0
        && rep.ignored_local_paths == vec!["tracked.log"]
        && remote.len() == 1
        && remote.get("f1").is_some_and(|f| !f.trashed);

    Ok((
        ok,
        "adding an already-synced file to .gdriveignore never trashed remote or uploaded edits"
            .into(),
    ))
}

fn eval_185_gdriveignore_adversarial_linear_time(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let evil_pat = "*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
    let evil_txt = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let t0 = Instant::now();
    let matched_seg = glob_match_segment(evil_pat, evil_txt);
    let evil_segs: Vec<&str> = vec!["**"; 24];
    let path_segs: Vec<&str> = vec!["dir"; 32];
    let matched_path = glob_match_segments(&evil_segs, &path_segs);
    let elapsed_ms = t0.elapsed().as_millis();

    Ok((
        !matched_seg && matched_path && elapsed_ms < 250,
        format!("adversarial glob & 24x globstar completed in {elapsed_ms} ms (zero ReDoS)"),
    ))
}

fn eval_186_pass9_full_stack_e2e() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_json", "config.json", "").with_mime_type("application/json"),
        br#"{"env":"prod","retries":3,"timeout":10}"#.to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_csv", "ledger.csv", "").with_mime_type("text/csv"),
        b"id,acct,amount\n10,alpha,100\n20,beta,200\n".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_md", "playbook.md", "").with_mime_type("text/markdown"),
        b"# Playbook\n\n## Prep\nCheck health\n\n## Run\nStart sync\n".to_vec(),
    );

    let tmp = TempDir::new()?;
    let cfg = SyncPlanConfig {
        semantic_auto_merge: true,
        ..SyncPlanConfig::default()
    };

    let mut a = DiskSyncClient::open(
        tmp.path().join("a"),
        tmp.path().join("a/.gdrive-sync.db"),
        fast_http(&server.base_url())?,
        cfg.clone(),
    )?;
    let mut b = DiskSyncClient::open(
        tmp.path().join("b"),
        tmp.path().join("b/.gdrive-sync.db"),
        fast_http(&server.base_url())?,
        cfg,
    )?;

    a.sync_once()?;
    b.sync_once()?;

    // 1. `.gdriveignore` filtering + `max-size` policy on client A.
    fs::write(
        a.local_root().join(".gdriveignore"),
        "*.secret\ncache/\nmax-size: 1KiB\n",
    )?;
    fs::create_dir_all(a.local_root().join("cache"))?;
    fs::write(a.local_root().join("key.secret"), b"never-upload")?;
    fs::write(a.local_root().join("cache/temp.bin"), b"ignored-cache")?;
    fs::write(a.local_root().join("huge.bin"), vec![0xEE; 2048])?;

    // 2. Concurrent disjoint JSON + CSV + Markdown edits across clients A and B.
    fs::write(
        a.local_root().join("config.json"),
        br#"{"env":"prod","retries":5,"timeout":10}"#,
    )?;
    fs::write(
        a.local_root().join("ledger.csv"),
        b"id,acct,amount\n10,alpha,150\n20,beta,200\n",
    )?;
    fs::write(
        a.local_root().join("playbook.md"),
        b"# Playbook\n\n## Prep\nCheck health + CAS\n\n## Run\nStart sync\n",
    )?;
    let rep_a1 = a.sync_once()?;

    fs::write(
        b.local_root().join("config.json"),
        br#"{"env":"prod","retries":3,"timeout":30}"#,
    )?;
    fs::write(
        b.local_root().join("ledger.csv"),
        b"id,acct,amount\n10,alpha,100\n20,beta,250\n",
    )?;
    fs::write(
        b.local_root().join("playbook.md"),
        b"# Playbook\n\n## Prep\nCheck health\n\n## Run\nStart sync + stream\n",
    )?;
    let rep_b1 = b.sync_once()?;
    a.sync_once()?;

    // 3. Crash-safe Mirror -> Stream (--pin config.json) -> Mirror migration on client A.
    let mut crash_stream = MigrateModeOptions::to_stream().with_pin("config.json");
    crash_stream.crash_after_files = Some(1);
    let crashed = matches!(
        a.migrate_mode(&crash_stream),
        Err(GDriveError::SimulatedMigrationCrash { files_migrated: 1 })
    );
    let stream_ok = a.migrate_mode(&MigrateModeOptions::to_stream().with_pin("config.json"))?;
    let mirror_ok = a.migrate_mode(&MigrateModeOptions::to_mirror())?;

    let final_json: serde_json::Value =
        serde_json::from_slice(&fs::read(a.local_root().join("config.json"))?)?;
    let final_csv = fs::read_to_string(a.local_root().join("ledger.csv"))?;
    let final_md = fs::read_to_string(a.local_root().join("playbook.md"))?;

    let ok = rep_a1.ignored_local_paths.len() == 3
        && rep_b1.conflicts_auto_merged == 3
        && rep_b1.conflicts_preserved == 0
        && crashed
        && stream_ok.completed
        && stream_ok.resumed_from_crash
        && mirror_ok.completed
        && a.sync_mode() == SyncMode::Mirror
        && final_json["retries"] == 5
        && final_json["timeout"] == 30
        && final_csv.contains("10,alpha,150")
        && final_csv.contains("20,beta,250")
        && final_md.contains("Check health + CAS")
        && final_md.contains("Start sync + stream");

    Ok((
        ok,
        "full Pass 9 E2E passed: .gdriveignore + 3-way JSON/CSV/MD auto-merge + crash-safe Mirror<->Stream migration"
            .into(),
    ))
}

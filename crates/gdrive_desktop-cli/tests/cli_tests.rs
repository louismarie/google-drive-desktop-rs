use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn bin_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_google-drive-desktop-rs"))
}

fn fresh_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "gdrive_cli_test_{}_{}_{}",
        label,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_plan_json_detects_remote_trash_vs_local_edit() {
    let dir = fresh_temp_dir("plan");
    let state_path = dir.join("state.json");
    fs::write(
        &state_path,
        r#"{
          "baseline": [{"id": "f1", "name": "Spec.md", "md5Checksum": "v1"}],
          "local": [{"id": "f1", "name": "Spec.md", "md5Checksum": "v2_local"}],
          "remote": [{"id": "f1", "name": "Spec.md", "md5Checksum": "v1", "trashed": true}]
        }"#,
    )
    .unwrap();

    let out = bin_cmd()
        .args(["plan", "--state", state_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["actions"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["actions"][0]["action"], "preserve_conflict_copy");
    assert_eq!(
        parsed["actions"][0]["reason"],
        "remote_trashed_vs_local_edit"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_tree_renders_duplicates_workspace_and_shortcut_cycles() {
    let dir = fresh_temp_dir("tree");
    let changes_path = dir.join("changes.json");
    fs::write(
        &changes_path,
        r#"{
          "pages": [
            {
              "startPageToken": "1",
              "newStartPageToken": "5",
              "changes": [
                {"fileId": "f1", "file": {"id": "f1", "name": "Report.pdf", "md5Checksum": "a"}},
                {"fileId": "f2", "file": {"id": "f2", "name": "Report.pdf", "md5Checksum": "b"}},
                {"fileId": "d1", "file": {"id": "d1", "name": "Design", "mimeType": "application/vnd.google-apps.document"}},
                {"fileId": "sc1", "file": {"id": "sc1", "name": "LoopA", "mimeType": "application/vnd.google-apps.shortcut", "shortcutDetails": {"targetId": "sc2"}}},
                {"fileId": "sc2", "file": {"id": "sc2", "name": "LoopB", "mimeType": "application/vnd.google-apps.shortcut", "shortcutDetails": {"targetId": "sc1"}}}
              ]
            }
          ]
        }"#,
    )
    .unwrap();

    let out = bin_cmd()
        .args(["tree", "--changes", changes_path.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Report.pdf"));
    assert!(stdout.contains("Report (f2).pdf"));
    assert!(stdout.contains("Design.gdoc"));
    assert!(stdout.contains("shortcut:cycle="));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_sync_dry_run_and_apply_with_edit_edit_conflict() {
    let dir = fresh_temp_dir("sync");
    let local_dir = dir.join("local");
    let remote_dir = dir.join("remote");
    fs::create_dir_all(&local_dir).unwrap();
    fs::create_dir_all(&remote_dir).unwrap();

    fs::write(remote_dir.join("RemoteOnly.txt"), b"hello from drive").unwrap();
    fs::write(local_dir.join("LocalOnly.txt"), b"hello from disk").unwrap();

    // Dry run must not touch files.
    let dry = bin_cmd()
        .args([
            "sync",
            "--local",
            local_dir.to_str().unwrap(),
            "--mock-remote",
            remote_dir.to_str().unwrap(),
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_val: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_val["dry_run"], true);
    assert_eq!(dry_val["action_count"], 2);
    assert!(!local_dir.join("RemoteOnly.txt").exists());
    assert!(!remote_dir.join("LocalOnly.txt").exists());

    // Real sync applies upload + download and writes baseline state.
    let apply = bin_cmd()
        .args([
            "sync",
            "--local",
            local_dir.to_str().unwrap(),
            "--mock-remote",
            remote_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(apply.status.success());
    assert_eq!(
        fs::read_to_string(local_dir.join("RemoteOnly.txt")).unwrap(),
        "hello from drive"
    );
    assert_eq!(
        fs::read_to_string(remote_dir.join("LocalOnly.txt")).unwrap(),
        "hello from disk"
    );

    // Concurrent edit on both sides -> preserves conflict copy without data loss!
    fs::write(local_dir.join("RemoteOnly.txt"), b"local conflicting edit").unwrap();
    fs::write(
        remote_dir.join("RemoteOnly.txt"),
        b"remote conflicting edit",
    )
    .unwrap();

    let conflict_run = bin_cmd()
        .args([
            "sync",
            "--local",
            local_dir.to_str().unwrap(),
            "--mock-remote",
            remote_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(conflict_run.status.success());
    let c_val: serde_json::Value = serde_json::from_slice(&conflict_run.stdout).unwrap();
    let actions = c_val["actions"].as_array().unwrap();
    assert!(actions
        .iter()
        .any(|a| a["action"] == "preserve_conflict_copy" && a["reason"] == "edit_edit"));
    assert_eq!(
        fs::read_to_string(local_dir.join("RemoteOnly.txt")).unwrap(),
        "remote conflicting edit"
    );

    // Confirm the local conflicting edit survived in a conflict copy file.
    let entries: Vec<String> = fs::read_dir(&local_dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|x| x.file_name().to_string_lossy().to_string()))
        .collect();
    let conflict_file = entries
        .iter()
        .find(|n| n.contains("conflict copy"))
        .expect("conflict copy must exist");
    assert_eq!(
        fs::read_to_string(local_dir.join(conflict_file)).unwrap(),
        "local conflicting edit"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_watch_help_exposes_debounce_poll_and_graceful_flags() {
    let out = bin_cmd().args(["watch", "--help"]).output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--debounce-ms"));
    assert!(stdout.contains("--poll-interval-ms"));
    assert!(stdout.contains("--poll-fallback"));
    assert!(stdout.contains("--max-cycles"));
    assert!(stdout.contains("--max-duration-ms"));
}

#[test]
fn cli_plan_json_enforces_shared_drive_reader_capability() {
    let dir = fresh_temp_dir("plan_ro");
    let state_path = dir.join("ro_state.json");
    fs::write(
        &state_path,
        r#"{
          "shared_drives": [{"id": "sd_ro", "name": "Policies", "role": "reader"}],
          "baseline": [{"id": "f1", "name": "Rules.pdf", "md5Checksum": "v1", "driveId": "sd_ro", "parents": ["sd_ro"]}],
          "local": [{"id": "f1", "name": "Rules.pdf", "md5Checksum": "v2_edited", "driveId": "sd_ro", "parents": ["sd_ro"]}],
          "remote": [{"id": "f1", "name": "Rules.pdf", "md5Checksum": "v1", "driveId": "sd_ro", "parents": ["sd_ro"]}]
        }"#,
    )
    .unwrap();

    let out = bin_cmd()
        .args(["plan", "--state", state_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let actions = parsed["actions"].as_array().unwrap();
    assert!(actions
        .iter()
        .any(|a| a["action"] == "preserve_conflict_copy" && a["reason"] == "read_only_local_edit"));
    assert!(actions
        .iter()
        .any(|a| a["action"] == "audit_read_only" && a["required_capability"] == "canEdit"));
    assert!(!actions.iter().any(|a| a["action"] == "update_remote"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_exposes_stream_files_hydrate_evict_cache_and_bandwidth_flags() {
    let sync_help = bin_cmd().args(["sync", "--help"]).output().unwrap();
    assert!(sync_help.status.success());
    let sync_str = String::from_utf8_lossy(&sync_help.stdout);
    assert!(sync_str.contains("--stream-files"));
    assert!(sync_str.contains("--max-upload-bps"));
    assert!(sync_str.contains("--max-download-bps"));

    let hyd_help = bin_cmd().args(["hydrate", "--help"]).output().unwrap();
    assert!(hyd_help.status.success());
    let hyd_str = String::from_utf8_lossy(&hyd_help.stdout);
    assert!(hyd_str.contains("--pin"));
    assert!(hyd_str.contains("--max-download-bps"));

    let evict_help = bin_cmd().args(["evict-cache", "--help"]).output().unwrap();
    assert!(evict_help.status.success());
    let evict_str = String::from_utf8_lossy(&evict_help.stdout);
    assert!(evict_str.contains("--limit-bytes"));
}

#[test]
fn cli_exposes_conflicts_resolve_revisions_about_status_doctor_and_metrics() {
    for (args, expected) in [
        (&["conflicts", "--help"][..], "--include-resolved"),
        (&["resolve", "--help"][..], "--strategy"),
        (&["revisions", "list", "--help"][..], "--drive-url"),
        (&["revisions", "restore", "--help"][..], "--revision"),
        (&["revisions", "keep-forever", "--help"][..], "--unset"),
        (&["about", "--help"][..], "--drive-url"),
        (&["status", "--help"][..], "--json"),
        (&["doctor", "--help"][..], "--repair"),
        (&["metrics", "--help"][..], "--listen"),
    ] {
        let out = bin_cmd().args(args).output().unwrap();
        assert!(
            out.status.success(),
            "args={args:?} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(expected),
            "expected {expected:?} in help for {args:?}, got: {stdout}"
        );
    }
}

#[test]
fn cli_status_doctor_repair_conflicts_and_metrics_on_real_sqlite_wal() {
    use gdrive_desktop_core::{ConflictRecord, DbItemRecord, DriveFile, StorageQuota, SyncDb};

    let dir = fresh_temp_dir("obs");
    let db_path = dir.join(".gdrive-sync.db");
    let orphan_part = dir.join(".Abandoned.bin.gdrive.part");
    fs::write(&orphan_part, b"orphan-part").unwrap();

    {
        let mut db = SyncDb::open(&db_path).unwrap();
        db.set_account_id("cli-test@example.com").unwrap();
        db.set_cached_storage_quota(&StorageQuota {
            limit: Some(5000),
            usage: 1200,
            usage_in_drive: 1000,
            usage_in_drive_trash: 200,
        })
        .unwrap();
        db.upsert_item(&DbItemRecord::from_drive_file(
            &DriveFile::regular("f1", "Doc.pdf", "aaa").with_size(1000),
            Some("Doc.pdf".into()),
            100,
            None,
        ))
        .unwrap();
        db.upsert_conflict(&ConflictRecord {
            conflict_id: "conflict:f1".into(),
            file_id: "f1".into(),
            conflict_copy_file_id: None,
            original_name: "Doc.pdf".into(),
            local_rel_path: "Doc.pdf".into(),
            conflict_copy_rel_path: "Doc (conflict copy f1).pdf".into(),
            reason: "EditEdit".into(),
            local_md5: Some("loc".into()),
            remote_md5: Some("aaa".into()),
            detected_at_ns: 100,
            resolved: false,
            resolution_strategy: None,
            resolved_at_ns: None,
        })
        .unwrap();
    }

    // 1. `status --json`
    let status_out = bin_cmd()
        .args(["status", "--local", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(status_out.status.success());
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["account_id"], "cli-test@example.com");
    assert_eq!(status_json["active_files"], 1);
    assert_eq!(status_json["unresolved_conflicts"], 1);
    assert_eq!(status_json["storage_quota"]["limit"], 5000);

    // 2. `conflicts --json`
    let conf_out = bin_cmd()
        .args(["conflicts", "--local", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(conf_out.status.success());
    let conf_json: serde_json::Value = serde_json::from_slice(&conf_out.stdout).unwrap();
    assert_eq!(conf_json.as_array().unwrap().len(), 1);
    assert_eq!(conf_json[0]["conflict_id"], "conflict:f1");

    // 3. `doctor --repair --json` removes orphan .part file
    let doc_out = bin_cmd()
        .args([
            "doctor",
            "--local",
            dir.to_str().unwrap(),
            "--repair",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(doc_out.status.success());
    let doc_json: serde_json::Value = serde_json::from_slice(&doc_out.stdout).unwrap();
    assert_eq!(doc_json["sqlite_integrity"], "ok");
    assert_eq!(
        doc_json["orphan_parts_repaired"][0],
        ".Abandoned.bin.gdrive.part"
    );
    assert!(!orphan_part.exists());

    // 4. `metrics` stdout Prometheus 0.0.4 exposition
    let metrics_out = bin_cmd()
        .args(["metrics", "--local", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(metrics_out.status.success());
    let metrics_str = String::from_utf8_lossy(&metrics_out.stdout);
    assert!(metrics_str.contains("gdrive_desktop_items_total{state=\"active_files\"} 1"));
    assert!(metrics_str.contains("gdrive_desktop_conflicts_unresolved 1"));
    assert!(metrics_str.contains("gdrive_desktop_quota_bytes{kind=\"limit\"} 5000"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_search_trash_scrub_and_mass_delete_plan_work() {
    use gdrive_desktop_core::{md5_hex, sha256_hex, DbItemRecord, DriveFile, SyncDb};

    let dir = std::env::temp_dir().join(format!("gdrive_cli_pass7_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join(".gdrive-sync.db");

    let good_bytes = b"cli-search-scrub-good";
    fs::write(dir.join("Good.pdf"), good_bytes).unwrap();
    fs::write(dir.join("Rotted.pdf"), b"CORRUPTED").unwrap();

    {
        let mut db = SyncDb::open(&db_path).unwrap();
        let mut r1 = DbItemRecord::from_drive_file(
            &DriveFile::regular("f_good", "Good.pdf", md5_hex(good_bytes))
                .with_mime_type("application/pdf")
                .with_sha256(sha256_hex(good_bytes))
                .with_size(good_bytes.len() as u64)
                .with_starred(true)
                .with_app_property("env", "prod"),
            Some("Good.pdf".into()),
            0,
            None,
        );
        r1.cached_bytes = good_bytes.len() as u64;

        let mut r2 = DbItemRecord::from_drive_file(
            &DriveFile::regular("f_rot", "Rotted.pdf", md5_hex(b"expected-longer-payload"))
                .with_mime_type("application/pdf")
                .with_size(23),
            Some("Rotted.pdf".into()),
            0,
            None,
        );
        r2.cached_bytes = 23;

        let r3 = DbItemRecord::from_drive_file(
            &DriveFile::regular("f_trash", "Old.txt", "abc").with_trashed(true),
            None,
            0,
            None,
        );
        db.upsert_items_tx(&[r1, r2, r3]).unwrap();
    }

    // 1. `search` with Drive v3 `q=` syntax
    let search_out = bin_cmd()
        .args([
            "search",
            "appProperties has { key='env' and value='prod' } and starred = true",
            "--local",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(search_out.status.success());
    let search_json: serde_json::Value = serde_json::from_slice(&search_out.stdout).unwrap();
    assert_eq!(search_json.as_array().unwrap().len(), 1);
    assert_eq!(search_json[0]["file_id"], "f_good");

    // 2. `trash list --json`
    let trash_out = bin_cmd()
        .args(["trash", "list", "--local", dir.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(trash_out.status.success());
    let trash_json: serde_json::Value = serde_json::from_slice(&trash_out.stdout).unwrap();
    assert_eq!(trash_json.as_array().unwrap().len(), 1);
    assert_eq!(trash_json[0]["file_id"], "f_trash");

    // 3. `scrub --repair --json` flags Rotted.pdf & queues rehydration!
    let scrub_out = bin_cmd()
        .args([
            "scrub",
            "--local",
            dir.to_str().unwrap(),
            "--repair",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(scrub_out.status.success());
    let scrub_json: serde_json::Value = serde_json::from_slice(&scrub_out.stdout).unwrap();
    assert_eq!(scrub_json["healthy"], false);
    assert_eq!(scrub_json["files_verified_ok"], 1);
    assert_eq!(scrub_json["queued_rehydration_ids"][0], "f_rot");

    // 4. `plan --max-delete-percent 20 --json` reports tripped mass-delete breaker
    let state_path = dir.join("state.json");
    fs::write(
        &state_path,
        serde_json::json!({
            "baseline": [
                {"id": "f1", "name": "a.txt", "md5": "h1"},
                {"id": "f2", "name": "b.txt", "md5": "h2"}
            ],
            "local": [
                {"id": "f1", "name": "a.txt", "md5": "h1"}
            ],
            "remote": [
                {"id": "f1", "name": "a.txt", "md5": "h1"},
                {"id": "f2", "name": "b.txt", "md5": "h2"}
            ]
        })
        .to_string(),
    )
    .unwrap();
    let plan_out = bin_cmd()
        .args([
            "plan",
            "--state",
            state_path.to_str().unwrap(),
            "--max-delete-percent",
            "20",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(plan_out.status.success());
    let plan_json: serde_json::Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan_json["mass_delete_breaker"]["tripped"], true);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_multi_account_status_all_json_and_overlap_rejection() {
    use gdrive_desktop_core::{
        md5_hex, render_accounts_toml, AccountConfig, AccountKind, DbItemRecord, DriveFile,
        MultiAccountConfig, OAuthTokenSet, OrchestratorConfig, SyncDb, TokenStore,
    };

    let dir = fresh_temp_dir("multi_acct");
    let state_dir = dir.join("state");
    let root_w = dir.join("work_root");
    let root_p = dir.join("pers_root");
    fs::create_dir_all(&root_w).unwrap();
    fs::create_dir_all(&root_p).unwrap();

    let mut w = AccountConfig::new(
        "work-co",
        AccountKind::Workspace,
        "http://127.0.0.1:9",
        &root_w,
    );
    w.email = Some("dev@work.example".into());
    let mut p = AccountConfig::new(
        "personal",
        AccountKind::Personal,
        "http://127.0.0.1:9",
        &root_p,
    );
    p.email = Some("dev@home.example".into());

    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 2,
            state_dir: Some(state_dir.clone()),
        },
        accounts: vec![w.clone(), p.clone()],
    };

    // Seed isolated 0600 tokens & SQLite WAL DBs for both accounts.
    for (acct, fname) in [(&w, "Roadmap.md"), (&p, "Notes.txt")] {
        let mut tok = OAuthTokenSet::new(format!("secret_{}", acct.id), None, 4_000_000_000);
        tok.account_id = Some(acct.id.clone());
        TokenStore::new(acct.resolved_token_path(Some(&state_dir)))
            .save(&tok)
            .unwrap();
        let db_path = acct.resolved_db_path(Some(&state_dir));
        fs::create_dir_all(db_path.parent().unwrap()).unwrap();
        let mut db = SyncDb::open(&db_path).unwrap();
        db.set_account_id(&acct.id).unwrap();
        let rec = DbItemRecord::from_drive_file(
            &DriveFile::regular(format!("f_{}", acct.id), fname, md5_hex(b"hello")).with_size(5),
            Some(fname.to_string()),
            0,
            None,
        );
        db.upsert_item(&rec).unwrap();
    }

    let cfg_path = dir.join("accounts.toml");
    fs::write(&cfg_path, render_accounts_toml(&cfg)).unwrap();

    // 1. `status --all --config accounts.toml --json`
    let status_out = bin_cmd()
        .args([
            "status",
            "--all",
            "--config",
            cfg_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        status_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json: serde_json::Value = serde_json::from_slice(&status_out.stdout).unwrap();
    assert_eq!(status_json["total_accounts"], 2);
    assert_eq!(status_json["healthy_accounts"], 2);
    assert_eq!(status_json["total_active_files"], 2);
    let stdout_str = String::from_utf8_lossy(&status_out.stdout);
    assert!(!stdout_str.contains("secret_work-co"));
    assert!(!stdout_str.contains("secret_personal"));

    // 2. Overlapping roots in `accounts.toml` MUST fail cleanly on `sync-all`!
    let bad_path = dir.join("bad_accounts.toml");
    let bad_cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig::default(),
        accounts: vec![
            AccountConfig::new("a", AccountKind::Workspace, "http://127.0.0.1:9", &root_w),
            AccountConfig::new(
                "b",
                AccountKind::Personal,
                "http://127.0.0.1:9",
                root_w.join("nested"),
            ),
        ],
    };
    fs::write(&bad_path, render_accounts_toml(&bad_cfg)).unwrap();
    let bad_out = bin_cmd()
        .args(["sync-all", "--config", bad_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_migrate_mode_and_merge_subcommands() {
    use gdrive_desktop_core::{
        md5_hex, parse_cloud_stub, sha256_hex, DbItemRecord, DriveFile, FileResidency, SyncDb,
    };

    let dir = fresh_temp_dir("migrate_merge_cli");
    fs::create_dir_all(dir.join("Offline")).unwrap();
    let db_path = dir.join(".gdrive-sync.db");
    {
        let mut db = SyncDb::open(&db_path).unwrap();
        for (id, rel, content) in [
            (
                "f_pin",
                "Offline/handbooks.txt",
                b"always-offline".as_slice(),
            ),
            ("f_cold", "archive.bin", b"cold-payload-bytes".as_slice()),
        ] {
            fs::write(dir.join(rel), content).unwrap();
            let mut df =
                DriveFile::regular(id, rel, md5_hex(content)).with_size(content.len() as u64);
            df.sha256_checksum = Some(sha256_hex(content));
            let mut rec = DbItemRecord::from_drive_file(&df, Some(rel.to_string()), 10, None);
            rec.residency = FileResidency::Cached;
            rec.cached_bytes = content.len() as u64;
            db.upsert_item(&rec).unwrap();
        }
    }

    // 1. `migrate-mode --to stream --pin Offline --json`
    let to_stream = bin_cmd()
        .args([
            "migrate-mode",
            "--to",
            "stream",
            "--local",
            dir.to_str().unwrap(),
            "--pin",
            "Offline",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        to_stream.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&to_stream.stderr)
    );
    let stream_json: serde_json::Value = serde_json::from_slice(&to_stream.stdout).unwrap();
    assert_eq!(stream_json["completed"], true);
    assert_eq!(stream_json["files_pinned_offline"], 1);
    assert_eq!(stream_json["files_dehydrated_to_stub"], 1);
    assert!(parse_cloud_stub(&fs::read(dir.join("archive.bin")).unwrap()).is_some());
    assert_eq!(
        fs::read(dir.join("Offline/handbooks.txt")).unwrap(),
        b"always-offline"
    );

    // 2. `migrate-mode --to mirror --json` restores archive.bin purely from CAS!
    let to_mirror = bin_cmd()
        .args([
            "migrate-mode",
            "--to",
            "mirror",
            "--local",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        to_mirror.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&to_mirror.stderr)
    );
    let mirror_json: serde_json::Value = serde_json::from_slice(&to_mirror.stdout).unwrap();
    assert_eq!(mirror_json["completed"], true);
    assert_eq!(mirror_json["files_hydrated_from_cas"], 1);
    assert_eq!(
        fs::read(dir.join("archive.bin")).unwrap(),
        b"cold-payload-bytes"
    );

    // 3. `merge` CLI subcommand on JSON disjoint edits.
    let base_p = dir.join("base.json");
    let local_p = dir.join("local.json");
    let remote_p = dir.join("remote.json");
    let out_p = dir.join("merged.json");
    fs::write(&base_p, r#"{"a":1,"b":2}"#).unwrap();
    fs::write(&local_p, r#"{"a":10,"b":2}"#).unwrap();
    fs::write(&remote_p, r#"{"a":1,"b":20}"#).unwrap();

    let merge_out = bin_cmd()
        .args([
            "merge",
            "--base",
            base_p.to_str().unwrap(),
            "--local",
            local_p.to_str().unwrap(),
            "--remote",
            remote_p.to_str().unwrap(),
            "--out",
            out_p.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        merge_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&merge_out.stderr)
    );
    let merged_val: serde_json::Value = serde_json::from_slice(&fs::read(&out_p).unwrap()).unwrap();
    assert_eq!(merged_val["a"], 10);
    assert_eq!(merged_val["b"], 20);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_vault_init_and_vault_verify_pass_wrong_key_and_tamper() {
    use gdrive_desktop_core::EncryptedVault;

    let dir = fresh_temp_dir("cli_vault_pass10");
    let enc_dir = dir.join("remote_encrypted");
    fs::create_dir_all(&enc_dir).unwrap();

    // 1. `vault-init` creates non-secret `.gdrive-vault.json`.
    let init_out = bin_cmd()
        .args([
            "vault-init",
            "--local",
            dir.to_str().unwrap(),
            "--folder",
            "Secrets/Vault",
            "--passphrase",
            "cli-vault-pass-2026!",
            "--encoding",
            "base32",
            "--chunking",
            "fastcdc",
            "--kdf-iterations",
            "1000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        init_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value = serde_json::from_slice(&init_out.stdout).unwrap();
    assert_eq!(init_json["encrypted_prefix"], "Secrets/Vault");
    let manifest_raw = fs::read_to_string(dir.join("Secrets/Vault/.gdrive-vault.json")).unwrap();
    assert!(!manifest_raw.contains("cli-vault-pass-2026!"));

    // Seed one encrypted file in enc_dir.
    let manifest = serde_json::from_str(&manifest_raw).unwrap();
    let vault = EncryptedVault::unlock(manifest, "cli-vault-pass-2026!").unwrap();
    let enc_name = vault.encrypt_filename("passwords.txt").unwrap();
    let (ct, _) = vault.encrypt_bytes(b"super-secret-credentials").unwrap();
    fs::write(enc_dir.join(&enc_name), &ct).unwrap();

    // 2. `vault-verify` with right passphrase succeeds!
    let ok_out = bin_cmd()
        .args([
            "vault-verify",
            "--local",
            dir.to_str().unwrap(),
            "--folder",
            "Secrets/Vault",
            "--passphrase",
            "cli-vault-pass-2026!",
            "--encrypted-dir",
            enc_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ok_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["valid"], true);
    assert_eq!(ok_json["files_valid"], 1);

    // 3. `vault-verify` with wrong passphrase MUST fail with non-zero exit code!
    let bad_pass = bin_cmd()
        .args([
            "vault-verify",
            "--local",
            dir.to_str().unwrap(),
            "--folder",
            "Secrets/Vault",
            "--passphrase",
            "wrong-passphrase",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad_pass.status.success());

    // 4. Flip 1 bit in ciphertext -> `vault-verify` MUST fail!
    let mut tampered = ct;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    fs::write(enc_dir.join(&enc_name), &tampered).unwrap();
    let bad_tamper = bin_cmd()
        .args([
            "vault-verify",
            "--local",
            dir.to_str().unwrap(),
            "--folder",
            "Secrets/Vault",
            "--passphrase",
            "cli-vault-pass-2026!",
            "--encrypted-dir",
            enc_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad_tamper.status.success());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_throttle_schedule_pause_resume_and_prometheus_metrics() {
    use gdrive_desktop_core::validate_prometheus_text_format;

    let dir = fresh_temp_dir("cli_throttle_metrics_pass10");

    // 1. Set daytime/off-peak schedule persistently in SQLite WAL.
    let sched = bin_cmd()
        .args([
            "throttle",
            "set-schedule",
            "--local",
            dir.to_str().unwrap(),
            "--daytime-upload-bps",
            "100000",
            "--daytime-download-bps",
            "500000",
            "--offpeak-upload-bps",
            "2000000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        sched.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sched.stderr)
    );
    let sched_json: serde_json::Value = serde_json::from_slice(&sched.stdout).unwrap();
    assert_eq!(sched_json["window_count"], 3);

    // 2. Pause persistently and verify `throttle status` + `metrics` both report paused=1.
    let pause = bin_cmd()
        .args([
            "throttle",
            "pause",
            "--local",
            dir.to_str().unwrap(),
            "--reason",
            "video-call",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(pause.status.success());

    let status = bin_cmd()
        .args([
            "throttle",
            "status",
            "--local",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(status.status.success());
    let st_json: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(st_json["paused"], true);
    assert_eq!(st_json["pause_reason"], "video-call");

    let metrics_out = bin_cmd()
        .args(["metrics", "--local", dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(metrics_out.status.success());
    let prom = String::from_utf8(metrics_out.stdout).unwrap();
    assert!(validate_prometheus_text_format(&prom).unwrap() >= 25);
    assert!(prom.contains("gdrive_sync_bytes_uploaded_total 0"));
    assert!(prom.contains("gdrive_sync_conflicts_resolved_total 0"));
    assert!(prom.contains("gdrive_cas_dedup_ratio 0.000000"));
    assert!(prom.contains("gdrive_sync_errors_total 0"));
    assert!(prom.contains("gdrive_throttle_paused 1"));

    // 3. Resume and confirm paused=0.
    let resume = bin_cmd()
        .args([
            "throttle",
            "resume",
            "--local",
            dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(resume.status.success());
    let res_json: serde_json::Value = serde_json::from_slice(&resume.stdout).unwrap();
    assert_eq!(res_json["paused"], false);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_lan_serve_and_lan_pull_loopback_with_audit_and_auth_rejection() {
    use gdrive_desktop_core::{
        index_file_for_lan_serve, FastCdcConfig, LanPeerConfig, LanSyncServer,
    };

    let dir = std::env::temp_dir().join(format!(
        "gdrive_cli_pass11_lan_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let peer_a_dir = dir.join("peer_a");
    let peer_b_dir = dir.join("peer_b");
    let cas_a = peer_a_dir.join(".gdrive-cas");
    fs::create_dir_all(&peer_a_dir).unwrap();
    fs::create_dir_all(&peer_b_dir).unwrap();

    // Seed a multi-chunk FastCDC file into Peer A's CAS store.
    let mut payload = Vec::with_capacity(200 * 1024);
    let mut state: u64 = 0xabcdef01_23456789;
    while payload.len() < 200 * 1024 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        payload.extend_from_slice(&state.to_le_bytes());
    }
    index_file_for_lan_serve(&cas_a, FastCdcConfig::default(), "lan_cli_f1", &payload).unwrap();

    // Start live loopback LAN server with shared workspace PSK.
    let srv = LanSyncServer::start(
        &cas_a,
        FastCdcConfig::default(),
        LanPeerConfig::loopback("cli-srv", "ws-cli", "cli-shared-psk-99"),
    )
    .unwrap();
    let addr_str = srv.addr().to_string();

    // 1. CLI `lan-pull` with WRONG PSK MUST fail cleanly!
    let bad = bin_cmd()
        .args([
            "lan-pull",
            "--peer",
            &addr_str,
            "--file-id",
            "lan_cli_f1",
            "--local",
            peer_b_dir.to_str().unwrap(),
            "--workspace-id",
            "ws-cli",
            "--psk",
            "wrong-psk",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success(), "wrong PSK must be rejected");

    // 2. CLI `lan-pull` with CORRECT PSK + `--record-audit` reconstructs bit-exact with 0 Drive API bytes!
    let out_file = peer_b_dir.join("pulled.bin");
    let ok = bin_cmd()
        .args([
            "lan-pull",
            "--peer",
            &addr_str,
            "--file-id",
            "lan_cli_f1",
            "--local",
            peer_b_dir.to_str().unwrap(),
            "--out",
            out_file.to_str().unwrap(),
            "--workspace-id",
            "ws-cli",
            "--psk",
            "cli-shared-psk-99",
            "--record-audit",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(rep["fully_reconstructed"], true);
    assert_eq!(rep["drive_api_bytes_downloaded"], 0);
    assert_eq!(rep["wan_offload_bps"], 10_000);
    assert_eq!(fs::read(&out_file).unwrap(), payload);

    // 3. Also test CLI `lan-serve --max-requests 1` directly via subprocess on a fresh ephemeral port!
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let free_addr = probe.local_addr().unwrap().to_string();
    drop(probe);
    let serve_child = bin_cmd()
        .args([
            "lan-serve",
            "--local",
            peer_a_dir.to_str().unwrap(),
            "--listen",
            &free_addr,
            "--workspace-id",
            "ws-cli",
            "--psk",
            "cli-shared-psk-99",
            "--max-requests",
            "1",
            "--json",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // Retry briefly until subprocess binds TCP port.
    let mut pull2_out = None;
    for _ in 0..40 {
        let res = bin_cmd()
            .args([
                "lan-pull",
                "--peer",
                &free_addr,
                "--file-id",
                "lan_cli_f1",
                "--local",
                peer_b_dir.to_str().unwrap(),
                "--workspace-id",
                "ws-cli",
                "--psk",
                "cli-shared-psk-99",
                "--json",
            ])
            .output()
            .unwrap();
        if res.status.success() {
            pull2_out = Some(res);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let pull2 = pull2_out.expect("lan-pull against lan-serve subprocess succeeded");
    let rep2: serde_json::Value = serde_json::from_slice(&pull2.stdout).unwrap();
    assert_eq!(rep2["fully_reconstructed"], true);
    assert_eq!(rep2["lan_pulled_chunks"], 0); // 100% local CAS hit on second pull!
    let serve_out = serve_child.wait_with_output().unwrap();
    assert!(
        serve_out.status.success(),
        "lan-serve stderr: {}",
        String::from_utf8_lossy(&serve_out.stderr)
    );

    // 4. Verify `audit-log --action lan_peer_pull` and `verify-chain` on Peer B's DB!
    let verify = bin_cmd()
        .args([
            "verify-chain",
            "--local",
            peer_b_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(verify.status.success());
    let vjson: serde_json::Value = serde_json::from_slice(&verify.stdout).unwrap();
    assert_eq!(vjson["valid"], true);
    assert!(vjson["total_entries"].as_u64().unwrap() >= 1);

    srv.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_audit_log_filters_csv_formula_safety_and_verify_chain_tamper() {
    use gdrive_desktop_core::{AuditAction, ComplianceAuditInput, ComplianceAuditLog};

    let dir = std::env::temp_dir().join(format!(
        "gdrive_cli_pass11_audit_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join(".gdrive-sync.db");

    {
        let mut log = ComplianceAuditLog::open(&db_path).unwrap();
        log.append(
            &ComplianceAuditInput::new(
                "alice@example.com",
                AuditAction::Upload,
                "My Drive/Q1.pdf",
                "1111111111111111111111111111111111111111111111111111111111111111",
                "initial upload",
            )
            .with_timestamp_secs(1_770_000_000),
        )
        .unwrap();
        log.append(
            &ComplianceAuditInput::new(
                "=CMD|' /C calc'!A0",
                AuditAction::AclDenied,
                "+2+3*HYPERLINK(\"http://evil\")",
                "2222222222222222222222222222222222222222222222222222222222222222",
                "@SUM(A1:A5)",
            )
            .with_timestamp_secs(1_770_010_000),
        )
        .unwrap();
        log.append(
            &ComplianceAuditInput::new(
                "bob@example.com",
                AuditAction::VaultEncrypt,
                "Secrets/keys.pem",
                "3333333333333333333333333333333333333333333333333333333333333333",
                "encrypted",
            )
            .with_timestamp_secs(1_770_020_000),
        )
        .unwrap();
    }

    // 1. Export filtered CSV with `--since` and `--action` -> formula injection neutralized!
    let csv_out = bin_cmd()
        .args([
            "audit-log",
            "--db",
            db_path.to_str().unwrap(),
            "--since",
            "1770005000",
            "--action",
            "acl_denied,vault_encrypt",
            "--export",
            "csv",
        ])
        .output()
        .unwrap();
    assert!(
        csv_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&csv_out.stderr)
    );
    let csv_text = String::from_utf8(csv_out.stdout).unwrap();
    assert_eq!(csv_text.lines().count(), 3); // header + 2 filtered rows
    assert!(csv_text.contains("\"'=CMD|"));
    assert!(csv_text.contains("\"'+2+3*HYPERLINK"));
    assert!(csv_text.contains("\"'@SUM(A1:A5)\""));

    // 2. Export JSONL and JSON.
    let jsonl_out = bin_cmd()
        .args([
            "audit-log",
            "--db",
            db_path.to_str().unwrap(),
            "--export",
            "jsonl",
        ])
        .output()
        .unwrap();
    assert!(jsonl_out.status.success());
    assert_eq!(
        String::from_utf8(jsonl_out.stdout).unwrap().lines().count(),
        3
    );

    // 3. `verify-chain --json` passes on clean DB.
    let vc_ok = bin_cmd()
        .args(["verify-chain", "--db", db_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(vc_ok.status.success());
    let vc_json: serde_json::Value = serde_json::from_slice(&vc_ok.stdout).unwrap();
    assert_eq!(vc_json["valid"], true);
    assert_eq!(vc_json["total_entries"], 3);

    // 4. Tamper with row #2 in SQLite (after dropping append-only trigger) -> `verify-chain` MUST fail!
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("DROP TRIGGER trg_compliance_audit_no_update;")
            .unwrap();
        conn.execute(
            "UPDATE compliance_audit_log SET detail = 'tampered!' WHERE seq = 2",
            [],
        )
        .unwrap();
    }
    let vc_bad = bin_cmd()
        .args(["verify-chain", "--db", db_path.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        !vc_bad.status.success(),
        "tampered audit chain must fail verify-chain"
    );
    let bad_json: serde_json::Value = serde_json::from_slice(&vc_bad.stdout).unwrap();
    assert_eq!(bad_json["valid"], false);
    assert!(!bad_json["violations"].as_array().unwrap().is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_du_storage_forensics_duplicates_stale_conflicts_reclaim_plan_json_and_csv() {
    use gdrive_desktop_core::{
        md5_hex, CdcChunkStore, DbItemRecord, DriveFile, FastCdcConfig, SyncDb,
    };

    let dir = std::env::temp_dir().join(format!(
        "gdrive_cli_pass12_du_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join(".gdrive-sync.db");
    let cas_dir = dir.join(".gdrive-cas");

    // Seed FastCDC near-duplicate pair into `.gdrive-cas` (512 KiB with default 64 KiB avg chunks -> >75% overlap).
    let mut base = Vec::with_capacity(512 * 1024);
    let mut st = 0xfeed_face_1234_5678u64;
    while base.len() < 512 * 1024 {
        st = st.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = st;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z ^= z >> 31;
        base.extend_from_slice(&z.to_le_bytes());
    }
    let mut near = Vec::with_capacity(base.len() + 1024);
    near.extend_from_slice(&base[..256 * 1024]);
    near.extend_from_slice(&[0x55u8; 1024]);
    near.extend_from_slice(&base[256 * 1024..]);

    {
        let mut cdc = CdcChunkStore::open(&cas_dir, FastCdcConfig::default()).unwrap();
        cdc.put_file("f_base", &base).unwrap();
        cdc.put_file("f_near", &near).unwrap();
        cdc.save_index().unwrap();
    }

    {
        let mut db = SyncDb::open(&db_path).unwrap();
        let items = vec![
            DbItemRecord::from_drive_file(
                &DriveFile::regular("f_base", "Archive_v1.bin", md5_hex(&base))
                    .with_size(base.len() as u64)
                    .with_modified_time("2026-11-20T00:00:00Z"),
                Some("My Drive/Projects/Archive_v1.bin".into()),
                0,
                None,
            ),
            DbItemRecord::from_drive_file(
                &DriveFile::regular("f_near", "Archive_v2.bin", md5_hex(&near))
                    .with_size(near.len() as u64)
                    .with_modified_time("2026-12-01T00:00:00Z"),
                Some("My Drive/Projects/Archive_v2.bin".into()),
                0,
                None,
            ),
            DbItemRecord::from_drive_file(
                &DriveFile::regular("f_dup_copy", "Archive_v1_copy.bin", md5_hex(&base))
                    .with_size(base.len() as u64)
                    .with_modified_time("2026-01-10T00:00:00Z"),
                Some("My Drive/Backups/Archive_v1_copy.bin".into()),
                0,
                None,
            ),
            DbItemRecord::from_drive_file(
                &DriveFile::regular("f_stale_conf", "=Legacy.xlsx.conflict", "md5_legacy")
                    .with_size(8_192)
                    .with_modified_time("2025-06-01T00:00:00Z"),
                Some("My Drive/Backups/=Legacy.xlsx.conflict".into()),
                0,
                None,
            ),
        ];
        db.upsert_items_tx(&items).unwrap();
    }

    // 1. Run `du --local <dir> --top 20 --duplicates --stale-days 90 --reclaim-plan --json`!
    let json_out = bin_cmd()
        .args([
            "du",
            "--local",
            dir.to_str().unwrap(),
            "--top",
            "20",
            "--duplicates",
            "--stale-days",
            "90",
            "--reclaim-plan",
            "--now",
            "2026-12-10T00:00:00Z",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let rep: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(rep["total_files"], 4);
    assert_eq!(rep["exact_duplicate_cluster_count"], 1);
    assert_eq!(rep["exact_duplicate_reclaimable_bytes"], base.len() as u64);
    assert_eq!(rep["near_duplicate_cluster_count"], 1);
    assert_eq!(rep["stale_file_count"], 2);
    assert_eq!(rep["orphan_conflict_count"], 1);
    assert_eq!(
        rep["reclaim_plan"]["total_reclaimable_bytes"],
        (base.len() as u64) + 8_192
    );

    // 2. Export formula-safe CSV reclaim plan via `--csv --out`.
    let csv_path = dir.join("cleanup.csv");
    let csv_out = bin_cmd()
        .args([
            "du",
            "--local",
            dir.to_str().unwrap(),
            "--duplicates",
            "--stale-days",
            "90",
            "--reclaim-plan",
            "--now",
            "2026-12-10T00:00:00Z",
            "--csv",
            "--out",
            csv_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        csv_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&csv_out.stderr)
    );
    let csv_text = fs::read_to_string(&csv_path).unwrap();
    assert!(csv_text.starts_with("priority,action,safe_auto_reclaim,file_id,path,"));
    assert!(csv_text.contains("trash_duplicate"));
    assert!(csv_text.contains("remove_orphan_conflict"));
    assert!(csv_text.contains("consolidate_near_duplicate"));

    // 3. Human-readable terminal summary mode works cleanly too.
    let text_out = bin_cmd()
        .args([
            "du",
            "--local",
            dir.to_str().unwrap(),
            "--duplicates",
            "--reclaim-plan",
        ])
        .output()
        .unwrap();
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("Drive Storage Forensics"));
    assert!(text.contains("Exact Duplicates:"));

    let _ = fs::remove_dir_all(&dir);
}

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

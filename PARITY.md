# Parity Scoreboard — google-drive-desktop-rs

Upstream target: `Google Drive for Desktop`

**Recorded Corpus Score:** `28/28` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_duplicate_names_disambiguation` | PASS | 218 | names=["Report.pdf", "Report (f2).pdf"] |
| `02_trash_and_conflict` | PASS | 32 | actions=["restore_or_conflict:Spec.md"] |
| `03_triple_duplicates_and_extensionless` | PASS | 302 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `04_shared_drives_isolation` | PASS | 251 | entries=6, bijective=true, shortcuts=0, cycles=0 |
| `05_workspace_placeholders_stubs` | PASS | 320 | entries=5, bijective=true, shortcuts=0, cycles=0 |
| `06_workspace_export_policy` | PASS | 196 | entries=4, bijective=true, shortcuts=0, cycles=0 |
| `07_shortcut_resolution` | PASS | 238 | entries=6, bijective=true, shortcuts=4, cycles=0 |
| `08_shortcut_cycle_breaking` | PASS | 291 | entries=5, bijective=true, shortcuts=5, cycles=0 |
| `09_remote_trash_vs_local_edit_v3` | PASS | 118 | actions=["conflict:f1:RemoteTrashedVsLocalEdit", "trash_local:f2"] |
| `10_edit_edit_conflict_preservation` | PASS | 90 | actions=["conflict:f1:EditEdit", "update_local:f1"] |
| `11_rename_and_move_by_file_id` | PASS | 291 | actions=["rename_remote:f_loc_ren", "move_local:f_rem_mov", "rename_local:f_rem_ren", "move_local:f_sd_mov"] |
| `12_changes_list_multipage_tokens` | PASS | 181 | pages=3, final_token=Some("15"), active=3 |
| `13_os_illegal_filename_escaping` | PASS | 192 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `14_resumable_upload_chunk_planner` | PASS | 27 | cases=3, total_chunks=6 |
| `15_parent_folder_cycle_recovery` | PASS | 252 | entries=3, bijective=true, shortcuts=0, cycles=1 |
| `16_multiclient_crash_recovery` | PASS | 1412 | converged=true, crashes_recovered=2, active=3, conflicts=2 |
| `17_scale_5000_item_tree` | PASS | 376825 | items=5000, bijective=true, materialize=197.30 ms |
| `18_sqlite_wal_persistence_and_tokens` | PASS | 73047 | wal=true, tokens=3, items=3, sessions=0, rollback_ok=true |
| `19_sqlite_resumable_session_crash_survival` | PASS | 50939 | wal=true, tokens=1, items=0, sessions=2, rollback_ok=true |
| `20_http_live_changes_multipage_and_shared_drives` | PASS | 3581 | pages=3, changes=5, new_token=6, filtered_ok=true |
| `21_http_resumable_upload_308_crash_recovery` | PASS | 273051 | crashed_ok=true, probes=1, 308s=3, md5_match=true |
| `22_http_rate_limit_403_429_5xx_backoff` | PASS | 9286 | retries=3, faults_served=3 |
| `23_http_download_streaming_md5_verification` | PASS | 4105 | clean_bytes=48, corrupt_rejected=true |
| `24_http_workspace_stub_vs_office_export` | PASS | 12919 | workspace_docs_verified=3 |
| `25_http_patch_rename_move_and_trash` | PASS | 2610 | renamed=PublishedSpec.md, trashed_ok=true, changes=2 |
| `26_live_two_client_duplicate_filenames_disk` | PASS | 147666 | 2 clients materialized Report.pdf + Report (f2).pdf cleanly |
| `27_live_two_client_remote_trash_vs_local_edit` | PASS | 251518 | remote trash vs local edit preserved on both disks |
| `28_live_two_client_shared_drives_and_shortcut_cycles` | PASS | 226781 | stub_ok=true, cycle_ok=true, sd_token=true |

# Parity Scoreboard — google-drive-desktop-rs

Upstream target: `Google Drive for Desktop`

**Recorded Corpus Score:** `41/41` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_duplicate_names_disambiguation` | PASS | 307 | names=["Report.pdf", "Report (f2).pdf"] |
| `02_trash_and_conflict` | PASS | 47 | actions=["restore_or_conflict:Spec.md"] |
| `03_triple_duplicates_and_extensionless` | PASS | 380 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `04_shared_drives_isolation` | PASS | 477 | entries=6, bijective=true, shortcuts=0, cycles=0 |
| `05_workspace_placeholders_stubs` | PASS | 508 | entries=5, bijective=true, shortcuts=0, cycles=0 |
| `06_workspace_export_policy` | PASS | 336 | entries=4, bijective=true, shortcuts=0, cycles=0 |
| `07_shortcut_resolution` | PASS | 429 | entries=6, bijective=true, shortcuts=4, cycles=0 |
| `08_shortcut_cycle_breaking` | PASS | 382 | entries=5, bijective=true, shortcuts=5, cycles=0 |
| `09_remote_trash_vs_local_edit_v3` | PASS | 210 | actions=["conflict:f1:RemoteTrashedVsLocalEdit", "trash_local:f2"] |
| `10_edit_edit_conflict_preservation` | PASS | 179 | actions=["conflict:f1:EditEdit", "update_local:f1"] |
| `11_rename_and_move_by_file_id` | PASS | 527 | actions=["rename_remote:f_loc_ren", "move_local:f_rem_mov", "rename_local:f_rem_ren", "move_local:f_sd_mov"] |
| `12_changes_list_multipage_tokens` | PASS | 253 | pages=3, final_token=Some("15"), active=3 |
| `13_os_illegal_filename_escaping` | PASS | 334 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `14_resumable_upload_chunk_planner` | PASS | 51 | cases=3, total_chunks=6 |
| `15_parent_folder_cycle_recovery` | PASS | 568 | entries=3, bijective=true, shortcuts=0, cycles=1 |
| `16_multiclient_crash_recovery` | PASS | 2904 | converged=true, crashes_recovered=2, active=3, conflicts=2 |
| `17_scale_5000_item_tree` | PASS | 562231 | items=5000, bijective=true, materialize=260.26 ms |
| `18_sqlite_wal_persistence_and_tokens` | PASS | 8292041 | wal=true, tokens=3, items=3, sessions=0, rollback_ok=true |
| `19_sqlite_resumable_session_crash_survival` | PASS | 7242961 | wal=true, tokens=1, items=0, sessions=2, rollback_ok=true |
| `20_http_live_changes_multipage_and_shared_drives` | PASS | 7784 | pages=3, changes=5, new_token=6, filtered_ok=true |
| `21_http_resumable_upload_308_crash_recovery` | PASS | 462804 | crashed_ok=true, probes=1, 308s=3, md5_match=true |
| `22_http_rate_limit_403_429_5xx_backoff` | PASS | 10153 | retries=3, faults_served=3 |
| `23_http_download_streaming_md5_verification` | PASS | 13739 | clean_bytes=48, corrupt_rejected=true |
| `24_http_workspace_stub_vs_office_export` | PASS | 58492 | workspace_docs_verified=3 |
| `25_http_patch_rename_move_and_trash` | PASS | 2620 | renamed=PublishedSpec.md, trashed_ok=true, changes=2 |
| `26_live_two_client_duplicate_filenames_disk` | PASS | 269576 | 2 clients materialized Report.pdf + Report (f2).pdf cleanly |
| `27_live_two_client_remote_trash_vs_local_edit` | PASS | 249181 | remote trash vs local edit preserved on both disks |
| `28_live_two_client_shared_drives_and_shortcut_cycles` | PASS | 130524 | stub_ok=true, cycle_ok=true, sd_token=true |
| `29_watch_coalescer_debounce_and_atomic_saves` | PASS | 167 | batches=2, total_ops=2 |
| `30_live_watch_daemon_atomic_editor_save` | PASS | 305853 | backend=os_native, uploads=1, reason=graceful_signal |
| `31_live_watch_daemon_remote_poll_and_graceful_shutdown` | PASS | 267619 | backend=os_native, downloads=1, uploads=0, polls=1 |
| `32_shared_drive_roles_reader_commenter_readonly` | PASS | 431 | actions=["audit_readonly:f_del:trash", "download:f_del", "conflict:f_edit:ReadOnlyLocalEdit", "audit_readonly:f_edit:edit", "update_local:f_edit"] |
| `33_shared_drive_roles_writer_vs_file_organizer_vs_organizer` | PASS | 3554 | roles_verified=5 |
| `34_live_http_readonly_shared_drive_zero_403_loop` | PASS | 254061 | http_403s=1, retries=0, audits=3 |
| `35_http_expired_page_token_410_full_resync` | PASS | 202296 | status=410, scope=my_drive, resync=true, next_actions=0 |
| `36_http_invalid_page_token_400_shared_drive_resync` | PASS | 179560 | status=400, scope=sd_ops, resync=true, next_actions=0 |
| `37_security_malicious_api_path_traversal_confinement` | PASS | 176704 | malicious_files=8, all_confined=true |
| `38_security_multiparent_and_circular_folder_graph` | PASS | 635 | entries=7, bijective=true, shortcuts=0, cycles=2 |
| `39_security_local_symlink_escape_and_fifo_safety` | PASS | 164341 | uploads=1, skipped_special=3 |
| `40_scale_10000_item_tree_and_sqlite_wal` | PASS | 3452667 | items=10000, materialize=637.00 ms, sqlite_commit=1985.36 ms, sqlite_read=81.59 ms |
| `41_live_watch_daemon_poll_fallback_e2e` | PASS | 296221 | backend=poll_fallback, downloads=1, uploads=1, polls=1 |

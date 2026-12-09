# Parity Scoreboard — google-drive-desktop-rs

Upstream target: `Google Drive for Desktop`

**Recorded Corpus Score:** `56/56` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_duplicate_names_disambiguation` | PASS | 313 | names=["Report.pdf", "Report (f2).pdf"] |
| `02_trash_and_conflict` | PASS | 80 | actions=["restore_or_conflict:Spec.md"] |
| `03_triple_duplicates_and_extensionless` | PASS | 962 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `04_shared_drives_isolation` | PASS | 780 | entries=6, bijective=true, shortcuts=0, cycles=0 |
| `05_workspace_placeholders_stubs` | PASS | 1240 | entries=5, bijective=true, shortcuts=0, cycles=0 |
| `06_workspace_export_policy` | PASS | 832 | entries=4, bijective=true, shortcuts=0, cycles=0 |
| `07_shortcut_resolution` | PASS | 380 | entries=6, bijective=true, shortcuts=4, cycles=0 |
| `08_shortcut_cycle_breaking` | PASS | 296 | entries=5, bijective=true, shortcuts=5, cycles=0 |
| `09_remote_trash_vs_local_edit_v3` | PASS | 197 | actions=["conflict:f1:RemoteTrashedVsLocalEdit", "trash_local:f2"] |
| `10_edit_edit_conflict_preservation` | PASS | 165 | actions=["conflict:f1:EditEdit", "update_local:f1"] |
| `11_rename_and_move_by_file_id` | PASS | 591 | actions=["rename_remote:f_loc_ren", "move_local:f_rem_mov", "rename_local:f_rem_ren", "move_local:f_sd_mov"] |
| `12_changes_list_multipage_tokens` | PASS | 308 | pages=3, final_token=Some("15"), active=3 |
| `13_os_illegal_filename_escaping` | PASS | 413 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `14_resumable_upload_chunk_planner` | PASS | 53 | cases=3, total_chunks=6 |
| `15_parent_folder_cycle_recovery` | PASS | 278 | entries=3, bijective=true, shortcuts=0, cycles=1 |
| `16_multiclient_crash_recovery` | PASS | 2481 | converged=true, crashes_recovered=2, active=3, conflicts=2 |
| `17_scale_5000_item_tree` | PASS | 559375 | items=5000, bijective=true, materialize=271.76 ms |
| `18_sqlite_wal_persistence_and_tokens` | PASS | 2901843 | wal=true, tokens=3, items=3, sessions=0, rollback_ok=true |
| `19_sqlite_resumable_session_crash_survival` | PASS | 82689 | wal=true, tokens=1, items=0, sessions=2, rollback_ok=true |
| `20_http_live_changes_multipage_and_shared_drives` | PASS | 31841 | pages=3, changes=5, new_token=6, filtered_ok=true |
| `21_http_resumable_upload_308_crash_recovery` | PASS | 1449666 | crashed_ok=true, probes=1, 308s=3, md5_match=true |
| `22_http_rate_limit_403_429_5xx_backoff` | PASS | 16529 | retries=3, faults_served=3 |
| `23_http_download_streaming_md5_verification` | PASS | 52894 | clean_bytes=48, corrupt_rejected=true |
| `24_http_workspace_stub_vs_office_export` | PASS | 46582 | workspace_docs_verified=3 |
| `25_http_patch_rename_move_and_trash` | PASS | 39373 | renamed=PublishedSpec.md, trashed_ok=true, changes=2 |
| `26_live_two_client_duplicate_filenames_disk` | PASS | 309868 | 2 clients materialized Report.pdf + Report (f2).pdf cleanly |
| `27_live_two_client_remote_trash_vs_local_edit` | PASS | 480474 | remote trash vs local edit preserved on both disks |
| `28_live_two_client_shared_drives_and_shortcut_cycles` | PASS | 323783 | stub_ok=true, cycle_ok=true, sd_token=true |
| `29_watch_coalescer_debounce_and_atomic_saves` | PASS | 144 | batches=2, total_ops=2 |
| `30_live_watch_daemon_atomic_editor_save` | PASS | 6013625 | backend=os_native, uploads=1, reason=graceful_signal |
| `31_live_watch_daemon_remote_poll_and_graceful_shutdown` | PASS | 291516 | backend=os_native, downloads=1, uploads=0, polls=1 |
| `32_shared_drive_roles_reader_commenter_readonly` | PASS | 409 | actions=["audit_readonly:f_del:trash", "download:f_del", "conflict:f_edit:ReadOnlyLocalEdit", "audit_readonly:f_edit:edit", "update_local:f_edit"] |
| `33_shared_drive_roles_writer_vs_file_organizer_vs_organizer` | PASS | 1633 | roles_verified=5 |
| `34_live_http_readonly_shared_drive_zero_403_loop` | PASS | 195218 | http_403s=1, retries=0, audits=3 |
| `35_http_expired_page_token_410_full_resync` | PASS | 135006 | status=410, scope=my_drive, resync=true, next_actions=0 |
| `36_http_invalid_page_token_400_shared_drive_resync` | PASS | 218112 | status=400, scope=sd_ops, resync=true, next_actions=0 |
| `37_security_malicious_api_path_traversal_confinement` | PASS | 203937 | malicious_files=8, all_confined=true |
| `38_security_multiparent_and_circular_folder_graph` | PASS | 818 | entries=7, bijective=true, shortcuts=0, cycles=2 |
| `39_security_local_symlink_escape_and_fifo_safety` | PASS | 62751 | uploads=1, skipped_special=3 |
| `40_scale_10000_item_tree_and_sqlite_wal` | PASS | 2609835 | items=10000, materialize=523.06 ms, sqlite_commit=1208.79 ms, sqlite_read=78.62 ms |
| `41_live_watch_daemon_poll_fallback_e2e` | PASS | 203552 | backend=poll_fallback, downloads=1, uploads=1, polls=1 |
| `42_stream_files_lru_eviction_and_pinning` | PASS | 184378 | evicted=["f_clean_old"], pinned=["f_pinned"], dirty=["f_dirty"], freed=400 |
| `43_stream_files_hydrate_md5_sha256_and_atomic_swap` | PASS | 158803 | h1_sha256_ok=true, h2_sha256_ok=true, corrupt_rejected=true, wal_ok=true |
| `44_stream_files_dirty_edit_protection_zero_loss` | PASS | 161457 | evicted=["f_clean"], dirty_survived=true, pinned_survived=true, db_flagged=true |
| `45_workspace_export_full_matrix` | PASS | 42615 | matrix_exports_verified=10 |
| `46_workspace_stale_export_resync_on_version_bump` | PASS | 98295 | r1_dl=2, r2_resync_dl=2, r3_noop=0 |
| `47_workspace_stub_roundtrip_and_convert_upload` | PASS | 86331 | stubs_ok=true, conversions=5/5, server_convert=5 |
| `48_http_range_download_crash_resume_part` | PASS | 458042 | crashed_ok=true, resumed_from=32768, range_206=1, sha256_ok=true |
| `49_http_range_download_version_change_restart` | PASS | 262391 | restarted_on_v2=true, resumed_from=0, bytes=49152, sha256_ok=true |
| `50_transfer_token_bucket_throttling_and_pool` | PASS | 108950 | bucket_ok=true, tasks=8, peak_concurrency=3/3, bytes=32768 |
| `51_http_rate_limit_403_429_503_deterministic_jitter` | PASS | 13142 | jitter_ok=true, d_a=330ms, retries=3, faults=3 |
| `52_oauth2_401_refresh_0600_storage` | PASS | 30943 | refreshes=1, 401s=1, mode_0600_ok=true, files=1 |
| `53_oauth2_zero_secret_leak_redaction` | PASS | 7742 | debug_clean=true, err_clean=true, sqlite_clean=true |
| `54_multi_account_and_shared_drive_isolation` | PASS | 130286 | accounts_isolated=true, alice_items=1, bob_items=1 |
| `55_stream_files_live_sync_and_cli_hydrate_evict` | PASS | 96254 | init_stubs=3, noop_uploads=0, evicted=["sf_0"], pinned=1 |
| `56_transfer_resumable_download_sha256_corruption_guard` | PASS | 79462 | sha256_rejected=true, clean_untouched=true, no_part_left=true |

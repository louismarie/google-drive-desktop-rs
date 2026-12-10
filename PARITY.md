# Parity Scoreboard — google-drive-desktop-rs

Upstream target: `Google Drive for Desktop`

**Recorded Corpus Score:** `102/102` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_duplicate_names_disambiguation` | PASS | 430 | names=["Report.pdf", "Report (f2).pdf"] |
| `02_trash_and_conflict` | PASS | 91 | actions=["restore_or_conflict:Spec.md"] |
| `03_triple_duplicates_and_extensionless` | PASS | 604 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `04_shared_drives_isolation` | PASS | 547 | entries=6, bijective=true, shortcuts=0, cycles=0 |
| `05_workspace_placeholders_stubs` | PASS | 2956 | entries=5, bijective=true, shortcuts=0, cycles=0 |
| `06_workspace_export_policy` | PASS | 481 | entries=4, bijective=true, shortcuts=0, cycles=0 |
| `07_shortcut_resolution` | PASS | 521 | entries=6, bijective=true, shortcuts=4, cycles=0 |
| `08_shortcut_cycle_breaking` | PASS | 406 | entries=5, bijective=true, shortcuts=5, cycles=0 |
| `09_remote_trash_vs_local_edit_v3` | PASS | 335 | actions=["conflict:f1:RemoteTrashedVsLocalEdit", "trash_local:f2"] |
| `10_edit_edit_conflict_preservation` | PASS | 206 | actions=["conflict:f1:EditEdit", "update_local:f1"] |
| `11_rename_and_move_by_file_id` | PASS | 737 | actions=["rename_remote:f_loc_ren", "move_local:f_rem_mov", "rename_local:f_rem_ren", "move_local:f_sd_mov"] |
| `12_changes_list_multipage_tokens` | PASS | 292 | pages=3, final_token=Some("15"), active=3 |
| `13_os_illegal_filename_escaping` | PASS | 394 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `14_resumable_upload_chunk_planner` | PASS | 56 | cases=3, total_chunks=6 |
| `15_parent_folder_cycle_recovery` | PASS | 294 | entries=3, bijective=true, shortcuts=0, cycles=1 |
| `16_multiclient_crash_recovery` | PASS | 2984 | converged=true, crashes_recovered=2, active=3, conflicts=2 |
| `17_scale_5000_item_tree` | PASS | 505116 | items=5000, bijective=true, materialize=231.54 ms |
| `18_sqlite_wal_persistence_and_tokens` | PASS | 183086 | wal=true, tokens=3, items=3, sessions=0, rollback_ok=true |
| `19_sqlite_resumable_session_crash_survival` | PASS | 158951 | wal=true, tokens=1, items=0, sessions=2, rollback_ok=true |
| `20_http_live_changes_multipage_and_shared_drives` | PASS | 12720 | pages=3, changes=5, new_token=6, filtered_ok=true |
| `21_http_resumable_upload_308_crash_recovery` | PASS | 962040 | crashed_ok=true, probes=1, 308s=3, md5_match=true |
| `22_http_rate_limit_403_429_5xx_backoff` | PASS | 9074 | retries=3, faults_served=3 |
| `23_http_download_streaming_md5_verification` | PASS | 35713 | clean_bytes=48, corrupt_rejected=true |
| `24_http_workspace_stub_vs_office_export` | PASS | 36673 | workspace_docs_verified=3 |
| `25_http_patch_rename_move_and_trash` | PASS | 3983 | renamed=PublishedSpec.md, trashed_ok=true, changes=2 |
| `26_live_two_client_duplicate_filenames_disk` | PASS | 412571 | 2 clients materialized Report.pdf + Report (f2).pdf cleanly |
| `27_live_two_client_remote_trash_vs_local_edit` | PASS | 420460 | remote trash vs local edit preserved on both disks |
| `28_live_two_client_shared_drives_and_shortcut_cycles` | PASS | 421064 | stub_ok=true, cycle_ok=true, sd_token=true |
| `29_watch_coalescer_debounce_and_atomic_saves` | PASS | 177 | batches=2, total_ops=2 |
| `30_live_watch_daemon_atomic_editor_save` | PASS | 474696 | backend=os_native, uploads=1, reason=graceful_signal |
| `31_live_watch_daemon_remote_poll_and_graceful_shutdown` | PASS | 285639 | backend=os_native, downloads=1, uploads=0, polls=1 |
| `32_shared_drive_roles_reader_commenter_readonly` | PASS | 584 | actions=["audit_readonly:f_del:trash", "download:f_del", "conflict:f_edit:ReadOnlyLocalEdit", "audit_readonly:f_edit:edit", "update_local:f_edit"] |
| `33_shared_drive_roles_writer_vs_file_organizer_vs_organizer` | PASS | 3927 | roles_verified=5 |
| `34_live_http_readonly_shared_drive_zero_403_loop` | PASS | 391519 | http_403s=1, retries=0, audits=3 |
| `35_http_expired_page_token_410_full_resync` | PASS | 385482 | status=410, scope=my_drive, resync=true, next_actions=0 |
| `36_http_invalid_page_token_400_shared_drive_resync` | PASS | 610746 | status=400, scope=sd_ops, resync=true, next_actions=0 |
| `37_security_malicious_api_path_traversal_confinement` | PASS | 231175 | malicious_files=8, all_confined=true |
| `38_security_multiparent_and_circular_folder_graph` | PASS | 655 | entries=7, bijective=true, shortcuts=0, cycles=2 |
| `39_security_local_symlink_escape_and_fifo_safety` | PASS | 208131 | uploads=1, skipped_special=3 |
| `40_scale_10000_item_tree_and_sqlite_wal` | PASS | 2437082 | items=10000, materialize=500.95 ms, sqlite_commit=1203.77 ms, sqlite_read=86.51 ms |
| `41_live_watch_daemon_poll_fallback_e2e` | PASS | 451142 | backend=poll_fallback, downloads=1, uploads=1, polls=1 |
| `42_stream_files_lru_eviction_and_pinning` | PASS | 381426 | evicted=["f_clean_old"], pinned=["f_pinned"], dirty=["f_dirty"], freed=400 |
| `43_stream_files_hydrate_md5_sha256_and_atomic_swap` | PASS | 322580 | h1_sha256_ok=true, h2_sha256_ok=true, corrupt_rejected=true, wal_ok=true |
| `44_stream_files_dirty_edit_protection_zero_loss` | PASS | 392905 | evicted=["f_clean"], dirty_survived=true, pinned_survived=true, db_flagged=true |
| `45_workspace_export_full_matrix` | PASS | 145631 | matrix_exports_verified=10 |
| `46_workspace_stale_export_resync_on_version_bump` | PASS | 309041 | r1_dl=2, r2_resync_dl=2, r3_noop=0 |
| `47_workspace_stub_roundtrip_and_convert_upload` | PASS | 159745 | stubs_ok=true, conversions=5/5, server_convert=5 |
| `48_http_range_download_crash_resume_part` | PASS | 362528 | crashed_ok=true, resumed_from=32768, range_206=1, sha256_ok=true |
| `49_http_range_download_version_change_restart` | PASS | 248125 | restarted_on_v2=true, resumed_from=0, bytes=49152, sha256_ok=true |
| `50_transfer_token_bucket_throttling_and_pool` | PASS | 91942 | bucket_ok=true, tasks=8, peak_concurrency=3/3, bytes=32768 |
| `51_http_rate_limit_403_429_503_deterministic_jitter` | PASS | 10739 | jitter_ok=true, d_a=330ms, retries=3, faults=3 |
| `52_oauth2_401_refresh_0600_storage` | PASS | 80802 | refreshes=1, 401s=1, mode_0600_ok=true, files=1 |
| `53_oauth2_zero_secret_leak_redaction` | PASS | 4051 | debug_clean=true, err_clean=true, sqlite_clean=true |
| `54_multi_account_and_shared_drive_isolation` | PASS | 535433 | accounts_isolated=true, alice_items=1, bob_items=1 |
| `55_stream_files_live_sync_and_cli_hydrate_evict` | PASS | 393238 | init_stubs=3, noop_uploads=0, evicted=["sf_0"], pinned=1 |
| `56_transfer_resumable_download_sha256_corruption_guard` | PASS | 242654 | sha256_rejected=true, clean_untouched=true, no_part_left=true |
| `57_live_three_client_chaos_convergence` | PASS | 4887015 | converged_3way=true, zero_loss=true, 410_resync=true, probes=1, files=6 |
| `58_conflict_resolver_keep_local` | PASS | 220941 | strategy=keep-local, before=1, after=0, uploaded=true, removed_copy=true |
| `59_conflict_resolver_keep_remote` | PASS | 314986 | strategy=keep-remote, before=1, after=0, uploaded=false, removed_copy=true |
| `60_conflict_resolver_keep_both` | PASS | 129928 | strategy=keep-both, before=1, after=0, uploaded=false, removed_copy=false |
| `61_conflict_resolver_trashed_vs_local_edit` | PASS | 241996 | strategy=keep-local, before=1, after=0, uploaded=true, removed_copy=true |
| `62_revisions_list_and_history_metadata` | PASS | 4100 | revisions=4, pages_served=2 |
| `63_revisions_point_in_time_restore_clean` | PASS | 320792 | restored=rev_1, bytes=16, backup=None, peer_synced=true |
| `64_revisions_restore_dirty_file_backup_zero_loss` | PASS | 405538 | restored=rev_1, bytes=32, backup=Some(".gdrive-local-copies/Proposal (pre-restore rev_1).md"), peer_synced=true |
| `65_revisions_keep_forever_flag` | PASS | 215821 | rev=rev_1, toggled_true=true, toggled_false=true |
| `66_quota_403_storage_quota_exceeded_pause_and_resume` | PASS | 211249 | paused_uploads=1, dl_while_paused=1, resumed=1, final_noop=true |
| `67_quota_403_team_drive_file_limit_isolation` | PASS | 216207 | sd_paused=true, my_drive_unaffected=true, resumed_uploads=1 |
| `68_quota_about_endpoint_and_status_json` | PASS | 109732 | active=2, shared_drives=1, quota_usage=4096, cached_bytes=6144 |
| `69_doctor_sqlite_integrity_and_orphan_part_recovery` | PASS | 91955 | sqlite=ok, found_parts=2, repaired_parts=2, healthy_after=true |
| `70_doctor_shortcut_cycles_and_duplicate_name_audit` | PASS | 153532 | bijective=true, dup_groups=1, sc_cycles=3, broken=1, parent_cycles=1 |
| `71_prometheus_metrics_exposition_and_http_endpoint` | PASS | 119912 | metrics_bytes=3227, active_files=3, healthz_ok=true |
| `72_scale_20000_item_tree_and_sqlite_wal` | PASS | 4956918 | items=20000, materialize=1212.01 ms, sqlite_commit=2148.02 ms, sqlite_read=183.18 ms |
| `73_pass5_enterprise_workflow_e2e` | PASS | 259774 | revs=4, restored_rev=rev_1, doctor_healthy=true, conflicts=0 |
| `74_vfs_lookup_getattr_readdir_disambiguation` | PASS | 1188 | entries=["Report (f2).pdf", "Report.pdf"], ino_f1=4, ino_f2=3 |
| `75_vfs_live_http_stream_hydration_and_cache_hit` | PASS | 13474 | hydrations=1, cas_hits=1, bytes=43 |
| `76_vfs_live_http_range_reads_partial_content` | PASS | 8233 | range_http_reads=3, server_206=2, mid=ABCDEFGHIJ |
| `77_vfs_create_write_truncate_flush_live_roundtrip` | PASS | 36358 | stable_ino=2, remote_id=srv_file_0001, bytes=17 |
| `78_vfs_rename_dedisambiguation_and_move_live` | PASS | 20041 | f2_renamed=Quarterly.pdf, f1_moved=Archive/Report_Old.pdf, bijective=true |
| `79_vfs_unlink_rmdir_enotempty_and_live_trash` | PASS | 21577 | rmdir_nonempty=Some(Enotempty), unlink_dir=Some(Eisdir), gc_reclaimed=1 |
| `80_vfs_readonly_shared_drive_eacces_enforcement` | PASS | 18340 | eacces_denials=8, server_403=0 |
| `81_vfs_shared_drive_writer_vs_file_organizer_rbac` | PASS | 36055 | writer_move=Some(Eacces), writer_unlink=Some(Eacces), server_403=0 |
| `82_vfs_workspace_stub_immutability_and_read` | PASS | 765 | stub_size=121, mode=0o444, write_err=Some(Eacces) |
| `83_vfs_open_handle_flags_append_and_truncate` | PASS | 8569 | after_append=12, after_trunc=5 |
| `84_vfs_two_client_live_http_roundtrip` | PASS | 66554 | a_final_len=26, stable_ino=true |
| `85_cas_deduplication_identical_blobs_md5_sha256` | PASS | 23150 | unique_blobs=1, refs=5, saved_bytes=16384 |
| `86_cas_cow_edit_isolation_shared_blob` | PASS | 17745 | cow_splits=1, orig_refs=1, new_refs=1 |
| `87_cas_gc_refcount_shared_pinned_and_dirty_safety` | PASS | 25526 | reclaimed=1, evicted=["f_clean_shared"], shared_retained=1, protected_pinned=["f_pinned_shared"], protected_dirty=["f_dirty"] |
| `88_cas_gc_lru_budget_eviction_and_restart_persistence` | PASS | 26939 | evicted=["f_old_1", "f_old_2"], final_bytes=1024, verified_after_reopen=2 |
| `89_vfs_cas_integrated_dedup_cow_and_gc` | PASS | 26470 | dedup_blobs=1, gc_evicted=["fb"], gc_dirty_protected=["fa"] |
| `90_comments_list_pagination_and_replies` | PASS | 20191 | active=2, with_deleted=3, after_create=3, api_calls=9 |
| `91_workspace_export_with_comments_markdown_and_json` | PASS | 14336 | md_comments=2, json_open_only=1 |
| `92_app_properties_and_properties_live_sync_and_delete` | PASS | 50829 | app_props=2, pub_props=1, obsolete_deleted=true |
| `93_app_properties_drive_v3_limits_validation` | PASS | 146 | ok_124=true, err_125=true, err_utf8=true, ok_30_30=true, err_31=true |
| `94_drive_labels_modify_and_sqlite_persistence` | PASS | 528826 | labels_modified=2, ro_rejected=true, removed_clean=true |
| `95_cross_drive_shortcut_file_capability_inheritance` | PASS | 43579 | ro_write=Some(Eacces), wr_flushed=true, target_preserved=true |
| `96_cross_drive_shortcut_folder_traversal_and_rbac` | PASS | 48682 | ro_create=Some(Eacces), org_created_drive=Some("sd_org") |
| `97_cross_drive_shortcut_multihop_cycle_and_dangling_safety` | PASS | 2413 | multihop_ok=true, cyc_errno=Some(Eloop), ghost_errno=Some(Enoent), trashed_errno=Some(Enoent) |
| `98_vfs_malicious_names_and_ancestor_move_guards` | PASS | 2052 | slash=Some(Einval), ancestor=Some(Einval), file_onto_dir=Some(Eisdir), cross_drive=Some(Eacces) |
| `99_vfs_scale_5000_item_projection_lookup_readdir` | PASS | 438224 | entries=5000, total_inodes=5004, sample_ino=4880 |
| `100_pass6_full_virtual_drive_desktop_e2e` | PASS | 82493 | dedup_blobs=1, comments=1, ro_err=Some(Eacces), ws_err=Some(Eacces), flushes=2 |
| `101_vfs_cas_persistence_and_integrity_corruption_guard` | PASS | 36811 | ok_before=true, caught_checksum_mismatch=true |
| `102_vfs_randomized_model_check_determinism` | PASS | 31875 | dedup_ok=true, model_match=true, src_gone=true |

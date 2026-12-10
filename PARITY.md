# Parity Scoreboard — google-drive-desktop-rs

Upstream target: `Google Drive for Desktop`

**Recorded Corpus Score:** `282/282` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_duplicate_names_disambiguation` | PASS | 132 | names=["Report.pdf", "Report (f2).pdf"] |
| `02_trash_and_conflict` | PASS | 181 | actions=["restore_or_conflict:Spec.md"] |
| `03_triple_duplicates_and_extensionless` | PASS | 255 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `04_shared_drives_isolation` | PASS | 124 | entries=6, bijective=true, shortcuts=0, cycles=0 |
| `05_workspace_placeholders_stubs` | PASS | 118 | entries=5, bijective=true, shortcuts=0, cycles=0 |
| `06_workspace_export_policy` | PASS | 87 | entries=4, bijective=true, shortcuts=0, cycles=0 |
| `07_shortcut_resolution` | PASS | 2898 | entries=6, bijective=true, shortcuts=4, cycles=0 |
| `08_shortcut_cycle_breaking` | PASS | 121 | entries=5, bijective=true, shortcuts=5, cycles=0 |
| `09_remote_trash_vs_local_edit_v3` | PASS | 79 | actions=["conflict:f1:RemoteTrashedVsLocalEdit", "trash_local:f2"] |
| `10_edit_edit_conflict_preservation` | PASS | 33 | actions=["conflict:f1:EditEdit", "update_local:f1"] |
| `11_rename_and_move_by_file_id` | PASS | 138 | actions=["rename_remote:f_loc_ren", "move_local:f_rem_mov", "rename_local:f_rem_ren", "move_local:f_sd_mov"] |
| `12_changes_list_multipage_tokens` | PASS | 70 | pages=3, final_token=Some("15"), active=3 |
| `13_os_illegal_filename_escaping` | PASS | 79 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `14_resumable_upload_chunk_planner` | PASS | 13 | cases=3, total_chunks=6 |
| `15_parent_folder_cycle_recovery` | PASS | 54 | entries=3, bijective=true, shortcuts=0, cycles=1 |
| `16_multiclient_crash_recovery` | PASS | 622 | converged=true, crashes_recovered=2, active=3, conflicts=2 |
| `17_scale_5000_item_tree` | PASS | 195431 | items=5000, bijective=true, materialize=75.88 ms |
| `18_sqlite_wal_persistence_and_tokens` | PASS | 80085 | wal=true, tokens=3, items=3, sessions=0, rollback_ok=true |
| `19_sqlite_resumable_session_crash_survival` | PASS | 65264 | wal=true, tokens=1, items=0, sessions=2, rollback_ok=true |
| `20_http_live_changes_multipage_and_shared_drives` | PASS | 8671 | pages=3, changes=5, new_token=6, filtered_ok=true |
| `21_http_resumable_upload_308_crash_recovery` | PASS | 188811 | crashed_ok=true, probes=1, 308s=3, md5_match=true |
| `22_http_rate_limit_403_429_5xx_backoff` | PASS | 6842 | retries=3, faults_served=3 |
| `23_http_download_streaming_md5_verification` | PASS | 23552 | clean_bytes=48, corrupt_rejected=true |
| `24_http_workspace_stub_vs_office_export` | PASS | 80299 | workspace_docs_verified=3 |
| `25_http_patch_rename_move_and_trash` | PASS | 5136 | renamed=PublishedSpec.md, trashed_ok=true, changes=2 |
| `26_live_two_client_duplicate_filenames_disk` | PASS | 220315 | 2 clients materialized Report.pdf + Report (f2).pdf cleanly |
| `27_live_two_client_remote_trash_vs_local_edit` | PASS | 249334 | remote trash vs local edit preserved on both disks |
| `28_live_two_client_shared_drives_and_shortcut_cycles` | PASS | 253963 | stub_ok=true, cycle_ok=true, sd_token=true |
| `29_watch_coalescer_debounce_and_atomic_saves` | PASS | 47 | batches=2, total_ops=2 |
| `30_live_watch_daemon_atomic_editor_save` | PASS | 385425 | backend=os_native, uploads=1, reason=graceful_signal |
| `31_live_watch_daemon_remote_poll_and_graceful_shutdown` | PASS | 216554 | backend=os_native, downloads=1, uploads=0, polls=1 |
| `32_shared_drive_roles_reader_commenter_readonly` | PASS | 105 | actions=["audit_readonly:f_del:trash", "download:f_del", "conflict:f_edit:ReadOnlyLocalEdit", "audit_readonly:f_edit:edit", "update_local:f_edit"] |
| `33_shared_drive_roles_writer_vs_file_organizer_vs_organizer` | PASS | 491 | roles_verified=5 |
| `34_live_http_readonly_shared_drive_zero_403_loop` | PASS | 99261 | http_403s=1, retries=0, audits=3 |
| `35_http_expired_page_token_410_full_resync` | PASS | 174545 | status=410, scope=my_drive, resync=true, next_actions=0 |
| `36_http_invalid_page_token_400_shared_drive_resync` | PASS | 140382 | status=400, scope=sd_ops, resync=true, next_actions=0 |
| `37_security_malicious_api_path_traversal_confinement` | PASS | 151799 | malicious_files=8, all_confined=true |
| `38_security_multiparent_and_circular_folder_graph` | PASS | 193 | entries=7, bijective=true, shortcuts=0, cycles=2 |
| `39_security_local_symlink_escape_and_fifo_safety` | PASS | 64646 | uploads=1, skipped_special=3 |
| `40_scale_10000_item_tree_and_sqlite_wal` | PASS | 1066700 | items=10000, materialize=153.57 ms, sqlite_commit=549.11 ms, sqlite_read=68.46 ms |
| `41_live_watch_daemon_poll_fallback_e2e` | PASS | 188752 | backend=poll_fallback, downloads=1, uploads=1, polls=1 |
| `42_stream_files_lru_eviction_and_pinning` | PASS | 273273 | evicted=["f_clean_old"], pinned=["f_pinned"], dirty=["f_dirty"], freed=400 |
| `43_stream_files_hydrate_md5_sha256_and_atomic_swap` | PASS | 143223 | h1_sha256_ok=true, h2_sha256_ok=true, corrupt_rejected=true, wal_ok=true |
| `44_stream_files_dirty_edit_protection_zero_loss` | PASS | 80228 | evicted=["f_clean"], dirty_survived=true, pinned_survived=true, db_flagged=true |
| `45_workspace_export_full_matrix` | PASS | 46515 | matrix_exports_verified=10 |
| `46_workspace_stale_export_resync_on_version_bump` | PASS | 181602 | r1_dl=2, r2_resync_dl=2, r3_noop=0 |
| `47_workspace_stub_roundtrip_and_convert_upload` | PASS | 93024 | stubs_ok=true, conversions=5/5, server_convert=5 |
| `48_http_range_download_crash_resume_part` | PASS | 188115 | crashed_ok=true, resumed_from=32768, range_206=1, sha256_ok=true |
| `49_http_range_download_version_change_restart` | PASS | 75201 | restarted_on_v2=true, resumed_from=0, bytes=49152, sha256_ok=true |
| `50_transfer_token_bucket_throttling_and_pool` | PASS | 26488 | bucket_ok=true, tasks=8, peak_concurrency=3/3, bytes=32768 |
| `51_http_rate_limit_403_429_503_deterministic_jitter` | PASS | 11190 | jitter_ok=true, d_a=330ms, retries=3, faults=3 |
| `52_oauth2_401_refresh_0600_storage` | PASS | 15140 | refreshes=1, 401s=1, mode_0600_ok=true, files=1 |
| `53_oauth2_zero_secret_leak_redaction` | PASS | 8350 | debug_clean=true, err_clean=true, sqlite_clean=true |
| `54_multi_account_and_shared_drive_isolation` | PASS | 173122 | accounts_isolated=true, alice_items=1, bob_items=1 |
| `55_stream_files_live_sync_and_cli_hydrate_evict` | PASS | 149485 | init_stubs=3, noop_uploads=0, evicted=["sf_0"], pinned=1 |
| `56_transfer_resumable_download_sha256_corruption_guard` | PASS | 64792 | sha256_rejected=true, clean_untouched=true, no_part_left=true |
| `57_live_three_client_chaos_convergence` | PASS | 713361 | converged_3way=true, zero_loss=true, 410_resync=true, probes=1, files=6 |
| `58_conflict_resolver_keep_local` | PASS | 128201 | strategy=keep-local, before=1, after=0, uploaded=true, removed_copy=true |
| `59_conflict_resolver_keep_remote` | PASS | 126129 | strategy=keep-remote, before=1, after=0, uploaded=false, removed_copy=true |
| `60_conflict_resolver_keep_both` | PASS | 809610 | strategy=keep-both, before=1, after=0, uploaded=false, removed_copy=false |
| `61_conflict_resolver_trashed_vs_local_edit` | PASS | 104579 | strategy=keep-local, before=1, after=0, uploaded=true, removed_copy=true |
| `62_revisions_list_and_history_metadata` | PASS | 1656 | revisions=4, pages_served=2 |
| `63_revisions_point_in_time_restore_clean` | PASS | 307515 | restored=rev_1, bytes=16, backup=None, peer_synced=true |
| `64_revisions_restore_dirty_file_backup_zero_loss` | PASS | 500117 | restored=rev_1, bytes=32, backup=Some(".gdrive-local-copies/Proposal (pre-restore rev_1).md"), peer_synced=true |
| `65_revisions_keep_forever_flag` | PASS | 343269 | rev=rev_1, toggled_true=true, toggled_false=true |
| `66_quota_403_storage_quota_exceeded_pause_and_resume` | PASS | 228177 | paused_uploads=1, dl_while_paused=1, resumed=1, final_noop=true |
| `67_quota_403_team_drive_file_limit_isolation` | PASS | 228038 | sd_paused=true, my_drive_unaffected=true, resumed_uploads=1 |
| `68_quota_about_endpoint_and_status_json` | PASS | 148435 | active=2, shared_drives=1, quota_usage=4096, cached_bytes=6144 |
| `69_doctor_sqlite_integrity_and_orphan_part_recovery` | PASS | 53522 | sqlite=ok, found_parts=2, repaired_parts=2, healthy_after=true |
| `70_doctor_shortcut_cycles_and_duplicate_name_audit` | PASS | 55176 | bijective=true, dup_groups=1, sc_cycles=3, broken=1, parent_cycles=1 |
| `71_prometheus_metrics_exposition_and_http_endpoint` | PASS | 73736 | metrics_bytes=3227, active_files=3, healthz_ok=true |
| `72_scale_20000_item_tree_and_sqlite_wal` | PASS | 2400961 | items=20000, materialize=367.12 ms, sqlite_commit=1159.68 ms, sqlite_read=228.48 ms |
| `73_pass5_enterprise_workflow_e2e` | PASS | 194192 | revs=4, restored_rev=rev_1, doctor_healthy=true, conflicts=0 |
| `74_vfs_lookup_getattr_readdir_disambiguation` | PASS | 527 | entries=["Report (f2).pdf", "Report.pdf"], ino_f1=4, ino_f2=3 |
| `75_vfs_live_http_stream_hydration_and_cache_hit` | PASS | 20630 | hydrations=1, cas_hits=1, bytes=43 |
| `76_vfs_live_http_range_reads_partial_content` | PASS | 9944 | range_http_reads=3, server_206=2, mid=ABCDEFGHIJ |
| `77_vfs_create_write_truncate_flush_live_roundtrip` | PASS | 61444 | stable_ino=2, remote_id=srv_file_0001, bytes=17 |
| `78_vfs_rename_dedisambiguation_and_move_live` | PASS | 6563 | f2_renamed=Quarterly.pdf, f1_moved=Archive/Report_Old.pdf, bijective=true |
| `79_vfs_unlink_rmdir_enotempty_and_live_trash` | PASS | 16199 | rmdir_nonempty=Some(Enotempty), unlink_dir=Some(Eisdir), gc_reclaimed=1 |
| `80_vfs_readonly_shared_drive_eacces_enforcement` | PASS | 18747 | eacces_denials=8, server_403=0 |
| `81_vfs_shared_drive_writer_vs_file_organizer_rbac` | PASS | 45743 | writer_move=Some(Eacces), writer_unlink=Some(Eacces), server_403=0 |
| `82_vfs_workspace_stub_immutability_and_read` | PASS | 455 | stub_size=121, mode=0o444, write_err=Some(Eacces) |
| `83_vfs_open_handle_flags_append_and_truncate` | PASS | 9906 | after_append=12, after_trunc=5 |
| `84_vfs_two_client_live_http_roundtrip` | PASS | 35821 | a_final_len=26, stable_ino=true |
| `85_cas_deduplication_identical_blobs_md5_sha256` | PASS | 5207 | unique_blobs=1, refs=5, saved_bytes=16384 |
| `86_cas_cow_edit_isolation_shared_blob` | PASS | 20764 | cow_splits=1, orig_refs=1, new_refs=1 |
| `87_cas_gc_refcount_shared_pinned_and_dirty_safety` | PASS | 39186 | reclaimed=1, evicted=["f_clean_shared"], shared_retained=1, protected_pinned=["f_pinned_shared"], protected_dirty=["f_dirty"] |
| `88_cas_gc_lru_budget_eviction_and_restart_persistence` | PASS | 71727 | evicted=["f_old_1", "f_old_2"], final_bytes=1024, verified_after_reopen=2 |
| `89_vfs_cas_integrated_dedup_cow_and_gc` | PASS | 51002 | dedup_blobs=1, gc_evicted=["fb"], gc_dirty_protected=["fa"] |
| `90_comments_list_pagination_and_replies` | PASS | 22686 | active=2, with_deleted=3, after_create=3, api_calls=9 |
| `91_workspace_export_with_comments_markdown_and_json` | PASS | 63550 | md_comments=2, json_open_only=1 |
| `92_app_properties_and_properties_live_sync_and_delete` | PASS | 88451 | app_props=2, pub_props=1, obsolete_deleted=true |
| `93_app_properties_drive_v3_limits_validation` | PASS | 57 | ok_124=true, err_125=true, err_utf8=true, ok_30_30=true, err_31=true |
| `94_drive_labels_modify_and_sqlite_persistence` | PASS | 52987 | labels_modified=2, ro_rejected=true, removed_clean=true |
| `95_cross_drive_shortcut_file_capability_inheritance` | PASS | 13050 | ro_write=Some(Eacces), wr_flushed=true, target_preserved=true |
| `96_cross_drive_shortcut_folder_traversal_and_rbac` | PASS | 12097 | ro_create=Some(Eacces), org_created_drive=Some("sd_org") |
| `97_cross_drive_shortcut_multihop_cycle_and_dangling_safety` | PASS | 513 | multihop_ok=true, cyc_errno=Some(Eloop), ghost_errno=Some(Enoent), trashed_errno=Some(Enoent) |
| `98_vfs_malicious_names_and_ancestor_move_guards` | PASS | 360 | slash=Some(Einval), ancestor=Some(Einval), file_onto_dir=Some(Eisdir), cross_drive=Some(Eacces) |
| `99_vfs_scale_5000_item_projection_lookup_readdir` | PASS | 176975 | entries=5000, total_inodes=5004, sample_ino=4880 |
| `100_pass6_full_virtual_drive_desktop_e2e` | PASS | 34831 | dedup_blobs=1, comments=1, ro_err=Some(Eacces), ws_err=Some(Eacces), flushes=2 |
| `101_vfs_cas_persistence_and_integrity_corruption_guard` | PASS | 21424 | ok_before=true, caught_checksum_mismatch=true |
| `102_vfs_randomized_model_check_determinism` | PASS | 16101 | dedup_ok=true, model_match=true, src_gone=true |
| `103_query_basic_equality_and_boolean_algebra` | PASS | 5846 | r1=["f1", "f2"], r2=["f1", "f4"], r3=["f3"], r4=["f4"] |
| `104_query_contains_and_fulltext_search` | PASS | 4470 | pct=["f2"], under=["f2"], body=["f1"], fallback=["f5"] |
| `105_query_in_parents_and_multiparent` | PASS | 6364 | eng=["f1", "f4"], fin=["f1", "f2", "f5"], both=["f1"], fin_only=["f2", "f5"] |
| `106_query_owners_starred_and_shared_with_me` | PASS | 4069 | alice=["f1", "f4", "f_api"], starred_shared=["f4", "f_api"], shorthand=["f2"] |
| `107_query_modified_time_range_comparisons` | PASS | 4008 | after=["f1", "f2", "f4"], before=["f3"], window=["f1", "f2"] |
| `108_query_app_properties_and_properties_has` | PASS | 4399 | prod=["f1", "f4"], rev=["f1"], pub=["f1"], neg=["f4"] |
| `109_query_complex_nested_compound_expression` | PASS | 3895 | sql=["f1", "f2", "f4"], ast=["f1", "f2", "f4"] |
| `110_query_sql_injection_and_malformed_rejection` | PASS | 3864 | all_rejected=true, items_intact=7 |
| `111_mass_delete_breaker_trips_on_local_deletes` | PASS | 255662 | tripped=true, remote_active=10/10, audit=true |
| `112_mass_delete_breaker_trips_on_remote_deletes` | PASS | 140969 | tripped=true, local_intact=8/8 |
| `113_mass_delete_breaker_allows_under_threshold` | PASS | 164391 | remote_trashed=2/10, executed=2 |
| `114_mass_delete_breaker_explicit_override` | PASS | 160018 | first_tripped=true, remote_trashed=4, override_audit=true |
| `115_trash_list_and_restore_clean` | PASS | 140525 | trashed=["f_rec"], restored=RecoverMe.txt, bytes=26 |
| `116_trash_restore_duplicate_name_disambiguation` | PASS | 126098 | restored_path=Finance/Report (f_old).pdf, disambiguated=true, active_preserved=true |
| `117_share_permissions_list_grant_user_group_domain_anyone` | PASS | 109318 | perms_count=5, server_calls=5 |
| `118_share_permissions_revoke_and_owner_protection` | PASS | 73309 | before=2, after=1, owner_403=true, missing_404=true |
| `119_share_permissions_readonly_acl_enforcement` | PASS | 71728 | ro_403=true, validation_guards_ok=true |
| `120_scrub_detects_bitrot_and_truncation` | PASS | 62078 | scanned=4, ok=1, findings={"f_flip": Sha256Mismatch, "f_miss": MissingOnDisk, "f_trunc": Truncated} |
| `121_scrub_auto_rehydrate_and_pin_preservation` | PASS | 131206 | rehydrated=["f_cache", "f_pin"], post_healthy=true, pin_preserved=true |
| `122_scrub_protects_dirty_edits_and_cas_corruption` | PASS | 158634 | dirty_skipped=1, cas_corrupt=1, dirty_intact=true, queued=["f_clean"] |
| `123_cli_search_trash_share_scrub_end_to_end` | PASS | 152866 | found=1, perms=1, scrub_rehydrated=1, breaker_tripped=true, restored=f_tmp |
| `124_query_sqlite_vs_ast_differential_equivalence` | PASS | 8758 | verified 26 queries 100% SQLite == AST oracle |
| `125_scale_50000_item_tree_sqlite_and_q_search` | PASS | 5304461 | entries=50000, bijective=true, mat=900.8ms, q_parent=99(2111us), q_appProp=99(1120us) |
| `126_pass7_enterprise_governance_e2e` | PASS | 376351 | q_prod=2, share=1->0, scrub_repaired=true, breaker_tripped=true, restored=Shared Drives/Enterprise/Legal/Contract_2 (f_ent_2).pdf |
| `127_fastcdc_config_validation_and_bounds` | PASS | 1180 | rejected 4 invalid configs; 32 chunks strictly within [4096..=65536] |
| `128_fastcdc_determinism_and_exact_reconstruction` | PASS | 64933 | 4 varied payloads reconstructed byte-for-byte with exact MD5 + SHA-256 |
| `129_fastcdc_shift_invariance_10mib_insert_4kib` | PASS | 1419338 | 10 MiB + 4 KiB insert: 130/131 chunks reused (99.23% chunks, 98.93% bytes, only 111766 new bytes written) |
| `130_fastcdc_shift_invariance_10mib_modify_and_delete_4kib` | PASS | 583705 | 10 MiB 4 KiB modify reuse=99.24%, 4 KiB delete reuse=99.24% |
| `131_fastcdc_prepend_shift_resynchronization` | PASS | 129619 | 4 KiB prepend at byte 0 of 4 MiB file: 97.14% chunk reuse (96.94% bytes) |
| `132_fastcdc_cas_stream_store_dedup_and_gc` | PASS | 27117 | saved=250352 B before GC; GC freed 11792 B (1 chunks) while preserving v2 (28 chunks) |
| `133_fastcdc_streaming_reader_equivalence` | PASS | 61950 | streaming reader (1337 B buffer) matched in-memory FastCDC across all 103 chunks |
| `134_fastcdc_chunk_bitrot_detection_and_isolation` | PASS | 11092 | 1-bit chunk flip caught with ChecksumMismatch while isolating healthy files |
| `135_fastcdc_cow_delta_edit_and_cross_file_dedup` | PASS | 39432 | cross-file dedup=91.86% across distinct headers/footers with strict COW isolation |
| `136_fastcdc_index_persistence_reload_roundtrip` | PASS | 25951 | reopened cdc-index.json cleanly: 15 unique chunks, 122049 B saved |
| `137_unicode_nfc_nfd_canonical_normalization_matrix` | PASS | 84 | verified 11 Unicode NFC/NFD pairs across Latin, Vietnamese CCC, Hangul, Kana, Cyrillic, Greek |
| `138_unicode_nfc_nfd_sibling_disambiguation` | PASS | 114 | disambiguated NFC/NFD siblings: "café.txt" & "café (f_a_nfd).txt" |
| `139_unicode_nfc_nfd_combined_case_insensitive_macos_windows` | PASS | 80 | all 3 case+NFC/NFD variants unique on macOS/Windows/Linux: ["CAFÉ.PDF", "Café (f1).pdf", "café (f2).pdf"] |
| `140_unicode_nfc_nfd_folder_and_descendant_isolation` | PASS | 56 | isolated NFC/NFD folder descendants: "Résumés/alice.pdf" vs "Résumés (dir_nfd)/alice.pdf" |
| `141_unicode_nfc_nfd_rename_pingpong_prevention_macos_linux` | PASS | 59 | NFC <-> NFD baseline/local/remote yielded 0 actions in both directions (zero ping-pong) |
| `142_unicode_nfc_nfd_concurrent_equivalent_rename_convergence` | PASS | 31 | concurrent NFC vs NFD rename to canonically equivalent name converged with 0 conflicts |
| `143_unicode_nfc_nfd_genuine_rename_still_propagates` | PASS | 28 | genuine Unicode rename propagated cleanly via RenameRemote |
| `144_unicode_nfc_nfd_two_client_live_disk_no_pingpong` | PASS | 338811 | 2-client live HTTP/SQLite sync with simulated macOS NFD disk entry: 0 actions, 0 duplicates, 0 ping-pong |
| `145_unicode_nfc_nfd_shared_drive_root_collision_guard` | PASS | 85 | disambiguated NFC/NFD Shared Drive roots: "Shared Drives/Équipe (sd_nfd)/plan.md" & "Shared Drives/Équipe/plan.md" |
| `146_multi_account_toml_parse_and_roundtrip` | PASS | 105 | parsed accounts.toml (Workspace + Personal) and verified exact round-trip |
| `147_multi_account_rejects_overlapping_roots_dbs_and_tokens` | PASS | 48 | rejected nested local_root, shared db_path, shared token_path, duplicate ID, and traversal ID |
| `148_multi_account_concurrent_sync_all_workspace_and_personal` | PASS | 338188 | 3 accounts (2 Workspace + 1 Personal) synced cleanly with peak_concurrency=2/2 |
| `149_multi_account_strict_token_and_db_isolation_guard` | PASS | 82876 | blocked both cross-wired OAuth2 token store and cross-wired SQLite WAL DB |
| `150_multi_account_oauth_refresh_isolated_0600_tokens` | PASS | 140821 | Account A 401-refreshed & persisted rotated 0600 token while Account B stayed isolated |
| `151_multi_account_fault_isolation_partial_failure` | PASS | 307473 | fault on acct-2-bad contained cleanly; acct-1 & acct-3 synced 100% |
| `152_multi_account_unified_status_all_json` | PASS | 196581 | unified status --all --json: 3 accounts, 3 active files, 1 Shared Drives |
| `153_multi_account_cli_sync_all_and_status_all_e2e` | PASS | 195395 | accounts.toml disk round-trip -> sync_all -> unified status_all verified end-to-end |
| `154_multi_account_zero_secret_leak_audit` | PASS | 226002 | verified ZERO leakage of access_token, refresh_token, and client_secret across Debug, JSON reports, and SQLite DBs |
| `155_scale_100000_item_tree_sqlite_and_q_search` | PASS | 10384011 | 100,000 items bijective (1920.2 ms), SQLite WAL commit (7181.4 ms), 2 indexed q= queries (2.32 ms total) |
| `156_pass8_enterprise_full_stack_e2e` | PASS | 1410963 | Pass 8 E2E OK: 2 isolated accounts, NFC/NFD + Hangul 0 ping-pong, FastCDC 10 MiB dedup=99.30%, status_all=3 files |
| `157_merge_json_disjoint_keys_clean` | PASS | 123 | clean commutative JSON merge (local_edits=3, remote_edits=5) |
| `158_merge_json_same_leaf_conflict_report` | PASS | 21 | detected 3 deterministic JSON conflicts |
| `159_merge_json_arrays_id_keyed_and_indexed` | PASS | 51 | ID-keyed object arrays and equal-length indexed arrays merged cleanly |
| `160_merge_json_convergent_edits_and_malformed_fallback` | PASS | 21 | convergent edits clean; malformed JSON & binary safely return Unsupported |
| `161_merge_csv_primary_key_disjoint_rows_and_cells` | PASS | 67 | merged CSV (103 bytes) matches exact expected table |
| `162_merge_csv_rfc4180_quoting_and_crlf_preservation` | PASS | 42 | preserved CRLF, embedded newlines, commas, and doubled quotes per RFC 4180 |
| `163_merge_csv_cell_conflict_edit_delete_and_dup_pk` | PASS | 35 | detected cell divergence, row edit-vs-delete, and duplicate PK conflicts |
| `164_merge_markdown_lcs_non_overlapping_hunks` | PASS | 20 | non-overlapping Markdown hunks merged cleanly (139 bytes) |
| `165_merge_markdown_overlapping_inline_markers_vs_conflict_copy` | PASS | 21 | verified both InlineMarkers and ConflictCopy policies on overlapping Markdown hunks |
| `166_merge_live_sync_json_csv_md_auto_converge_zero_conflict_copy` | PASS | 580834 | auto_merged=3, conflicts_preserved=0, both clients converged byte-for-byte |
| `167_merge_live_sync_true_conflict_falls_back_to_conflict_copy` | PASS | 179944 | true same-leaf JSON conflict fell back safely to conflict copy (conflict (conflict copy f_json).json) |
| `168_migrate_mirror_to_stream_cas_integrity_verified` | PASS | 175990 | verified=3, cas_blobs=2, deduped=1, freed=10240B |
| `169_migrate_mirror_to_stream_pin_subtrees_preserved` | PASS | 199307 | pinned=2 subtree files offline; dehydrated=1 unpinned files |
| `170_migrate_mirror_to_stream_evict_lru_budget_enforcement` | PASS | 242618 | LRU budget enforced: evicted=["f_mid", "f_old"], pinned=["f_pin"] |
| `171_migrate_mirror_to_stream_dirty_and_corrupt_refusal` | PASS | 176068 | preserved dirty edit and refused dehydration of bit-rotted file without deleting local bytes |
| `172_migrate_stream_to_mirror_cas_and_http_hydration` | PASS | 196292 | Stream->Mirror hydrated 1 from CAS + 1 from Drive v3 HTTP |
| `173_migrate_mirror_to_stream_mid_crash_recovery` | PASS | 104239 | recovered cleanly from mid Mirror->Stream crash via WAL migration journal |
| `174_migrate_stream_to_mirror_mid_crash_recovery` | PASS | 202612 | recovered cleanly from mid Stream->Mirror crash with 100% byte fidelity |
| `175_migrate_roundtrip_mirror_stream_mirror_byte_exact` | PASS | 161201 | Mirror -> Stream (pinned+dehydrated) -> Mirror round-trip verified 100% SHA-256/MD5 exact |
| `176_migrate_mode_workflow_status_and_json_e2e` | PASS | 143316 | verified live Mirror <-> Stream workflow, JSON report round-trip, and status telemetry |
| `177_migrate_mode_idempotent_noop_and_audit_trail` | PASS | 92970 | second migrate-mode was clean idempotent no-op (3 audit events) |
| `178_gdriveignore_wildcards_star_globstar_question_classes` | PASS | 246 | verified *, ?, [...], [!...], and leading/middle/trailing ** |
| `179_gdriveignore_negation_precedence_and_dir_only` | PASS | 69 | verified !negation last-rule-wins precedence and dir-only trailing `/` pruning |
| `180_gdriveignore_anchored_paths_comments_and_escapes` | PASS | 85 | verified anchored `/path`, `a/b`, `#` comments, `\#`/`\!`, and escaped trailing spaces |
| `181_gdriveignore_max_size_policy_units_and_enforcement` | PASS | 9 | verified all size units and exact > max-size threshold enforcement |
| `182_gdriveignore_nested_subdirectory_scoping` | PASS | 638 | verified root + nested subdirectory .gdriveignore scoping and child override |
| `183_gdriveignore_sync_planner_and_live_scan_integration` | PASS | 88359 | planner & live sync uploaded only allowed files (ignored=3) |
| `184_gdriveignore_existing_tracked_file_never_remote_trashed` | PASS | 86800 | adding an already-synced file to .gdriveignore never trashed remote or uploaded edits |
| `185_gdriveignore_adversarial_glob_linear_time_safety` | PASS | 29 | adversarial glob & 24x globstar completed in 0 ms (zero ReDoS) |
| `186_pass9_full_stack_collaboration_and_migration_e2e` | PASS | 293892 | full Pass 9 E2E passed: .gdriveignore + 3-way JSON/CSV/MD auto-merge + crash-safe Mirror<->Stream migration |
| `187_crypt_rfc8439_chacha20_poly1305_and_kdf_vectors` | PASS | 5524 | RFC 8439 ChaCha20/Poly1305/AEAD + RFC 4231 HMAC + RFC 5869 HKDF + RFC 6070 PBKDF2 bit-exact |
| `188_crypt_deterministic_filename_base32_and_hex_roundtrip` | PASS | 4777 | Base32 & Hex deterministic SIV filenames and nested paths verified |
| `189_crypt_filename_tamper_wrong_key_and_truncation_rejected` | PASS | 6654 | all 56 single-char tampers, wrong key, and truncations rejected |
| `190_crypt_chunked_streaming_fixed_roundtrip_and_empty_file` | PASS | 4702 | streaming O(1)-RAM fixed-chunk round-trip verified across 0B..10KB |
| `191_crypt_fastcdc_chunked_authenticated_encryption_roundtrip` | PASS | 10828 | FastCDC authenticated stream round-trip (53 chunks, 64 KiB) |
| `192_crypt_fastcdc_keyed_convergent_zero_knowledge_dedup` | PASS | 28707 | keyed-convergent FastCDC reuse=98.0% (100/102 encrypted chunks) |
| `193_crypt_single_bit_flip_header_ciphertext_and_tag_rejected` | PASS | 2458 | all 36 single-bit tampers across 4 chunks rejected |
| `194_crypt_truncation_reordering_trailing_and_wrong_passphrase` | PASS | 4605 | wrong passphrase, truncations, forged final flag, chunk swap, and trailing bytes rejected |
| `195_crypt_vault_init_verify_cli_and_no_secret_in_manifest` | PASS | 16697 | vault_init/vault_verify verified manifest secrecy, passphrase, and tamper catch |
| `196_crypt_folder_overlay_designated_subfolders_and_isolation` | PASS | 3860 | multi-vault EncryptedFolderOverlay isolated designated folders with zero plaintext leak |
| `197_crypt_live_http_drive_zero_knowledge_roundtrip` | PASS | 76463 | live HTTP Drive stored opaque gdv1_oykf4ji437kma5ak2hetxlv6aegpces672ae7ldhb4ftkjhcmcrhp2ykzikvkpfwmacw3jrp6e (137 B); Client B decrypted exact 64 B; Client C rejected |
| `198_crypt_debug_redaction_and_high_iteration_kdf_hardening` | PASS | 236339 | Debug key redaction verified and 100,000-iteration PBKDF2-HMAC-SHA256 unlocked cleanly |
| `199_acl_workspace_roles_five_tier_capability_matrix` | PASS | 11 | all 5 Workspace Shared Drive roles & Drive v3 aliases match exact capability matrix |
| `200_acl_viewer_local_edit_and_delete_permission_denied_readonly` | PASS | 22946 | viewer edit & delete emitted PermissionDeniedReadOnly; draft saved at .gdrive-local-copies/Shared Drives/Corp ReadOnly/Handbook (conflict copy f_handbook).md |
| `201_acl_commenter_create_edit_rename_delete_blocked_zero_loop` | PASS | 68 | commenter blocked 3 mutations deterministically |
| `202_acl_contributor_allows_edit_blocks_trash_delete_and_move` | PASS | 10 | contributor allows edit/rename/create and blocks trash/delete/move |
| `203_acl_content_manager_allows_move_trash_blocks_permanent_delete` | PASS | 6 | contentManager allows move/trash and blocks permanentDelete/cross-drive move |
| `204_acl_organizer_full_capabilities_and_cross_drive_move` | PASS | 73 | organizer permitted all ops while still guarding read-only destination Shared Drive |
| `205_acl_restricted_subfolder_inheritance_and_cycle_safety` | PASS | 9 | restricted subfolder inheritance narrowed child to read-only; cyclic parents terminated safely |
| `206_acl_live_http_viewer_commenter_zero_403_loop_and_remote_integrity` | PASS | 199659 | 5 sync cycles: HTTP 403s=0, denied_actions=2, draft preserved & remote untouched |
| `207_acl_live_http_dynamic_403_downgrade_suppression_across_restarts` | PASS | 132541 | dynamic downgrade + restart: total HTTP 403s=0 (zero retry loop), remote intact |
| `208_acl_dynamic_role_upgrade_clears_suppression_automatically` | PASS | 20 | role upgrade automatically cleared persisted 403 suppression |
| `209_throttle_daytime_vs_offpeak_schedule_windows_and_weekends` | PASS | 11 | workday_peak, offpeak_night, and weekend_offpeak rate windows matched deterministically |
| `210_throttle_midnight_wraparound_and_utc_offset_windows` | PASS | 5 | midnight wrap-around window and UTC-5 timezone offset resolved accurately |
| `211_throttle_burst_replenishment_and_window_transition_capping` | PASS | 5 | burst replenishment and off-peak->peak ceiling clamp verified deterministically |
| `212_throttle_persistent_pause_resume_across_sqlite_and_json_restart` | PASS | 72794 | directional & global pause/resume persisted cleanly across SQLite WAL & JSON restarts |
| `213_throttle_timed_auto_resume_deadline_after_restart` | PASS | 52098 | timed pause stayed paused before deadline and auto-resumed cleanly after restart |
| `214_metrics_required_prometheus_series_and_cas_dedup_ratio` | PASS | 21945 | validated 19 Prometheus samples; CAS ratio=0.750000, CDC ratio=0.5000 |
| `215_metrics_prometheus_http_scrape_healthz_and_live_refresh` | PASS | 4962 | live HTTP /metrics refresh + /healthz verified (17 valid samples) |
| `216_metrics_live_sync_telemetry_persistence_in_sqlite_wal` | PASS | 173948 | SQLite WAL telemetry persisted: uploaded=117B, conflicts_resolved=1, acl_denied=1, samples=42 |
| `217_metrics_prometheus_label_escaping_and_malformed_rejection` | PASS | 56 | Prometheus label escaping valid and NaN/Inf/duplicate-TYPE/bad-name rejected |
| `218_pass10_full_stack_crypt_acl_throttle_metrics_e2e` | PASS | 176879 | Pass 10 full-stack E2E passed: zero-knowledge vault + Shared Drive ACL + throttler + Prometheus /metrics |
| `219_lan_sync_hmac_challenge_response_mutual_auth_handshake` | PASS | 20725 | mutual HMAC-SHA256 handshake ok (manifests=1, auth_ok=1, psk redacted) |
| `220_lan_sync_wrong_psk_and_unauthenticated_peer_rejected` | PASS | 38847 | rejected wrong_psk=true, wrong_ws=true, unauth_bypass=true, rogue_srv=true, bytes_served=0 |
| `221_lan_sync_full_file_pull_zero_drive_api_bytes` | PASS | 141027 | full LAN pull reconstructed 196608 bytes (21 chunks) with 0 Drive API bytes (100% WAN offload) |
| `222_lan_sync_partial_delta_have_want_only_missing_chunks` | PASS | 100282 | delta HAVE/WANT reused 27/28 chunks (95.9% local bytes), pulled only 1 chunks (10776 LAN bytes), 0 WAN bytes |
| `223_lan_sync_corrupt_chunk_sha256_rejected_over_tcp` | PASS | 17702 | corrupt wire chunk 0ca82781012c... rejected with ChecksumMismatch; zero corrupt bytes written to CAS |
| `224_lan_sync_duplicate_chunks_in_manifest_deduplicated_on_wire` | PASS | 66407 | manifest spans=16 deduplicated to 4 unique wire chunks (65536 LAN bytes vs 262144 reconstructed bytes) |
| `225_lan_sync_empty_file_and_single_tiny_chunk_roundtrip` | PASS | 52553 | 0-byte empty file and 17-byte tiny file reconstructed cleanly over LAN TCP |
| `226_lan_sync_malicious_digest_path_traversal_blocked` | PASS | 60451 | path-traversal digests, uppercase/short hashes, and oversized wire frames strictly blocked |
| `227_lan_sync_concurrent_multi_peer_pulls_isolated_cas` | PASS | 105441 | 4 concurrent isolated LAN peer pulls verified (auth_ok=4, chunks_served=21) |
| `228_lan_sync_partial_peer_availability_hybrid_wan_fallback` | PASS | 104953 | hybrid LAN+WAN: pulled 5 chunks over LAN (54.2% offload), fetched only 6 missing chunks (60066 bytes) via Drive HTTP Range |
| `229_lan_sync_large_multimegabyte_fastcdc_streaming_pull` | PASS | 292521 | 2 MiB FastCDC LAN pull (24 chunks) verified in 176 ms with 0 WAN bytes |
| `230_lan_sync_cross_file_chunk_reuse_zero_retransfer` | PASS | 120012 | cross-file reuse: File B reused 17/18 chunks locally and pulled only 1 delta chunk(s) over LAN |
| `231_lan_sync_manifest_discovery_and_missing_file_error` | PASS | 37450 | deterministic manifest discovery (all + filtered) and NotFound for missing file_id verified |
| `232_lan_sync_replay_nonce_isolation_and_frame_validation` | PASS | 16620 | stale HMAC replay rejected by fresh server challenge nonce & unknown wire frames rejected |
| `233_lan_sync_persisted_cas_reopen_after_lan_pull` | PASS | 66307 | CAS reopen verified 81920 bytes; subsequent pull achieved 100% local HAVE (0 LAN bytes) |
| `234_lan_sync_with_live_http_drive_zero_wan_download_e2e` | PASS | 227247 | Peer B reconstructed Drive file over LAN with 0 Drive API bytes & valid lan_peer_pull audit entry |
| `235_audit_log_hash_chain_genesis_and_all_ten_actions` | PASS | 1222 | all 10 security actions chained from genesis (seq 1..=10, head=4188d0a6da19...) |
| `236_audit_log_tampered_payload_field_detected` | PASS | 608231 | all 8 single-column SQLite payload tamper attacks detected by verify-chain |
| `237_audit_log_deleted_first_middle_and_renumbered_rows_detected` | PASS | 234757 | deleted row 1, deleted middle row, and delete+renumber cover-up all caught by verify-chain |
| `238_audit_log_reordered_and_swapped_rows_detected` | PASS | 736 | row reordering caught (direct swap: 6 violations, renumbered swap: 5 violations) |
| `239_audit_log_sqlite_append_only_triggers_block_update_delete` | PASS | 83020 | SQLite BEFORE UPDATE and BEFORE DELETE append-only triggers actively abort mutations |
| `240_audit_log_tail_truncation_caught_by_chain_anchor` | PASS | 56426 | tail truncation (seq 6 -> 4) detected immediately via external AuditChainAnchor |
| `241_audit_log_filter_since_until_action_actor_and_path_prefix` | PASS | 903 | since/until ISO-8601 + multi-action + actor + path-prefix + limit queries verified |
| `242_audit_log_export_json_jsonl_and_csv_roundtrip` | PASS | 664 | JSON, JSONL, and RFC 4180 CSV exports round-trip cleanly with commas, quotes, newlines, and UTF-8 |
| `243_audit_log_csv_formula_injection_neutralized` | PASS | 3201 | all 9 OWASP CWE-1236 CSV formula-injection payloads neutralized safely |
| `244_audit_log_secret_redaction_and_chain_integrity` | PASS | 643 | OAuth Bearer/refresh/client_secret patterns redacted before hashing with 100% valid chain |
| `245_audit_log_iso8601_utc_leap_year_and_epoch_parsing` | PASS | 12 | pure-Rust UTC ISO-8601 leap-year, fractional, offset, and invalid-date checks verified |
| `246_audit_log_persistence_across_sqlite_wal_reopen_and_empty_chain` | PASS | 66662 | empty genesis state + continuous chain across 3 SQLite WAL close/reopen cycles verified |
| `247_audit_log_live_sync_records_upload_download_trash_merge_conflict_acl` | PASS | 187222 | live HTTP sync recorded 13 chained entries covering 7 sync audit actions; verify_chain=valid |
| `248_audit_log_vault_encrypt_and_lan_peer_pull_chain_integration` | PASS | 136302 | unified hash chain links vault_encrypt -> lan_peer_pull with zero-knowledge ciphertext round-trip |
| `249_audit_log_large_chain_5000_entries_append_and_verify` | PASS | 357331 | 5,000-entry chain appended in 140 ms, verified in 32 ms; seq #2500 1-char tamper caught |
| `250_pass11_full_stack_lan_sync_and_compliance_audit_e2e` | PASS | 470912 | Pass 11 capstone E2E verified: LAN pull 100% WAN offload (0 Drive bytes), rogue rejected, Peer A (6 entries) & Peer B chains valid, CSV formula-safe, tamper detected |
| `251_chaos5_baseline_five_device_heterogeneous_convergence` | PASS | 14415 | 5-device baseline converged in 3 rounds (active=7, bijective=5/5, audit_chains=5/5) |
| `252_chaos5_macos_nfd_linux_nfc_zero_rename_pingpong` | PASS | 29881 | macOS NFD <-> Linux NFC converged with 0 ping-pong actions (unicode_collisions_disambiguated=2, bijective=5/5) |
| `253_chaos5_windows_ntfs_case_insensitive_and_reserved_names` | PASS | 10952 | Windows NTFS case-insensitive + reserved names (CON/AUX/:?) bijective across all 5 OSes (win_paths=7) |
| `254_chaos5_concurrent_json_csv_markdown_semantic_auto_merge` | PASS | 10844 | 4-way offline JSON+CSV+Markdown concurrent edits cleanly auto-merged (9 semantic merges, 0 .conflict copies) |
| `255_chaos5_overlapping_semantic_conflict_fallback_zero_loss` | PASS | 15490 | 4 overlapping JSON/CSV/MD/binary conflicts fell back to 4 deterministic conflict copies with zero data loss |
| `256_chaos5_stream_pinned_hydration_lru_eviction_and_dirty_safety` | PASS | 8920 | Stream pinned hydrated=true, dirty protected across offline LRU=true, post-sync clean eviction=true (dehydrations=1) |
| `257_chaos5_readonly_shared_drive_viewer_zero_403_loop_and_preservation` | PASS | 8493 | readonly_viewer blocked 6 mutations (0 unauthorized server commits, 2 drafts preserved, 0 retry loops) |
| `258_chaos5_intermittent_offline_partitions_and_midsync_drops` | PASS | 12696 | recovered 5 offline/mid-sync network drops cleanly with 0 duplicates and 100% convergence |
| `259_chaos5_folder_moves_and_concurrent_cycle_breaking` | PASS | 13241 | concurrent folder cycle (dir_a <-> dir_b) broken deterministically on all 5 devices (bijective=5/5, children intact) |
| `260_chaos5_delete_vs_offline_edit_and_folder_delete_orphan_safety` | PASS | 11347 | delete-vs-edit preserved conflict copy (1) & deleted-folder child safely lifted as bijective orphan |
| `261_chaos5_seeded_fuzz_schedule_seed_42_full_chaos` | PASS | 88538 | seed=42 (120 ops) converged in 3r: merges=8, conflicts=2, acl_denials=10, drops=7, commits=32 |
| `262_chaos5_seeded_fuzz_schedule_seed_1337_heavy_partitions` | PASS | 60903 | seed=1337 (140 ops) converged in 3r: merges=4, conflicts=4, acl_denials=13, drops=5, commits=32 |
| `263_chaos5_seeded_fuzz_schedule_seed_9001_unicode_and_acl_storm` | PASS | 93325 | seed=9001 bit-for-bit deterministic across runs (acl_denials=13, commits=31, active=19) |
| `264_chaos5_linearizability_commit_order_and_monotonic_versions` | PASS | 60776 | linearizability verified across 27 server commits (contiguous=true, monotonic_versions=true, unauthorized=0) |
| `265_chaos5_five_device_compliance_audit_chain_integrity_and_tamper` | PASS | 62779 | 5/5 device compliance audit chains valid (130 total entries, 5 distinct actions), 1-byte tamper caught |
| `266_chaos5_mixed_workspace_roles_contributor_vs_viewer_vs_organizer` | PASS | 12240 | Contributor allowed edit=true, blocked move=true & trash=true (acl_denials=2) |
| `267_forensics_recursive_folder_sizes_nested_and_shared_drives` | PASS | 4288 | recursive+direct folder sizes exact across nested My Drive & parent_id-only Shared Drive (folders=6) |
| `268_forensics_top_n_largest_files_deterministic_tie_breaking` | PASS | 8816 | top-2 equal-size tie-breaking deterministic: ["f_a", "f_m"] (trashed excluded) |
| `269_forensics_exact_md5_duplicate_clusters_and_reclaimable_bytes` | PASS | 3694 | 2 exact MD5 clusters (4-way + 2-way), reclaimable=32500 bytes, keeper=fv_1 (0-byte ignored) |
| `270_forensics_sha256_only_and_mixed_md5_sha256_duplicates` | PASS | 7116 | SHA-256-only & mixed MD5+SHA256 clustered (6144 bytes reclaimable); MD5-collision with differing SHA-256 blocked |
| `271_forensics_fastcdc_near_duplicate_chunk_overlap_clusters` | PASS | 24543 | FastCDC near-dup cluster: jaccard=89.83%, containment=94.88%, delta=194317 bytes |
| `272_forensics_fastcdc_overlap_threshold_and_multi_file_chain` | PASS | 30280 | 3-file FastCDC chain grouped at 40% threshold (delta=299083 bytes) and filtered out at 98% |
| `273_forensics_stale_untouched_files_cutoff_and_activity_timestamps` | PASS | 4428 | stale>=90d flagged 2/4 files (6000 bytes); recently-accessed old-mtime file excluded |
| `274_forensics_orphaned_conflict_copies_classification` | PASS | 4843 | classified all 4 orphan conflict reasons cleanly; active unresolved conflict excluded (count=4) |
| `275_forensics_reclaim_plan_deduplicated_accounting_zero_double_count` | PASS | 7558 | triple-tagged file counted once: total_reclaimable=60000 (safe_auto=50000, tags=["exact_duplicate", "orphan_conflict", "stale"]) |
| `276_forensics_json_and_formula_safe_csv_cleanup_export` | PASS | 4016 | JSON round-trip exact & CSV reclaim plan neutralized =/+/ @ formulas (3 rows safe) |
| `277_forensics_path_prefix_scoping_and_trashed_exclusion` | PASS | 3803 | path_prefix="Shared Drives/TeamEng" isolated 2 files (10000 bytes, TeamEng2 & trashed excluded) |
| `278_forensics_empty_db_and_zero_byte_workspace_stubs` | PASS | 3737 | empty DB, empty folder, and 0-byte Google Workspace stubs handled cleanly with 0 false positives |
| `279_forensics_scale_100000_item_sqlite_sub100ms_scan` | PASS | 6352277 | 100,000-item SQLite forensics scan in 207.47 ms (dups=500 clusters/50000000 B, stale=10000, conflicts=100, budget=500 ms) |
| `280_forensics_cli_du_json_csv_reclaim_plan_e2e` | PASS | 133100 | du forensics JSON + formula-safe CSV + terminal text outputs verified E2E |
| `281_pass12_chaos_to_sqlite_forensics_and_audit_bridge_e2e` | PASS | 24528 | 5-device chaos exported 5 rows -> forensics found 1 exact dup cluster (40 B) + 1 conflict copy |
| `282_pass12_full_stack_enterprise_chaos_and_forensics_e2e` | PASS | 443105 | Pass 12 capstone E2E verified: 5-OS chaos converged (5 merges, 5 acl_denials, 5/5 audit chains), forensics exact_dups=1, near_dups=1, reclaimable=295327 B, CSV formula-safe |

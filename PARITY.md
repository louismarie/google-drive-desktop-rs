# Parity Scoreboard — google-drive-desktop-rs

Upstream target: `Google Drive for Desktop`

**Recorded Corpus Score:** `186/186` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_duplicate_names_disambiguation` | PASS | 83 | names=["Report.pdf", "Report (f2).pdf"] |
| `02_trash_and_conflict` | PASS | 21 | actions=["restore_or_conflict:Spec.md"] |
| `03_triple_duplicates_and_extensionless` | PASS | 186 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `04_shared_drives_isolation` | PASS | 89 | entries=6, bijective=true, shortcuts=0, cycles=0 |
| `05_workspace_placeholders_stubs` | PASS | 81 | entries=5, bijective=true, shortcuts=0, cycles=0 |
| `06_workspace_export_policy` | PASS | 70 | entries=4, bijective=true, shortcuts=0, cycles=0 |
| `07_shortcut_resolution` | PASS | 115 | entries=6, bijective=true, shortcuts=4, cycles=0 |
| `08_shortcut_cycle_breaking` | PASS | 78 | entries=5, bijective=true, shortcuts=5, cycles=0 |
| `09_remote_trash_vs_local_edit_v3` | PASS | 42 | actions=["conflict:f1:RemoteTrashedVsLocalEdit", "trash_local:f2"] |
| `10_edit_edit_conflict_preservation` | PASS | 28 | actions=["conflict:f1:EditEdit", "update_local:f1"] |
| `11_rename_and_move_by_file_id` | PASS | 124 | actions=["rename_remote:f_loc_ren", "move_local:f_rem_mov", "rename_local:f_rem_ren", "move_local:f_sd_mov"] |
| `12_changes_list_multipage_tokens` | PASS | 45 | pages=3, final_token=Some("15"), active=3 |
| `13_os_illegal_filename_escaping` | PASS | 69 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `14_resumable_upload_chunk_planner` | PASS | 10 | cases=3, total_chunks=6 |
| `15_parent_folder_cycle_recovery` | PASS | 51 | entries=3, bijective=true, shortcuts=0, cycles=1 |
| `16_multiclient_crash_recovery` | PASS | 517 | converged=true, crashes_recovered=2, active=3, conflicts=2 |
| `17_scale_5000_item_tree` | PASS | 107609 | items=5000, bijective=true, materialize=49.72 ms |
| `18_sqlite_wal_persistence_and_tokens` | PASS | 65050 | wal=true, tokens=3, items=3, sessions=0, rollback_ok=true |
| `19_sqlite_resumable_session_crash_survival` | PASS | 71483 | wal=true, tokens=1, items=0, sessions=2, rollback_ok=true |
| `20_http_live_changes_multipage_and_shared_drives` | PASS | 3586 | pages=3, changes=5, new_token=6, filtered_ok=true |
| `21_http_resumable_upload_308_crash_recovery` | PASS | 92795 | crashed_ok=true, probes=1, 308s=3, md5_match=true |
| `22_http_rate_limit_403_429_5xx_backoff` | PASS | 6746 | retries=3, faults_served=3 |
| `23_http_download_streaming_md5_verification` | PASS | 12068 | clean_bytes=48, corrupt_rejected=true |
| `24_http_workspace_stub_vs_office_export` | PASS | 238646 | workspace_docs_verified=3 |
| `25_http_patch_rename_move_and_trash` | PASS | 1463 | renamed=PublishedSpec.md, trashed_ok=true, changes=2 |
| `26_live_two_client_duplicate_filenames_disk` | PASS | 464274 | 2 clients materialized Report.pdf + Report (f2).pdf cleanly |
| `27_live_two_client_remote_trash_vs_local_edit` | PASS | 160511 | remote trash vs local edit preserved on both disks |
| `28_live_two_client_shared_drives_and_shortcut_cycles` | PASS | 80389 | stub_ok=true, cycle_ok=true, sd_token=true |
| `29_watch_coalescer_debounce_and_atomic_saves` | PASS | 30 | batches=2, total_ops=2 |
| `30_live_watch_daemon_atomic_editor_save` | PASS | 317714 | backend=os_native, uploads=1, reason=graceful_signal |
| `31_live_watch_daemon_remote_poll_and_graceful_shutdown` | PASS | 228216 | backend=os_native, downloads=1, uploads=0, polls=1 |
| `32_shared_drive_roles_reader_commenter_readonly` | PASS | 78 | actions=["audit_readonly:f_del:trash", "download:f_del", "conflict:f_edit:ReadOnlyLocalEdit", "audit_readonly:f_edit:edit", "update_local:f_edit"] |
| `33_shared_drive_roles_writer_vs_file_organizer_vs_organizer` | PASS | 428 | roles_verified=5 |
| `34_live_http_readonly_shared_drive_zero_403_loop` | PASS | 156004 | http_403s=1, retries=0, audits=3 |
| `35_http_expired_page_token_410_full_resync` | PASS | 57674 | status=410, scope=my_drive, resync=true, next_actions=0 |
| `36_http_invalid_page_token_400_shared_drive_resync` | PASS | 74664 | status=400, scope=sd_ops, resync=true, next_actions=0 |
| `37_security_malicious_api_path_traversal_confinement` | PASS | 167525 | malicious_files=8, all_confined=true |
| `38_security_multiparent_and_circular_folder_graph` | PASS | 141 | entries=7, bijective=true, shortcuts=0, cycles=2 |
| `39_security_local_symlink_escape_and_fifo_safety` | PASS | 84881 | uploads=1, skipped_special=3 |
| `40_scale_10000_item_tree_and_sqlite_wal` | PASS | 700900 | items=10000, materialize=122.67 ms, sqlite_commit=336.73 ms, sqlite_read=40.30 ms |
| `41_live_watch_daemon_poll_fallback_e2e` | PASS | 173231 | backend=poll_fallback, downloads=1, uploads=1, polls=1 |
| `42_stream_files_lru_eviction_and_pinning` | PASS | 182901 | evicted=["f_clean_old"], pinned=["f_pinned"], dirty=["f_dirty"], freed=400 |
| `43_stream_files_hydrate_md5_sha256_and_atomic_swap` | PASS | 141294 | h1_sha256_ok=true, h2_sha256_ok=true, corrupt_rejected=true, wal_ok=true |
| `44_stream_files_dirty_edit_protection_zero_loss` | PASS | 43726 | evicted=["f_clean"], dirty_survived=true, pinned_survived=true, db_flagged=true |
| `45_workspace_export_full_matrix` | PASS | 34567 | matrix_exports_verified=10 |
| `46_workspace_stale_export_resync_on_version_bump` | PASS | 133054 | r1_dl=2, r2_resync_dl=2, r3_noop=0 |
| `47_workspace_stub_roundtrip_and_convert_upload` | PASS | 83147 | stubs_ok=true, conversions=5/5, server_convert=5 |
| `48_http_range_download_crash_resume_part` | PASS | 138181 | crashed_ok=true, resumed_from=32768, range_206=1, sha256_ok=true |
| `49_http_range_download_version_change_restart` | PASS | 77771 | restarted_on_v2=true, resumed_from=0, bytes=49152, sha256_ok=true |
| `50_transfer_token_bucket_throttling_and_pool` | PASS | 20607 | bucket_ok=true, tasks=8, peak_concurrency=3/3, bytes=32768 |
| `51_http_rate_limit_403_429_503_deterministic_jitter` | PASS | 6500 | jitter_ok=true, d_a=330ms, retries=3, faults=3 |
| `52_oauth2_401_refresh_0600_storage` | PASS | 13222 | refreshes=1, 401s=1, mode_0600_ok=true, files=1 |
| `53_oauth2_zero_secret_leak_redaction` | PASS | 2540 | debug_clean=true, err_clean=true, sqlite_clean=true |
| `54_multi_account_and_shared_drive_isolation` | PASS | 163469 | accounts_isolated=true, alice_items=1, bob_items=1 |
| `55_stream_files_live_sync_and_cli_hydrate_evict` | PASS | 154338 | init_stubs=3, noop_uploads=0, evicted=["sf_0"], pinned=1 |
| `56_transfer_resumable_download_sha256_corruption_guard` | PASS | 77881 | sha256_rejected=true, clean_untouched=true, no_part_left=true |
| `57_live_three_client_chaos_convergence` | PASS | 500675 | converged_3way=true, zero_loss=true, 410_resync=true, probes=1, files=6 |
| `58_conflict_resolver_keep_local` | PASS | 111168 | strategy=keep-local, before=1, after=0, uploaded=true, removed_copy=true |
| `59_conflict_resolver_keep_remote` | PASS | 66982 | strategy=keep-remote, before=1, after=0, uploaded=false, removed_copy=true |
| `60_conflict_resolver_keep_both` | PASS | 61021 | strategy=keep-both, before=1, after=0, uploaded=false, removed_copy=false |
| `61_conflict_resolver_trashed_vs_local_edit` | PASS | 155421 | strategy=keep-local, before=1, after=0, uploaded=true, removed_copy=true |
| `62_revisions_list_and_history_metadata` | PASS | 793 | revisions=4, pages_served=2 |
| `63_revisions_point_in_time_restore_clean` | PASS | 221994 | restored=rev_1, bytes=16, backup=None, peer_synced=true |
| `64_revisions_restore_dirty_file_backup_zero_loss` | PASS | 187929 | restored=rev_1, bytes=32, backup=Some(".gdrive-local-copies/Proposal (pre-restore rev_1).md"), peer_synced=true |
| `65_revisions_keep_forever_flag` | PASS | 52348 | rev=rev_1, toggled_true=true, toggled_false=true |
| `66_quota_403_storage_quota_exceeded_pause_and_resume` | PASS | 122039 | paused_uploads=1, dl_while_paused=1, resumed=1, final_noop=true |
| `67_quota_403_team_drive_file_limit_isolation` | PASS | 105224 | sd_paused=true, my_drive_unaffected=true, resumed_uploads=1 |
| `68_quota_about_endpoint_and_status_json` | PASS | 126585 | active=2, shared_drives=1, quota_usage=4096, cached_bytes=6144 |
| `69_doctor_sqlite_integrity_and_orphan_part_recovery` | PASS | 103972 | sqlite=ok, found_parts=2, repaired_parts=2, healthy_after=true |
| `70_doctor_shortcut_cycles_and_duplicate_name_audit` | PASS | 36383 | bijective=true, dup_groups=1, sc_cycles=3, broken=1, parent_cycles=1 |
| `71_prometheus_metrics_exposition_and_http_endpoint` | PASS | 26385 | metrics_bytes=3227, active_files=3, healthz_ok=true |
| `72_scale_20000_item_tree_and_sqlite_wal` | PASS | 1426340 | items=20000, materialize=170.77 ms, sqlite_commit=811.52 ms, sqlite_read=85.13 ms |
| `73_pass5_enterprise_workflow_e2e` | PASS | 92062 | revs=4, restored_rev=rev_1, doctor_healthy=true, conflicts=0 |
| `74_vfs_lookup_getattr_readdir_disambiguation` | PASS | 310 | entries=["Report (f2).pdf", "Report.pdf"], ino_f1=4, ino_f2=3 |
| `75_vfs_live_http_stream_hydration_and_cache_hit` | PASS | 3285 | hydrations=1, cas_hits=1, bytes=43 |
| `76_vfs_live_http_range_reads_partial_content` | PASS | 1885 | range_http_reads=3, server_206=2, mid=ABCDEFGHIJ |
| `77_vfs_create_write_truncate_flush_live_roundtrip` | PASS | 11140 | stable_ino=2, remote_id=srv_file_0001, bytes=17 |
| `78_vfs_rename_dedisambiguation_and_move_live` | PASS | 1753 | f2_renamed=Quarterly.pdf, f1_moved=Archive/Report_Old.pdf, bijective=true |
| `79_vfs_unlink_rmdir_enotempty_and_live_trash` | PASS | 5833 | rmdir_nonempty=Some(Enotempty), unlink_dir=Some(Eisdir), gc_reclaimed=1 |
| `80_vfs_readonly_shared_drive_eacces_enforcement` | PASS | 5289 | eacces_denials=8, server_403=0 |
| `81_vfs_shared_drive_writer_vs_file_organizer_rbac` | PASS | 15040 | writer_move=Some(Eacces), writer_unlink=Some(Eacces), server_403=0 |
| `82_vfs_workspace_stub_immutability_and_read` | PASS | 204 | stub_size=121, mode=0o444, write_err=Some(Eacces) |
| `83_vfs_open_handle_flags_append_and_truncate` | PASS | 14134 | after_append=12, after_trunc=5 |
| `84_vfs_two_client_live_http_roundtrip` | PASS | 41087 | a_final_len=26, stable_ino=true |
| `85_cas_deduplication_identical_blobs_md5_sha256` | PASS | 7883 | unique_blobs=1, refs=5, saved_bytes=16384 |
| `86_cas_cow_edit_isolation_shared_blob` | PASS | 14791 | cow_splits=1, orig_refs=1, new_refs=1 |
| `87_cas_gc_refcount_shared_pinned_and_dirty_safety` | PASS | 41784 | reclaimed=1, evicted=["f_clean_shared"], shared_retained=1, protected_pinned=["f_pinned_shared"], protected_dirty=["f_dirty"] |
| `88_cas_gc_lru_budget_eviction_and_restart_persistence` | PASS | 39445 | evicted=["f_old_1", "f_old_2"], final_bytes=1024, verified_after_reopen=2 |
| `89_vfs_cas_integrated_dedup_cow_and_gc` | PASS | 24492 | dedup_blobs=1, gc_evicted=["fb"], gc_dirty_protected=["fa"] |
| `90_comments_list_pagination_and_replies` | PASS | 3486 | active=2, with_deleted=3, after_create=3, api_calls=9 |
| `91_workspace_export_with_comments_markdown_and_json` | PASS | 30205 | md_comments=2, json_open_only=1 |
| `92_app_properties_and_properties_live_sync_and_delete` | PASS | 69655 | app_props=2, pub_props=1, obsolete_deleted=true |
| `93_app_properties_drive_v3_limits_validation` | PASS | 39 | ok_124=true, err_125=true, err_utf8=true, ok_30_30=true, err_31=true |
| `94_drive_labels_modify_and_sqlite_persistence` | PASS | 61897 | labels_modified=2, ro_rejected=true, removed_clean=true |
| `95_cross_drive_shortcut_file_capability_inheritance` | PASS | 22700 | ro_write=Some(Eacces), wr_flushed=true, target_preserved=true |
| `96_cross_drive_shortcut_folder_traversal_and_rbac` | PASS | 5807 | ro_create=Some(Eacces), org_created_drive=Some("sd_org") |
| `97_cross_drive_shortcut_multihop_cycle_and_dangling_safety` | PASS | 310 | multihop_ok=true, cyc_errno=Some(Eloop), ghost_errno=Some(Enoent), trashed_errno=Some(Enoent) |
| `98_vfs_malicious_names_and_ancestor_move_guards` | PASS | 232 | slash=Some(Einval), ancestor=Some(Einval), file_onto_dir=Some(Eisdir), cross_drive=Some(Eacces) |
| `99_vfs_scale_5000_item_projection_lookup_readdir` | PASS | 81083 | entries=5000, total_inodes=5004, sample_ino=4880 |
| `100_pass6_full_virtual_drive_desktop_e2e` | PASS | 29349 | dedup_blobs=1, comments=1, ro_err=Some(Eacces), ws_err=Some(Eacces), flushes=2 |
| `101_vfs_cas_persistence_and_integrity_corruption_guard` | PASS | 7527 | ok_before=true, caught_checksum_mismatch=true |
| `102_vfs_randomized_model_check_determinism` | PASS | 9015 | dedup_ok=true, model_match=true, src_gone=true |
| `103_query_basic_equality_and_boolean_algebra` | PASS | 3191 | r1=["f1", "f2"], r2=["f1", "f4"], r3=["f3"], r4=["f4"] |
| `104_query_contains_and_fulltext_search` | PASS | 3143 | pct=["f2"], under=["f2"], body=["f1"], fallback=["f5"] |
| `105_query_in_parents_and_multiparent` | PASS | 3167 | eng=["f1", "f4"], fin=["f1", "f2", "f5"], both=["f1"], fin_only=["f2", "f5"] |
| `106_query_owners_starred_and_shared_with_me` | PASS | 2965 | alice=["f1", "f4", "f_api"], starred_shared=["f4", "f_api"], shorthand=["f2"] |
| `107_query_modified_time_range_comparisons` | PASS | 2745 | after=["f1", "f2", "f4"], before=["f3"], window=["f1", "f2"] |
| `108_query_app_properties_and_properties_has` | PASS | 3248 | prod=["f1", "f4"], rev=["f1"], pub=["f1"], neg=["f4"] |
| `109_query_complex_nested_compound_expression` | PASS | 2749 | sql=["f1", "f2", "f4"], ast=["f1", "f2", "f4"] |
| `110_query_sql_injection_and_malformed_rejection` | PASS | 2774 | all_rejected=true, items_intact=7 |
| `111_mass_delete_breaker_trips_on_local_deletes` | PASS | 114549 | tripped=true, remote_active=10/10, audit=true |
| `112_mass_delete_breaker_trips_on_remote_deletes` | PASS | 135117 | tripped=true, local_intact=8/8 |
| `113_mass_delete_breaker_allows_under_threshold` | PASS | 159632 | remote_trashed=2/10, executed=2 |
| `114_mass_delete_breaker_explicit_override` | PASS | 60270 | first_tripped=true, remote_trashed=4, override_audit=true |
| `115_trash_list_and_restore_clean` | PASS | 48173 | trashed=["f_rec"], restored=RecoverMe.txt, bytes=26 |
| `116_trash_restore_duplicate_name_disambiguation` | PASS | 83872 | restored_path=Finance/Report (f_old).pdf, disambiguated=true, active_preserved=true |
| `117_share_permissions_list_grant_user_group_domain_anyone` | PASS | 63375 | perms_count=5, server_calls=5 |
| `118_share_permissions_revoke_and_owner_protection` | PASS | 76518 | before=2, after=1, owner_403=true, missing_404=true |
| `119_share_permissions_readonly_acl_enforcement` | PASS | 74549 | ro_403=true, validation_guards_ok=true |
| `120_scrub_detects_bitrot_and_truncation` | PASS | 137452 | scanned=4, ok=1, findings={"f_flip": Sha256Mismatch, "f_miss": MissingOnDisk, "f_trunc": Truncated} |
| `121_scrub_auto_rehydrate_and_pin_preservation` | PASS | 50724 | rehydrated=["f_cache", "f_pin"], post_healthy=true, pin_preserved=true |
| `122_scrub_protects_dirty_edits_and_cas_corruption` | PASS | 36119 | dirty_skipped=1, cas_corrupt=1, dirty_intact=true, queued=["f_clean"] |
| `123_cli_search_trash_share_scrub_end_to_end` | PASS | 121167 | found=1, perms=1, scrub_rehydrated=1, breaker_tripped=true, restored=f_tmp |
| `124_query_sqlite_vs_ast_differential_equivalence` | PASS | 4968 | verified 26 queries 100% SQLite == AST oracle |
| `125_scale_50000_item_tree_sqlite_and_q_search` | PASS | 2846487 | entries=50000, bijective=true, mat=502.1ms, q_parent=99(1648us), q_appProp=99(1158us) |
| `126_pass7_enterprise_governance_e2e` | PASS | 152020 | q_prod=2, share=1->0, scrub_repaired=true, breaker_tripped=true, restored=Shared Drives/Enterprise/Legal/Contract_2 (f_ent_2).pdf |
| `127_fastcdc_config_validation_and_bounds` | PASS | 1123 | rejected 4 invalid configs; 32 chunks strictly within [4096..=65536] |
| `128_fastcdc_determinism_and_exact_reconstruction` | PASS | 187526 | 4 varied payloads reconstructed byte-for-byte with exact MD5 + SHA-256 |
| `129_fastcdc_shift_invariance_10mib_insert_4kib` | PASS | 2672067 | 10 MiB + 4 KiB insert: 130/131 chunks reused (99.23% chunks, 98.93% bytes, only 111766 new bytes written) |
| `130_fastcdc_shift_invariance_10mib_modify_and_delete_4kib` | PASS | 265397 | 10 MiB 4 KiB modify reuse=99.24%, 4 KiB delete reuse=99.24% |
| `131_fastcdc_prepend_shift_resynchronization` | PASS | 69942 | 4 KiB prepend at byte 0 of 4 MiB file: 97.14% chunk reuse (96.94% bytes) |
| `132_fastcdc_cas_stream_store_dedup_and_gc` | PASS | 136982 | saved=250352 B before GC; GC freed 11792 B (1 chunks) while preserving v2 (28 chunks) |
| `133_fastcdc_streaming_reader_equivalence` | PASS | 56250 | streaming reader (1337 B buffer) matched in-memory FastCDC across all 103 chunks |
| `134_fastcdc_chunk_bitrot_detection_and_isolation` | PASS | 180703 | 1-bit chunk flip caught with ChecksumMismatch while isolating healthy files |
| `135_fastcdc_cow_delta_edit_and_cross_file_dedup` | PASS | 175758 | cross-file dedup=91.86% across distinct headers/footers with strict COW isolation |
| `136_fastcdc_index_persistence_reload_roundtrip` | PASS | 159198 | reopened cdc-index.json cleanly: 15 unique chunks, 122049 B saved |
| `137_unicode_nfc_nfd_canonical_normalization_matrix` | PASS | 73 | verified 11 Unicode NFC/NFD pairs across Latin, Vietnamese CCC, Hangul, Kana, Cyrillic, Greek |
| `138_unicode_nfc_nfd_sibling_disambiguation` | PASS | 53 | disambiguated NFC/NFD siblings: "café.txt" & "café (f_a_nfd).txt" |
| `139_unicode_nfc_nfd_combined_case_insensitive_macos_windows` | PASS | 52 | all 3 case+NFC/NFD variants unique on macOS/Windows/Linux: ["CAFÉ.PDF", "Café (f1).pdf", "café (f2).pdf"] |
| `140_unicode_nfc_nfd_folder_and_descendant_isolation` | PASS | 50 | isolated NFC/NFD folder descendants: "Résumés/alice.pdf" vs "Résumés (dir_nfd)/alice.pdf" |
| `141_unicode_nfc_nfd_rename_pingpong_prevention_macos_linux` | PASS | 52 | NFC <-> NFD baseline/local/remote yielded 0 actions in both directions (zero ping-pong) |
| `142_unicode_nfc_nfd_concurrent_equivalent_rename_convergence` | PASS | 28 | concurrent NFC vs NFD rename to canonically equivalent name converged with 0 conflicts |
| `143_unicode_nfc_nfd_genuine_rename_still_propagates` | PASS | 23 | genuine Unicode rename propagated cleanly via RenameRemote |
| `144_unicode_nfc_nfd_two_client_live_disk_no_pingpong` | PASS | 144172 | 2-client live HTTP/SQLite sync with simulated macOS NFD disk entry: 0 actions, 0 duplicates, 0 ping-pong |
| `145_unicode_nfc_nfd_shared_drive_root_collision_guard` | PASS | 67 | disambiguated NFC/NFD Shared Drive roots: "Shared Drives/Équipe (sd_nfd)/plan.md" & "Shared Drives/Équipe/plan.md" |
| `146_multi_account_toml_parse_and_roundtrip` | PASS | 80 | parsed accounts.toml (Workspace + Personal) and verified exact round-trip |
| `147_multi_account_rejects_overlapping_roots_dbs_and_tokens` | PASS | 27 | rejected nested local_root, shared db_path, shared token_path, duplicate ID, and traversal ID |
| `148_multi_account_concurrent_sync_all_workspace_and_personal` | PASS | 190664 | 3 accounts (2 Workspace + 1 Personal) synced cleanly with peak_concurrency=2/2 |
| `149_multi_account_strict_token_and_db_isolation_guard` | PASS | 35285 | blocked both cross-wired OAuth2 token store and cross-wired SQLite WAL DB |
| `150_multi_account_oauth_refresh_isolated_0600_tokens` | PASS | 203200 | Account A 401-refreshed & persisted rotated 0600 token while Account B stayed isolated |
| `151_multi_account_fault_isolation_partial_failure` | PASS | 193651 | fault on acct-2-bad contained cleanly; acct-1 & acct-3 synced 100% |
| `152_multi_account_unified_status_all_json` | PASS | 129864 | unified status --all --json: 3 accounts, 3 active files, 1 Shared Drives |
| `153_multi_account_cli_sync_all_and_status_all_e2e` | PASS | 182798 | accounts.toml disk round-trip -> sync_all -> unified status_all verified end-to-end |
| `154_multi_account_zero_secret_leak_audit` | PASS | 178700 | verified ZERO leakage of access_token, refresh_token, and client_secret across Debug, JSON reports, and SQLite DBs |
| `155_scale_100000_item_tree_sqlite_and_q_search` | PASS | 5863070 | 100,000 items bijective (941.7 ms), SQLite WAL commit (4224.1 ms), 2 indexed q= queries (2.06 ms total) |
| `156_pass8_enterprise_full_stack_e2e` | PASS | 2346913 | Pass 8 E2E OK: 2 isolated accounts, NFC/NFD + Hangul 0 ping-pong, FastCDC 10 MiB dedup=99.30%, status_all=3 files |
| `157_merge_json_disjoint_keys_clean` | PASS | 101 | clean commutative JSON merge (local_edits=3, remote_edits=5) |
| `158_merge_json_same_leaf_conflict_report` | PASS | 17 | detected 3 deterministic JSON conflicts |
| `159_merge_json_arrays_id_keyed_and_indexed` | PASS | 49 | ID-keyed object arrays and equal-length indexed arrays merged cleanly |
| `160_merge_json_convergent_edits_and_malformed_fallback` | PASS | 15 | convergent edits clean; malformed JSON & binary safely return Unsupported |
| `161_merge_csv_primary_key_disjoint_rows_and_cells` | PASS | 59 | merged CSV (103 bytes) matches exact expected table |
| `162_merge_csv_rfc4180_quoting_and_crlf_preservation` | PASS | 30 | preserved CRLF, embedded newlines, commas, and doubled quotes per RFC 4180 |
| `163_merge_csv_cell_conflict_edit_delete_and_dup_pk` | PASS | 74 | detected cell divergence, row edit-vs-delete, and duplicate PK conflicts |
| `164_merge_markdown_lcs_non_overlapping_hunks` | PASS | 30 | non-overlapping Markdown hunks merged cleanly (139 bytes) |
| `165_merge_markdown_overlapping_inline_markers_vs_conflict_copy` | PASS | 19 | verified both InlineMarkers and ConflictCopy policies on overlapping Markdown hunks |
| `166_merge_live_sync_json_csv_md_auto_converge_zero_conflict_copy` | PASS | 284357 | auto_merged=3, conflicts_preserved=0, both clients converged byte-for-byte |
| `167_merge_live_sync_true_conflict_falls_back_to_conflict_copy` | PASS | 91568 | true same-leaf JSON conflict fell back safely to conflict copy (conflict (conflict copy f_json).json) |
| `168_migrate_mirror_to_stream_cas_integrity_verified` | PASS | 184615 | verified=3, cas_blobs=2, deduped=1, freed=10240B |
| `169_migrate_mirror_to_stream_pin_subtrees_preserved` | PASS | 164286 | pinned=2 subtree files offline; dehydrated=1 unpinned files |
| `170_migrate_mirror_to_stream_evict_lru_budget_enforcement` | PASS | 126457 | LRU budget enforced: evicted=["f_mid", "f_old"], pinned=["f_pin"] |
| `171_migrate_mirror_to_stream_dirty_and_corrupt_refusal` | PASS | 62405 | preserved dirty edit and refused dehydration of bit-rotted file without deleting local bytes |
| `172_migrate_stream_to_mirror_cas_and_http_hydration` | PASS | 112571 | Stream->Mirror hydrated 1 from CAS + 1 from Drive v3 HTTP |
| `173_migrate_mirror_to_stream_mid_crash_recovery` | PASS | 165846 | recovered cleanly from mid Mirror->Stream crash via WAL migration journal |
| `174_migrate_stream_to_mirror_mid_crash_recovery` | PASS | 180035 | recovered cleanly from mid Stream->Mirror crash with 100% byte fidelity |
| `175_migrate_roundtrip_mirror_stream_mirror_byte_exact` | PASS | 96742 | Mirror -> Stream (pinned+dehydrated) -> Mirror round-trip verified 100% SHA-256/MD5 exact |
| `176_migrate_mode_workflow_status_and_json_e2e` | PASS | 140222 | verified live Mirror <-> Stream workflow, JSON report round-trip, and status telemetry |
| `177_migrate_mode_idempotent_noop_and_audit_trail` | PASS | 100466 | second migrate-mode was clean idempotent no-op (3 audit events) |
| `178_gdriveignore_wildcards_star_globstar_question_classes` | PASS | 135 | verified *, ?, [...], [!...], and leading/middle/trailing ** |
| `179_gdriveignore_negation_precedence_and_dir_only` | PASS | 35 | verified !negation last-rule-wins precedence and dir-only trailing `/` pruning |
| `180_gdriveignore_anchored_paths_comments_and_escapes` | PASS | 43 | verified anchored `/path`, `a/b`, `#` comments, `\#`/`\!`, and escaped trailing spaces |
| `181_gdriveignore_max_size_policy_units_and_enforcement` | PASS | 4 | verified all size units and exact > max-size threshold enforcement |
| `182_gdriveignore_nested_subdirectory_scoping` | PASS | 379 | verified root + nested subdirectory .gdriveignore scoping and child override |
| `183_gdriveignore_sync_planner_and_live_scan_integration` | PASS | 71937 | planner & live sync uploaded only allowed files (ignored=3) |
| `184_gdriveignore_existing_tracked_file_never_remote_trashed` | PASS | 89891 | adding an already-synced file to .gdriveignore never trashed remote or uploaded edits |
| `185_gdriveignore_adversarial_glob_linear_time_safety` | PASS | 20 | adversarial glob & 24x globstar completed in 0 ms (zero ReDoS) |
| `186_pass9_full_stack_collaboration_and_migration_e2e` | PASS | 373580 | full Pass 9 E2E passed: .gdriveignore + 3-way JSON/CSV/MD auto-merge + crash-safe Mirror<->Stream migration |

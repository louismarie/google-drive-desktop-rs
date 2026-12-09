# Parity Scoreboard — google-drive-desktop-rs

Upstream target: `Google Drive for Desktop`

**Recorded Corpus Score:** `17/17` (100.0%)

| Case | Status | Time (us) | Detail |
|---|---|---:|---|
| `01_duplicate_names_disambiguation` | PASS | 174 | names=["Report.pdf", "Report (f2).pdf"] |
| `02_trash_and_conflict` | PASS | 67 | actions=["restore_or_conflict:Spec.md"] |
| `03_triple_duplicates_and_extensionless` | PASS | 648 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `04_shared_drives_isolation` | PASS | 596 | entries=6, bijective=true, shortcuts=0, cycles=0 |
| `05_workspace_placeholders_stubs` | PASS | 722 | entries=5, bijective=true, shortcuts=0, cycles=0 |
| `06_workspace_export_policy` | PASS | 475 | entries=4, bijective=true, shortcuts=0, cycles=0 |
| `07_shortcut_resolution` | PASS | 614 | entries=6, bijective=true, shortcuts=4, cycles=0 |
| `08_shortcut_cycle_breaking` | PASS | 543 | entries=5, bijective=true, shortcuts=5, cycles=0 |
| `09_remote_trash_vs_local_edit_v3` | PASS | 224 | actions=["conflict:f1:RemoteTrashedVsLocalEdit", "trash_local:f2"] |
| `10_edit_edit_conflict_preservation` | PASS | 171 | actions=["conflict:f1:EditEdit", "update_local:f1"] |
| `11_rename_and_move_by_file_id` | PASS | 770 | actions=["rename_remote:f_loc_ren", "move_local:f_rem_mov", "rename_local:f_rem_ren", "move_local:f_sd_mov"] |
| `12_changes_list_multipage_tokens` | PASS | 307 | pages=3, final_token=Some("15"), active=3 |
| `13_os_illegal_filename_escaping` | PASS | 544 | entries=7, bijective=true, shortcuts=0, cycles=0 |
| `14_resumable_upload_chunk_planner` | PASS | 66 | cases=3, total_chunks=6 |
| `15_parent_folder_cycle_recovery` | PASS | 358 | entries=3, bijective=true, shortcuts=0, cycles=1 |
| `16_multiclient_crash_recovery` | PASS | 2508 | converged=true, crashes_recovered=2, active=3, conflicts=2 |
| `17_scale_5000_item_tree` | PASS | 856567 | items=5000, bijective=true, materialize=282.77 ms |

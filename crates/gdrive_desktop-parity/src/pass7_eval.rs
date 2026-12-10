use gdrive_desktop_core::{
    eval_query_on_record, evaluate_mass_delete_breaker, md5_hex, parse_drive_query, CasStore,
    DbItemRecord, DiskSyncClient, DriveFile, DriveHttpClient, DriveHttpConfig, DrivePermission,
    DriveTree, FileResidency, GDriveError, PermissionGrantRequest, PermissionRole, PermissionType,
    RootMode, ScrubDefectKind, ScrubOptions, SharedDrive, SharedDriveRole, SyncDb, SyncPlanConfig,
    TreeConfig, MIME_GOOGLE_DOC, MIME_GOOGLE_SHEET, MIME_OCTET_STREAM, MIN_CHUNK_GRANULARITY,
    MY_DRIVE_TOKEN_KEY,
};
use gdrive_desktop_parity::LiveMockDriveServer;
use std::collections::{BTreeMap, BTreeSet};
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

pub fn eval_pass7_fixture(
    kind: &str,
    fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "query_basic_equality_and_boolean_algebra" => Some(eval_103_query_boolean_algebra()),
        "query_contains_and_fulltext_search" => Some(eval_104_query_contains_fulltext()),
        "query_in_parents_and_multiparent" => Some(eval_105_query_in_parents()),
        "query_owners_starred_and_shared_with_me" => Some(eval_106_query_owners_starred_shared()),
        "query_modified_time_range_comparisons" => Some(eval_107_query_modified_time()),
        "query_app_properties_and_properties_has" => Some(eval_108_query_app_properties_has()),
        "query_complex_nested_compound_expression" => Some(eval_109_query_complex_compound()),
        "query_sql_injection_and_malformed_rejection" => Some(eval_110_query_sqli_rejection()),
        "mass_delete_breaker_trips_on_local_deletes" => {
            Some(eval_111_mass_delete_local_trip(fixture))
        }
        "mass_delete_breaker_trips_on_remote_deletes" => {
            Some(eval_112_mass_delete_remote_trip(fixture))
        }
        "mass_delete_breaker_allows_under_threshold" => {
            Some(eval_113_mass_delete_under_threshold(fixture))
        }
        "mass_delete_breaker_explicit_override" => Some(eval_114_mass_delete_override(fixture)),
        "trash_list_and_restore_clean" => Some(eval_115_trash_list_and_restore_clean()),
        "trash_restore_duplicate_name_disambiguation" => {
            Some(eval_116_trash_restore_duplicate_disambiguation())
        }
        "share_permissions_list_grant_user_group_domain_anyone" => {
            Some(eval_117_share_permissions_grant_list())
        }
        "share_permissions_revoke_and_owner_protection" => {
            Some(eval_118_share_permissions_revoke_and_owner())
        }
        "share_permissions_readonly_acl_enforcement" => {
            Some(eval_119_share_permissions_readonly_acl())
        }
        "scrub_detects_bitrot_and_truncation" => Some(eval_120_scrub_detects_bitrot()),
        "scrub_auto_rehydrate_and_pin_preservation" => Some(eval_121_scrub_auto_rehydrate_pin()),
        "scrub_protects_dirty_edits_and_cas_corruption" => {
            Some(eval_122_scrub_dirty_and_cas_guard())
        }
        "cli_search_trash_share_scrub_end_to_end" => Some(eval_123_live_governance_bundle()),
        "query_sqlite_vs_ast_differential_equivalence" => {
            Some(eval_124_query_differential_equivalence())
        }
        "scale_50000_item_tree_sqlite_and_q_search" => Some(eval_125_scale_50k_and_q_search()),
        "pass7_enterprise_governance_e2e" => Some(eval_126_pass7_enterprise_governance_e2e()),
        _ => None,
    }
}

fn seed_rich_query_catalog(db: &mut SyncDb) -> Result<Vec<DbItemRecord>, GDriveError> {
    let files = [
        DriveFile::folder("d_eng", "Engineering").with_modified_time("2026-01-10T08:00:00Z"),
        DriveFile::folder("d_fin", "Finance").with_modified_time("2026-01-12T08:00:00Z"),
        DriveFile::regular("f1", "Architecture.pdf", "m1")
            .with_mime_type("application/pdf")
            .with_parents(vec!["d_eng".into(), "d_fin".into()])
            .with_modified_time("2026-03-15T12:00:00Z")
            .with_starred(true)
            .with_owners(vec!["alice@example.com".into()])
            .with_app_property("env", "prod")
            .with_app_property("tier", "critical")
            .with_property("team", "core")
            .with_full_text("Rust distributed storage architecture design specification"),
        DriveFile::regular("f2", "Quarterly_Report_100%.pdf", "m2")
            .with_mime_type("application/pdf")
            .with_parent("d_fin")
            .with_modified_time("2026-06-20T18:30:00Z")
            .with_shared_with_me(true)
            .with_owners(vec!["bob@example.com".into()])
            .with_app_property("env", "staging")
            .with_full_text("Q2 revenue growth 100% forecast and margin analysis"),
        DriveFile::regular("f3", "Draft_Notes.txt", "m3")
            .with_mime_type("text/plain")
            .with_parent("d_eng")
            .with_modified_time("2026-02-01T09:00:00Z")
            .with_trashed(true)
            .with_owners(vec!["alice@example.com".into()])
            .with_app_property("env", "prod"),
        DriveFile::regular("f4", "Roadmap", "m4")
            .with_mime_type(MIME_GOOGLE_DOC)
            .with_parent("d_eng")
            .with_modified_time("2026-08-05T14:45:00Z")
            .with_starred(true)
            .with_shared_with_me(true)
            .with_owners(vec!["carol@example.com".into(), "alice@example.com".into()])
            .with_app_property("env", "prod")
            .with_property("visibility", "internal")
            .with_full_text("2026 product roadmap and zero-downtime migration"),
        DriveFile::regular("f5", "Untimestamped.bin", "m5")
            .with_mime_type(MIME_OCTET_STREAM)
            .with_parent("d_fin")
            .with_owners(vec!["dave@example.com".into()]),
    ];

    let records: Vec<DbItemRecord> = files
        .iter()
        .map(|f| DbItemRecord::from_drive_file(f, Some(format!("My Drive/{}", f.name)), 1000, None))
        .collect();
    db.upsert_items_tx(&records)?;
    Ok(records)
}

fn ids_of(rows: &[DbItemRecord]) -> Vec<String> {
    rows.iter().map(|r| r.file_id.clone()).collect()
}

fn eval_103_query_boolean_algebra() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let _ = seed_rich_query_catalog(&mut db)?;

    let r1 = ids_of(&db.search_query("mimeType = 'application/pdf' and trashed = false")?);
    let r2 = ids_of(
        &db.search_query("(name = 'Architecture.pdf' or name = 'Roadmap') and not trashed = true")?,
    );
    let r3 = ids_of(
        &db.search_query("mimeType != 'application/vnd.google-apps.folder' and trashed = true")?,
    );
    let r4 = ids_of(&db.search_query(
        "not (trashed = true or mimeType = 'application/pdf') and name = 'Roadmap'",
    )?);

    let ok =
        r1 == vec!["f1", "f2"] && r2 == vec!["f1", "f4"] && r3 == vec!["f3"] && r4 == vec!["f4"];
    Ok((ok, format!("r1={r1:?}, r2={r2:?}, r3={r3:?}, r4={r4:?}")))
}

fn eval_104_query_contains_fulltext() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let _ = seed_rich_query_catalog(&mut db)?;

    // Exact LIKE wildcard escaping: `100%` and `_` must NOT act as SQL wildcards!
    let pct_match = ids_of(&db.search_query("name contains '100%'")?);
    let underscore_match = ids_of(&db.search_query("name contains '_Report_'")?);
    let fulltext_body = ids_of(&db.search_query("fullText contains 'distributed storage'")?);
    let fulltext_name_fallback = ids_of(&db.search_query("fullText contains 'Untimestamped'")?);
    let case_insensitive = ids_of(&db.search_query("name contains 'ARCHITECTURE'")?);

    let ok = pct_match == vec!["f2"]
        && underscore_match == vec!["f2"]
        && fulltext_body == vec!["f1"]
        && fulltext_name_fallback == vec!["f5"]
        && case_insensitive == vec!["f1"];
    Ok((
        ok,
        format!(
            "pct={pct_match:?}, under={underscore_match:?}, body={fulltext_body:?}, fallback={fulltext_name_fallback:?}"
        ),
    ))
}

fn eval_105_query_in_parents() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let _ = seed_rich_query_catalog(&mut db)?;

    // f1 has TWO parents: d_eng (primary) and d_fin (extra_parents)!
    let in_eng = ids_of(&db.search_query("'d_eng' in parents and trashed = false")?);
    let in_fin = ids_of(&db.search_query("'d_fin' in parents and trashed = false")?);
    let in_both = ids_of(&db.search_query("'d_eng' in parents and 'd_fin' in parents")?);
    let not_in_eng = ids_of(&db.search_query("'d_fin' in parents and not ('d_eng' in parents)")?);

    let ok = in_eng == vec!["f1", "f4"]
        && in_fin == vec!["f1", "f2", "f5"]
        && in_both == vec!["f1"]
        && not_in_eng == vec!["f2", "f5"];
    Ok((
        ok,
        format!("eng={in_eng:?}, fin={in_fin:?}, both={in_both:?}, fin_only={not_in_eng:?}"),
    ))
}

fn eval_106_query_owners_starred_shared() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let _ = seed_rich_query_catalog(&mut db)?;

    // Also test Drive v3 User-object JSON deserialization for `owners`.
    let api_json = serde_json::json!({
        "id": "f_api",
        "name": "SharedDeck.pptx",
        "mimeType": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "starred": true,
        "sharedWithMe": true,
        "owners": [{ "displayName": "Alice", "emailAddress": "Alice@Example.COM" }]
    });
    let api_file: DriveFile = serde_json::from_value(api_json)?;
    db.upsert_item(&DbItemRecord::from_drive_file(&api_file, None, 0, None))?;

    let alice_active =
        ids_of(&db.search_query("'ALICE@example.com' in owners and trashed = false")?);
    let starred_and_shared = ids_of(&db.search_query("starred = true and sharedWithMe = true")?);
    let shorthand = ids_of(&db.search_query("sharedWithMe and not starred")?);

    let ok = alice_active == vec!["f1", "f4", "f_api"]
        && starred_and_shared == vec!["f4", "f_api"]
        && shorthand == vec!["f2"];
    Ok((
        ok,
        format!("alice={alice_active:?}, starred_shared={starred_and_shared:?}, shorthand={shorthand:?}"),
    ))
}

fn eval_107_query_modified_time() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let _ = seed_rich_query_catalog(&mut db)?;

    let after_mar =
        ids_of(&db.search_query("modifiedTime >= '2026-03-15T12:00:00Z' and trashed = false")?);
    // f5 has empty modifiedTime and MUST NOT spuriously match `< '2026-03-01...'`!
    let before_mar = ids_of(&db.search_query(
        "modifiedTime < '2026-03-01T00:00:00Z' and mimeType != 'application/vnd.google-apps.folder'",
    )?);
    let window = ids_of(&db.search_query(
        "modifiedTime > '2026-03-01T00:00:00Z' and modifiedTime <= '2026-06-20T18:30:00Z'",
    )?);

    let ok = after_mar == vec!["f1", "f2", "f4"]
        && before_mar == vec!["f3"]
        && window == vec!["f1", "f2"];
    Ok((
        ok,
        format!("after={after_mar:?}, before={before_mar:?}, window={window:?}"),
    ))
}

fn eval_108_query_app_properties_has() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let _ = seed_rich_query_catalog(&mut db)?;

    let env_prod = ids_of(
        &db.search_query("appProperties has { key='env' and value='prod' } and trashed = false")?,
    );
    // Reversed order inside has { ... }
    let reversed =
        ids_of(&db.search_query("appProperties has { value='critical' and key='tier' }")?);
    let key_only = ids_of(&db.search_query("appProperties has { key='env' } and trashed = false")?);
    let public_prop = ids_of(&db.search_query("properties has { key='team' and value='core' }")?);
    let negated = ids_of(&db.search_query(
        "'d_eng' in parents and not (appProperties has { key='tier' and value='critical' }) and trashed = false",
    )?);

    let ok = env_prod == vec!["f1", "f4"]
        && reversed == vec!["f1"]
        && key_only == vec!["f1", "f2", "f4"]
        && public_prop == vec!["f1"]
        && negated == vec!["f4"];
    Ok((
        ok,
        format!("prod={env_prod:?}, rev={reversed:?}, pub={public_prop:?}, neg={negated:?}"),
    ))
}

fn eval_109_query_complex_compound() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let records = seed_rich_query_catalog(&mut db)?;

    let q = "(('d_eng' in parents and appProperties has { key='env' and value='prod' }) or (sharedWithMe = true and mimeType = 'application/pdf')) and trashed = false and modifiedTime >= '2026-03-01T00:00:00Z' and not (name contains 'Draft')";
    let sql_ids = ids_of(&db.search_query(q)?);

    let ast = parse_drive_query(q)?;
    let mut ast_ids: Vec<String> = records
        .iter()
        .filter(|r| eval_query_on_record(&ast, r))
        .map(|r| r.file_id.clone())
        .collect();
    ast_ids.sort();

    let ok = sql_ids == vec!["f1", "f2", "f4"] && sql_ids == ast_ids;
    Ok((ok, format!("sql={sql_ids:?}, ast={ast_ids:?}")))
}

fn eval_110_query_sqli_rejection() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let _ = seed_rich_query_catalog(&mut db)?;

    // 1. Parameterized literals containing SQL injection syntax (with escaped quotes) MUST execute
    //    safely as literals (matching zero rows and leaving `items` completely intact!).
    let sqli_literal = db.search_query(r"name = '\' OR \'1\'=\'1'")?;
    let sqli_drop = db.search_query(r"name = 'x\'; DROP TABLE items; --'")?;
    let sqli_union = db.search_query(r"name contains '\' UNION SELECT * FROM sqlite_master --'")?;

    // 2. Malformed / hostile unescaped breakout syntax MUST return typed InvalidQuery errors!
    let deep_parens = format!("{}trashed = false{}", "(".repeat(80), ")".repeat(80));
    let invalid_queries = [
        "",
        "   ",
        "name = 'unterminated",
        "name = '' OR '1'='1'",
        "name = 'x''; DROP TABLE items; --'",
        "1=1; DROP TABLE items;",
        "unknownField = 'x'",
        "trashed = 'yes'",
        "name = true",
        "modifiedTime contains '2026'",
        "parents = 'd_eng'",
        "appProperties = 'prod'",
        "appProperties has { value='prod' }",
        &deep_parens,
    ];
    let mut all_rejected = true;
    for bad in &invalid_queries {
        if !matches!(db.search_query(bad), Err(GDriveError::InvalidQuery(_))) {
            all_rejected = false;
        }
    }

    // Verify table completely untouched!
    let remaining = db.list_items()?.len();
    let ok = sqli_literal.is_empty()
        && sqli_drop.is_empty()
        && sqli_union.is_empty()
        && all_rejected
        && remaining == 7;
    Ok((
        ok,
        format!("all_rejected={all_rejected}, items_intact={remaining}"),
    ))
}

fn eval_111_mass_delete_local_trip(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let max_pct = fixture["max_delete_percent"].as_u64().unwrap_or(20) as u8;
    let total_files = fixture["total_files"].as_u64().unwrap_or(10) as usize;
    let delete_count = fixture["delete_count"].as_u64().unwrap_or(4) as usize;

    let server = LiveMockDriveServer::start()?;
    for i in 0..total_files {
        server.seed_file(
            DriveFile::regular(format!("f_{i:02}"), format!("Doc_{i:02}.txt"), ""),
            format!("payload-{i}").into_bytes(),
        );
    }

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let cfg = SyncPlanConfig {
        max_delete_percent: Some(max_pct),
        ..SyncPlanConfig::default()
    };

    let mut client = DiskSyncClient::open(&root, &db_path, fast_http(&server.base_url())?, cfg)?;
    client.sync_once()?;

    // Delete `delete_count` files locally (> max_pct% of total_files).
    for i in 0..delete_count {
        fs::remove_file(root.join(format!("Doc_{i:02}.txt")))?;
    }

    let err = client.sync_once();
    let tripped = matches!(
        err,
        Err(GDriveError::MassDeleteCircuitBreaker {
            max_delete_percent,
            trash_remote_count,
            total_deletes,
            ..
        }) if max_delete_percent == max_pct
            && trash_remote_count == delete_count
            && total_deletes == delete_count
    );

    // Zero remote files may have been trashed!
    let remote_active = server
        .snapshot_files()
        .into_values()
        .filter(|f| !f.trashed)
        .count();
    let has_audit = client
        .db()
        .list_audit_events()?
        .iter()
        .any(|e| e.event_kind == "mass_delete_circuit_breaker_tripped");

    let ok = tripped && remote_active == total_files && has_audit;
    Ok((
        ok,
        format!(
            "tripped={tripped}, remote_active={remote_active}/{total_files}, audit={has_audit}"
        ),
    ))
}

fn eval_112_mass_delete_remote_trip(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let max_pct = fixture["max_delete_percent"].as_u64().unwrap_or(25) as u8;
    let total_files = fixture["total_files"].as_u64().unwrap_or(8) as usize;
    let delete_count = fixture["delete_count"].as_u64().unwrap_or(4) as usize;

    let server = LiveMockDriveServer::start()?;
    for i in 0..total_files {
        server.seed_file(
            DriveFile::regular(format!("f_{i:02}"), format!("Asset_{i:02}.txt"), ""),
            format!("asset-{i}").into_bytes(),
        );
    }

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let cfg = SyncPlanConfig {
        max_delete_percent: Some(max_pct),
        ..SyncPlanConfig::default()
    };

    let mut client = DiskSyncClient::open(&root, &db_path, fast_http(&server.base_url())?, cfg)?;
    client.sync_once()?;

    // Remotely trash `delete_count` files (50% > 25% limit!).
    for i in 0..delete_count {
        server.trash_file(&format!("f_{i:02}"));
    }

    let err = client.sync_once();
    let tripped = matches!(
        err,
        Err(GDriveError::MassDeleteCircuitBreaker {
            trash_local_count,
            total_deletes,
            ..
        }) if trash_local_count == delete_count && total_deletes == delete_count
    );

    // Every single local file MUST remain untouched on disk!
    let mut local_intact = 0usize;
    for i in 0..total_files {
        if root.join(format!("Asset_{i:02}.txt")).is_file() {
            local_intact += 1;
        }
    }

    let ok = tripped && local_intact == total_files;
    Ok((
        ok,
        format!("tripped={tripped}, local_intact={local_intact}/{total_files}"),
    ))
}

fn eval_113_mass_delete_under_threshold(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let max_pct = fixture["max_delete_percent"].as_u64().unwrap_or(25) as u8;
    let total_files = fixture["total_files"].as_u64().unwrap_or(10) as usize;
    let delete_count = fixture["delete_count"].as_u64().unwrap_or(2) as usize;

    let server = LiveMockDriveServer::start()?;
    for i in 0..total_files {
        server.seed_file(
            DriveFile::regular(format!("f_{i:02}"), format!("Safe_{i:02}.txt"), ""),
            format!("safe-{i}").into_bytes(),
        );
    }

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let cfg = SyncPlanConfig {
        max_delete_percent: Some(max_pct),
        ..SyncPlanConfig::default()
    };

    let mut client = DiskSyncClient::open(&root, &db_path, fast_http(&server.base_url())?, cfg)?;
    client.sync_once()?;

    for i in 0..delete_count {
        fs::remove_file(root.join(format!("Safe_{i:02}.txt")))?;
    }

    let report = client.sync_once()?;
    let remote_trashed = server
        .snapshot_files()
        .into_values()
        .filter(|f| f.trashed)
        .count();

    let ok = remote_trashed == delete_count && report.actions_executed >= delete_count;
    Ok((
        ok,
        format!(
            "remote_trashed={remote_trashed}/{total_files}, executed={}",
            report.actions_executed
        ),
    ))
}

fn eval_114_mass_delete_override(
    fixture: serde_json::Value,
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let max_pct = fixture["max_delete_percent"].as_u64().unwrap_or(20) as u8;
    let total_files = fixture["total_files"].as_u64().unwrap_or(6) as usize;
    let delete_count = fixture["delete_count"].as_u64().unwrap_or(4) as usize;

    let server = LiveMockDriveServer::start()?;
    for i in 0..total_files {
        server.seed_file(
            DriveFile::regular(format!("f_{i:02}"), format!("Item_{i:02}.txt"), ""),
            format!("item-{i}").into_bytes(),
        );
    }

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let cfg = SyncPlanConfig {
        max_delete_percent: Some(max_pct),
        ..SyncPlanConfig::default()
    };

    let mut client = DiskSyncClient::open(&root, &db_path, fast_http(&server.base_url())?, cfg)?;
    client.sync_once()?;

    for i in 0..delete_count {
        fs::remove_file(root.join(format!("Item_{i:02}.txt")))?;
    }

    // First attempt MUST trip!
    let first_tripped = matches!(
        client.sync_once(),
        Err(GDriveError::MassDeleteCircuitBreaker { .. })
    );

    // Explicit `--allow-mass-delete` override MUST succeed and write audit entry!
    client.set_allow_mass_delete(true);
    let _report = client.sync_once()?;

    let remote_trashed = server
        .snapshot_files()
        .into_values()
        .filter(|f| f.trashed)
        .count();
    let has_override_audit = client
        .db()
        .list_audit_events()?
        .iter()
        .any(|e| e.event_kind == "mass_delete_override_confirmed");

    let ok = first_tripped && remote_trashed == delete_count && has_override_audit;
    Ok((
        ok,
        format!("first_tripped={first_tripped}, remote_trashed={remote_trashed}, override_audit={has_override_audit}"),
    ))
}

fn eval_115_trash_list_and_restore_clean() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_keep", "Keep.txt", ""),
        b"keep-bytes".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_rec", "RecoverMe.txt", ""),
        b"precious-recovered-payload".to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // Trash `f_rec` remotely and sync so it moves to trash.
    server.trash_file("f_rec");
    client.sync_once()?;

    let trashed = client.list_trash()?;
    let trashed_ids: Vec<String> = trashed.iter().map(|t| t.file_id.clone()).collect();
    let restored = client.restore_from_trash("f_rec")?;
    let on_disk = fs::read_to_string(root.join(&restored.restored_rel_path))?;
    let after_trash = client.list_trash()?;

    let ok = trashed_ids == vec!["f_rec"]
        && restored.file_id == "f_rec"
        && !restored.disambiguated
        && restored.bytes_restored == 26
        && on_disk == "precious-recovered-payload"
        && after_trash.is_empty()
        && server
            .snapshot_files()
            .get("f_rec")
            .is_some_and(|f| !f.trashed);
    Ok((
        ok,
        format!(
            "trashed={trashed_ids:?}, restored={}, bytes={}",
            restored.restored_rel_path, restored.bytes_restored
        ),
    ))
}

fn eval_116_trash_restore_duplicate_disambiguation(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(DriveFile::folder("d_fin", "Finance"), Vec::new());
    server.seed_file(
        DriveFile::regular("f_old", "Report.pdf", "").with_parent("d_fin"),
        b"old-report-content".to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // Trash `f_old` and create a NEW active sibling with the exact same name `Report.pdf` (`f_new`)!
    server.trash_file("f_old");
    server.seed_file(
        DriveFile::regular("f_new", "Report.pdf", "").with_parent("d_fin"),
        b"new-report-content".to_vec(),
    );
    client.sync_once()?;

    // Restore `f_old`: deterministic sibling disambiguation (`f_new` < `f_old` lexicographically)
    // ensures `f_new` keeps `Finance/Report.pdf` and `f_old` restores to `Finance/Report (f_old).pdf`!
    let restored = client.restore_from_trash("f_old")?;
    let active_content = fs::read_to_string(root.join("Finance/Report.pdf"))?;
    let restored_content = fs::read_to_string(root.join(&restored.restored_rel_path))?;

    let ok = restored.disambiguated
        && restored.restored_rel_path == "Finance/Report (f_old).pdf"
        && active_content == "new-report-content"
        && restored_content == "old-report-content";
    Ok((
        ok,
        format!(
            "restored_path={}, disambiguated={}, active_preserved={}",
            restored.restored_rel_path,
            restored.disambiguated,
            active_content == "new-report-content"
        ),
    ))
}

fn eval_117_share_permissions_grant_list() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_pub", "Handbook.pdf", ""),
        b"handbook-pdf".to_vec(),
    );
    server.seed_permission(
        "f_pub",
        DrivePermission {
            id: "perm_owner".into(),
            permission_type: PermissionType::User,
            role: PermissionRole::Owner,
            email_address: Some("owner@example.com".into()),
            domain: None,
            display_name: Some("Owner".into()),
            allow_file_discovery: None,
        },
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // Grant all 4 Drive v3 permission types & roles live against HTTP server.
    let p_user = client.grant_permission(
        "Handbook.pdf",
        &PermissionGrantRequest {
            permission_type: PermissionType::User,
            role: PermissionRole::Writer,
            email_address: Some("alice@example.com".into()),
            domain: None,
            allow_file_discovery: None,
        },
    )?;
    let p_group = client.grant_permission(
        "f_pub",
        &PermissionGrantRequest {
            permission_type: PermissionType::Group,
            role: PermissionRole::Commenter,
            email_address: Some("eng@example.com".into()),
            domain: None,
            allow_file_discovery: None,
        },
    )?;
    let p_domain = client.grant_permission(
        "f_pub",
        &PermissionGrantRequest {
            permission_type: PermissionType::Domain,
            role: PermissionRole::Organizer,
            email_address: None,
            domain: Some("example.com".into()),
            allow_file_discovery: Some(true),
        },
    )?;
    let p_anyone = client.grant_permission(
        "f_pub",
        &PermissionGrantRequest {
            permission_type: PermissionType::Anyone,
            role: PermissionRole::Reader,
            email_address: None,
            domain: None,
            allow_file_discovery: Some(false),
        },
    )?;

    let listed = client.list_permissions("f_pub")?;
    let ok = listed.len() == 5
        && p_user.permission_type == PermissionType::User
        && p_user.role == PermissionRole::Writer
        && p_group.permission_type == PermissionType::Group
        && p_group.role == PermissionRole::Commenter
        && p_domain.permission_type == PermissionType::Domain
        && p_domain.role == PermissionRole::Organizer
        && p_anyone.permission_type == PermissionType::Anyone
        && p_anyone.role == PermissionRole::Reader
        && server.permissions_served_count() >= 5;
    Ok((
        ok,
        format!(
            "perms_count={}, server_calls={}",
            listed.len(),
            server.permissions_served_count()
        ),
    ))
}

fn eval_118_share_permissions_revoke_and_owner(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_acl", "Contract.pdf", ""),
        b"contract".to_vec(),
    );
    server.seed_permission(
        "f_acl",
        DrivePermission {
            id: "perm_owner".into(),
            permission_type: PermissionType::User,
            role: PermissionRole::Owner,
            email_address: Some("founder@example.com".into()),
            domain: None,
            display_name: Some("Founder".into()),
            allow_file_discovery: None,
        },
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    let granted = client.grant_permission(
        "f_acl",
        &PermissionGrantRequest {
            permission_type: PermissionType::User,
            role: PermissionRole::Reader,
            email_address: Some("contractor@partner.org".into()),
            domain: None,
            allow_file_discovery: None,
        },
    )?;
    let count_before = client.list_permissions("f_acl")?.len();
    client.revoke_permission("f_acl", &granted.id)?;
    let count_after = client.list_permissions("f_acl")?.len();

    // Revoking owner MUST be rejected with 403 PermissionDenied / Http(403)!
    let owner_revoke_err = client.revoke_permission("f_acl", "perm_owner");
    let owner_protected = matches!(
        owner_revoke_err,
        Err(GDriveError::Http {
            status: Some(403),
            ..
        }) | Err(GDriveError::PermissionDenied { .. })
    );
    // Revoking non-existent permission MUST return 404!
    let missing_err = client.revoke_permission("f_acl", "perm_does_not_exist");
    let missing_404 = matches!(
        missing_err,
        Err(GDriveError::Http {
            status: Some(404),
            ..
        })
    );

    let ok = count_before == 2 && count_after == 1 && owner_protected && missing_404;
    Ok((
        ok,
        format!("before={count_before}, after={count_after}, owner_403={owner_protected}, missing_404={missing_404}"),
    ))
}

fn eval_119_share_permissions_readonly_acl() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "Compliance").with_role(SharedDriveRole::Reader),
    );
    server.seed_file(
        DriveFile::regular("f_ro", "Audit.pdf", "").with_drive("sd_ro"),
        b"audit-immutable".to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // 1. Live server MUST enforce 403 on read-only Shared Drive!
    let ro_grant = client.grant_permission(
        "f_ro",
        &PermissionGrantRequest {
            permission_type: PermissionType::User,
            role: PermissionRole::Writer,
            email_address: Some("intruder@example.com".into()),
            domain: None,
            allow_file_discovery: None,
        },
    );
    let ro_403 = matches!(
        ro_grant,
        Err(GDriveError::Http {
            status: Some(403),
            ..
        }) | Err(GDriveError::PermissionDenied { .. })
    );

    // 2. Client-side strict validation MUST reject invalid permission payloads before HTTP!
    let bad_user = client.grant_permission(
        "f_ro",
        &PermissionGrantRequest {
            permission_type: PermissionType::User,
            role: PermissionRole::Reader,
            email_address: None,
            domain: None,
            allow_file_discovery: None,
        },
    );
    let bad_domain = client.grant_permission(
        "f_ro",
        &PermissionGrantRequest {
            permission_type: PermissionType::Domain,
            role: PermissionRole::Reader,
            email_address: None,
            domain: Some("nodot".into()),
            allow_file_discovery: None,
        },
    );
    let bad_anyone = client.grant_permission(
        "f_ro",
        &PermissionGrantRequest {
            permission_type: PermissionType::Anyone,
            role: PermissionRole::Organizer,
            email_address: None,
            domain: None,
            allow_file_discovery: None,
        },
    );

    let ok = ro_403
        && matches!(bad_user, Err(GDriveError::InvalidPermission(_)))
        && matches!(bad_domain, Err(GDriveError::InvalidPermission(_)))
        && matches!(bad_anyone, Err(GDriveError::InvalidPermission(_)));
    Ok((ok, format!("ro_403={ro_403}, validation_guards_ok=true")))
}

fn eval_120_scrub_detects_bitrot() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_ok", "Healthy.bin", ""),
        b"healthy-data-block-0123456789".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_flip", "BitRot.bin", ""),
        b"important-financial-ledger-0001".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_trunc", "Truncated.bin", ""),
        b"full-archive-payload-must-not-shrink".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_miss", "Missing.bin", ""),
        b"vanished-payload".to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // Inject 1-byte bit-flip, truncation, and missing file on disk!
    let mut flipped = fs::read(root.join("BitRot.bin"))?;
    flipped[5] ^= 0xFF;
    fs::write(root.join("BitRot.bin"), &flipped)?;
    fs::write(root.join("Truncated.bin"), b"short")?;
    fs::remove_file(root.join("Missing.bin"))?;

    let report = client.scrub(&ScrubOptions::default())?;
    let kinds: BTreeMap<String, ScrubDefectKind> = report
        .findings
        .iter()
        .map(|f| (f.file_id.clone(), f.kind))
        .collect();

    let ok = !report.healthy
        && report.files_scanned == 4
        && report.files_verified_ok == 1
        && matches!(
            kinds.get("f_flip"),
            Some(ScrubDefectKind::Sha256Mismatch | ScrubDefectKind::Md5Mismatch)
        )
        && kinds.get("f_trunc") == Some(&ScrubDefectKind::Truncated)
        && kinds.get("f_miss") == Some(&ScrubDefectKind::MissingOnDisk);
    Ok((
        ok,
        format!(
            "scanned={}, ok={}, findings={kinds:?}",
            report.files_scanned, report.files_verified_ok
        ),
    ))
}

fn eval_121_scrub_auto_rehydrate_pin() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    let pinned_bytes = b"pinned-mission-critical-blueprint-v9".to_vec();
    let cached_bytes = b"cached-analytics-dataset-v4".to_vec();
    server.seed_file(
        DriveFile::regular("f_pin", "Blueprint.bin", ""),
        pinned_bytes.clone(),
    );
    server.seed_file(
        DriveFile::regular("f_cache", "Analytics.bin", ""),
        cached_bytes.clone(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let cfg = SyncPlanConfig {
        sync_mode: gdrive_desktop_core::SyncMode::StreamFiles,
        ..SyncPlanConfig::default()
    };
    let mut client = DiskSyncClient::open(&root, &db_path, fast_http(&server.base_url())?, cfg)?;
    client.sync_once()?;
    client.pin_offline("f_pin")?;
    client.hydrate("f_cache", None)?;

    // Corrupt BOTH files on disk (bit-rot + truncation).
    fs::write(
        root.join("Blueprint.bin"),
        b"CORRUPT-mission-critical-blueprint-v",
    )?;
    fs::write(root.join("Analytics.bin"), b"cut")?;

    // Run scrub with `rehydrate: true` -> auto-repairs both cleanly from Drive v3!
    let repair_report = client.scrub(&ScrubOptions {
        cas_dir: None,
        repair: true,
        rehydrate: true,
    })?;
    let post_check = client.scrub(&ScrubOptions::default())?;

    let pin_rec = client.db().get_item("f_pin")?.unwrap();
    let cache_rec = client.db().get_item("f_cache")?.unwrap();
    let restored_pin = fs::read(root.join("Blueprint.bin"))?;
    let restored_cache = fs::read(root.join("Analytics.bin"))?;

    let ok = !repair_report.healthy
        && repair_report.rehydrated_ids == vec!["f_cache", "f_pin"]
        && post_check.healthy
        && post_check.files_verified_ok == 2
        && pin_rec.residency == FileResidency::PinnedOffline
        && cache_rec.residency == FileResidency::Cached
        && restored_pin == pinned_bytes
        && restored_cache == cached_bytes;
    Ok((
        ok,
        format!(
            "rehydrated={:?}, post_healthy={}, pin_preserved={}",
            repair_report.rehydrated_ids,
            post_check.healthy,
            pin_rec.residency == FileResidency::PinnedOffline
        ),
    ))
}

fn eval_122_scrub_dirty_and_cas_guard() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_dirty", "WorkInProgress.md", ""),
        b"original-remote-content".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_clean", "Clean.bin", ""),
        b"clean-blob-payload".to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let cas_dir = root.join(".gdrive-cas");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // Mark `f_dirty` locally dirty with unsynced user edits!
    fs::write(
        root.join("WorkInProgress.md"),
        b"UNSYNCED USER WORK THAT MUST NEVER BE OVERWRITTEN",
    )?;
    client.db_mut().set_item_locally_dirty("f_dirty", true)?;

    // Populate CAS store and inject bit-rot into a physical CAS blob on disk!
    let mut cas = CasStore::open(&cas_dir)?;
    let attach =
        cas.put_and_attach("f_clean", b"clean-blob-payload", FileResidency::Cached, 100)?;
    cas.save_index()?;
    let blob_path = cas.blob_path(&attach.key);
    fs::write(&blob_path, b"BIT-ROT-IN-CAS-OBJ")?;

    // Run scrub with repair=true: MUST protect `f_dirty`, detect & remove corrupt CAS blob!
    let report = client.scrub(&ScrubOptions {
        cas_dir: Some(cas_dir.clone()),
        repair: true,
        rehydrate: false,
    })?;
    let dirty_bytes = fs::read_to_string(root.join("WorkInProgress.md"))?;
    let cas_after = CasStore::open(&cas_dir)?;

    let ok = report.dirty_skipped == 1
        && report.cas_blobs_scanned == 1
        && report.cas_blobs_corrupt.len() == 1
        && !blob_path.exists()
        && cas_after.verify_integrity()? == 0
        && dirty_bytes == "UNSYNCED USER WORK THAT MUST NEVER BE OVERWRITTEN"
        && report
            .queued_rehydration_ids
            .contains(&"f_clean".to_string());
    Ok((
        ok,
        format!(
            "dirty_skipped={}, cas_corrupt={}, dirty_intact=true, queued={:?}",
            report.dirty_skipped,
            report.cas_blobs_corrupt.len(),
            report.queued_rehydration_ids
        ),
    ))
}

fn eval_123_live_governance_bundle() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.seed_file(
        DriveFile::regular("f_gov", "Policy.pdf", "")
            .with_mime_type("application/pdf")
            .with_starred(true)
            .with_app_property("classification", "restricted"),
        b"policy-pdf-body-v1".to_vec(),
    );
    server.seed_file(
        DriveFile::regular("f_tmp", "Scratch.txt", "").with_mime_type("text/plain"),
        b"scratch-notes".to_vec(),
    );

    let tmp = TempDir::new()?;
    let root = tmp.path().join("local");
    let db_path = root.join(".gdrive-sync.db");
    let cfg = SyncPlanConfig {
        max_delete_percent: Some(30),
        ..SyncPlanConfig::default()
    };
    let mut client = DiskSyncClient::open(&root, &db_path, fast_http(&server.base_url())?, cfg)?;
    client.sync_once()?;

    // 1. Local q= search (zero network)
    let found = client.search_local(
        "appProperties has { key='classification' and value='restricted' } and starred = true",
    )?;
    // 2. Live share grant & list
    let perm = client.grant_permission(
        "f_gov",
        &PermissionGrantRequest {
            permission_type: PermissionType::Group,
            role: PermissionRole::Reader,
            email_address: Some("auditors@example.com".into()),
            domain: None,
            allow_file_discovery: None,
        },
    )?;
    let perms = client.list_permissions("f_gov")?;
    // 3. Corrupt Policy.pdf on disk and scrub --rehydrate
    fs::write(root.join("Policy.pdf"), b"corrupt")?;
    let scrub_rep = client.scrub(&ScrubOptions {
        cas_dir: None,
        repair: true,
        rehydrate: true,
    })?;
    // 4. Trash Scratch.txt remotely (50% > 30% trips breaker!), then override & restore!
    server.trash_file("f_tmp");
    let breaker_tripped = matches!(
        client.sync_once(),
        Err(GDriveError::MassDeleteCircuitBreaker { .. })
    );
    client.set_allow_mass_delete(true);
    client.sync_once()?;
    let restored = client.restore_from_trash("f_tmp")?;

    let ok = found.len() == 1
        && found[0].file_id == "f_gov"
        && perms.iter().any(|p| p.id == perm.id)
        && scrub_rep.rehydrated_ids == vec!["f_gov"]
        && fs::read(root.join("Policy.pdf"))? == b"policy-pdf-body-v1"
        && breaker_tripped
        && restored.file_id == "f_tmp";
    Ok((
        ok,
        format!(
            "found={}, perms={}, scrub_rehydrated={}, breaker_tripped={}, restored={}",
            found.len(),
            perms.len(),
            scrub_rep.rehydrated_ids.len(),
            breaker_tripped,
            restored.file_id
        ),
    ))
}

fn eval_124_query_differential_equivalence() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut db = SyncDb::open_in_memory()?;
    let records = seed_rich_query_catalog(&mut db)?;

    let queries = [
        "trashed = false",
        "trashed = true",
        "starred = true",
        "starred != true",
        "sharedWithMe = true",
        "sharedWithMe",
        "not trashed",
        "name = 'Architecture.pdf'",
        "name != 'Roadmap'",
        "name contains 'pdf'",
        "name contains '%'",
        "name < 'M'",
        "name >= 'Q'",
        "fullText contains 'roadmap'",
        "fullText contains '100%'",
        "mimeType = 'application/pdf'",
        "mimeType contains 'google-apps'",
        "modifiedTime > '2026-02-01T09:00:00Z'",
        "modifiedTime <= '2026-03-15T12:00:00Z'",
        "'d_eng' in parents",
        "'d_fin' in parents",
        "'alice@example.com' in owners",
        "'BOB@EXAMPLE.COM' in owners",
        "appProperties has { key='env' and value='prod' }",
        "properties has { key='visibility' and value='internal' }",
        "('d_eng' in parents or 'bob@example.com' in owners) and not (trashed = true)",
    ];

    for q in &queries {
        let sql_ids = ids_of(&db.search_query(q)?);
        let ast = parse_drive_query(q)?;
        let mut ast_ids: Vec<String> = records
            .iter()
            .filter(|r| eval_query_on_record(&ast, r))
            .map(|r| r.file_id.clone())
            .collect();
        ast_ids.sort();
        if sql_ids != ast_ids {
            return Ok((
                false,
                format!("mismatch on q={q:?}: sql={sql_ids:?} vs ast={ast_ids:?}"),
            ));
        }
    }

    Ok((
        true,
        format!(
            "verified {} queries 100% SQLite == AST oracle",
            queries.len()
        ),
    ))
}

fn eval_125_scale_50k_and_q_search() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let folder_count = 500usize;
    let file_count = 49_500usize;
    let total = folder_count + file_count;

    let sds = vec![
        SharedDrive::new("sd_eng", "Engineering"),
        SharedDrive::new("sd_ops", "Operations"),
    ];
    let mut files = Vec::with_capacity(total);
    for d in 0..folder_count {
        let drive = match d % 3 {
            1 => Some("sd_eng"),
            2 => Some("sd_ops"),
            _ => None,
        };
        let mut folder = DriveFile::folder(format!("d_{d:04}"), format!("Team_{}", d % 20));
        if let Some(sd) = drive {
            folder.drive_id = Some(sd.into());
            folder.parents = vec![sd.into()];
        }
        files.push(folder);
    }
    for i in 0..file_count {
        let dir_idx = i % folder_count;
        let drive = match dir_idx % 3 {
            1 => Some("sd_eng"),
            2 => Some("sd_ops"),
            _ => None,
        };
        let mut f = DriveFile::regular(
            format!("f_{i:05}"),
            format!("Doc_{}.pdf", i % 50),
            format!("h{i}"),
        )
        .with_mime_type(if i % 10 == 0 {
            "application/pdf"
        } else if i % 10 == 1 {
            MIME_GOOGLE_SHEET
        } else {
            MIME_OCTET_STREAM
        })
        .with_parent(format!("d_{dir_idx:04}"))
        .with_modified_time(format!(
            "2026-{:02}-{:02}T10:00:00Z",
            (i % 12) + 1,
            (i % 28) + 1
        ));
        if let Some(sd) = drive {
            f.drive_id = Some(sd.into());
        }
        if i % 500 == 0 {
            f.starred = true;
            f.app_properties.insert("env".into(), "prod".into());
        }
        files.push(f);
    }

    let tree = DriveTree::from_files(&files, &sds);
    let cfg = TreeConfig {
        root_mode: RootMode::Auto,
        ..TreeConfig::default()
    };
    let t_mat = Instant::now();
    let mat = tree.materialize(&cfg)?;
    let mat_ms = t_mat.elapsed().as_secs_f64() * 1000.0;

    let records: Vec<DbItemRecord> = files
        .iter()
        .map(|f| {
            let rel = mat.entries.get(&f.id).map(|e| e.local_path.clone());
            DbItemRecord::from_drive_file(f, rel, 1_700_000_000, None)
        })
        .collect();
    let mut tokens = BTreeMap::new();
    tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), "50001".to_string());

    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("scale_50k.db");
    let mut db = SyncDb::open(&db_path)?;
    db.commit_sync_state_tx(&records, &sds, &tokens)?;

    let t_q1 = Instant::now();
    let by_parent = db.search_query("'d_0010' in parents and trashed = false")?;
    let q1_us = t_q1.elapsed().as_micros();

    let t_q2 = Instant::now();
    let by_prop =
        db.search_query("appProperties has { key='env' and value='prod' } and starred = true")?;
    let q2_us = t_q2.elapsed().as_micros();

    let ok = mat.entries.len() == total
        && mat.is_bijective()
        && by_parent.len() == 99
        && by_prop.len() == 99;
    Ok((
        ok,
        format!(
            "entries={}, bijective={}, mat={:.1}ms, q_parent={}({}us), q_appProp={}({}us)",
            mat.entries.len(),
            mat.is_bijective(),
            mat_ms,
            by_parent.len(),
            q1_us,
            by_prop.len(),
            q2_us
        ),
    ))
}

fn eval_126_pass7_enterprise_governance_e2e() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ent", "Enterprise").with_role(SharedDriveRole::Organizer),
    );
    server.seed_file(
        DriveFile::folder("d_legal", "Legal").with_drive("sd_ent"),
        Vec::new(),
    );
    for i in 0..5 {
        server.seed_file(
            DriveFile::regular(format!("f_ent_{i}"), format!("Contract_{i}.pdf"), "")
                .with_mime_type("application/pdf")
                .with_parent("d_legal")
                .with_drive("sd_ent")
                .with_modified_time(format!("2026-0{}-15T10:00:00Z", i + 1))
                .with_starred(i == 0)
                .with_owners(vec!["legal@example.com".into()])
                .with_app_property("env", if i < 2 { "prod" } else { "archive" }),
            format!("enterprise-contract-body-{i}").into_bytes(),
        );
    }

    let tmp = TempDir::new()?;
    let root = tmp.path().join("ent");
    let db_path = root.join(".gdrive-sync.db");
    let cfg = SyncPlanConfig {
        max_delete_percent: Some(25),
        ..SyncPlanConfig::default()
    };
    let mut client = DiskSyncClient::open(&root, &db_path, fast_http(&server.base_url())?, cfg)?;
    client.sync_once()?;

    // 1. Sub-ms local `q=` search across SQLite WAL
    let prod_contracts = client.search_local(
        "'d_legal' in parents and appProperties has { key='env' and value='prod' } and 'legal@example.com' in owners and trashed = false",
    )?;
    // 2. Live Drive v3 sharing ACL grant, list, revoke
    let perm = client.grant_permission(
        "f_ent_0",
        &PermissionGrantRequest {
            permission_type: PermissionType::Domain,
            role: PermissionRole::Reader,
            email_address: None,
            domain: Some("example.com".into()),
            allow_file_discovery: Some(true),
        },
    )?;
    let perms_after_grant = client.list_permissions("f_ent_0")?.len();
    client.revoke_permission("f_ent_0", &perm.id)?;
    let perms_after_revoke = client.list_permissions("f_ent_0")?.len();

    // 3. Bit-rot injection + scrub --rehydrate auto-repair
    let target_disk = root.join("Shared Drives/Enterprise/Legal/Contract_0.pdf");
    let orig_md5 = md5_hex(b"enterprise-contract-body-0");
    fs::write(&target_disk, b"BIT-ROT-CORRUPTED-CONTRACT")?;
    let scrub_rep = client.scrub(&ScrubOptions {
        cas_dir: None,
        repair: true,
        rehydrate: true,
    })?;
    let repaired_md5 = md5_hex(&fs::read(&target_disk)?);

    // 4. Mass-delete circuit breaker trip on 3/6 (50% > 25%), then explicit override
    for i in 2..5 {
        server.trash_file(&format!("f_ent_{i}"));
    }
    let breaker_tripped = matches!(
        client.sync_once(),
        Err(GDriveError::MassDeleteCircuitBreaker { .. })
    );
    client.set_allow_mass_delete(true);
    client.sync_once()?;

    // 5. Trash restore with duplicate-name disambiguation!
    server.seed_file(
        DriveFile::regular("f_ent_2_new", "Contract_2.pdf", "")
            .with_mime_type("application/pdf")
            .with_parent("d_legal")
            .with_drive("sd_ent"),
        b"replacement-contract-2".to_vec(),
    );
    client.sync_once()?;
    let restored = client.restore_from_trash("f_ent_2")?;
    // Verify `evaluate_mass_delete_breaker` helper is clean on empty actions
    let clean_breaker = evaluate_mass_delete_breaker(&[], &[], Some(25), false)?;

    // Collect distinct file IDs verified
    let prod_ids: BTreeSet<String> = prod_contracts.iter().map(|r| r.file_id.clone()).collect();
    let expected_prod: BTreeSet<String> =
        ["f_ent_0".into(), "f_ent_1".into()].into_iter().collect();

    let ok = prod_ids == expected_prod
        && perms_after_grant == 1
        && perms_after_revoke == 0
        && scrub_rep.rehydrated_ids == vec!["f_ent_0"]
        && repaired_md5 == orig_md5
        && breaker_tripped
        && restored.file_id == "f_ent_2"
        && restored.restored_rel_path.contains("Contract_2")
        && clean_breaker.is_some_and(|b| !b.tripped);

    Ok((
        ok,
        format!(
            "q_prod={}, share=1->0, scrub_repaired={}, breaker_tripped={}, restored={}",
            prod_ids.len(),
            repaired_md5 == orig_md5,
            breaker_tripped,
            restored.restored_rel_path
        ),
    ))
}

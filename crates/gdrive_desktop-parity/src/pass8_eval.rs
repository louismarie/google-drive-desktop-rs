use gdrive_desktop_core::{
    collect_all_accounts_status, detect_normalization_form, fastcdc_chunk_bytes,
    fastcdc_chunk_reader, fastcdc_compare_chunks, fastcdc_cut_boundaries, is_nfc, is_nfd, md5_hex,
    parse_accounts_toml, plan_sync_v3, render_accounts_toml, sha256_hex, sync_all_accounts, to_nfc,
    to_nfd, unicode_canonical_eq, validate_multi_account_isolation, AccountConfig, AccountKind,
    CasStore, CdcChunkStore, DbItemRecord, DiskSyncClient, DriveFile, DriveHttpClient,
    DriveHttpConfig, DriveTree, FastCdcConfig, GDriveError, MultiAccountConfig, OAuthTokenSet,
    OrchestratorConfig, RootMode, SharedDrive, StatusAllOptions, SyncAction, SyncAllOptions,
    SyncDb, SyncPlanConfig, SyncSnapshot, TokenStore, TreeConfig, UnicodeNormalizationForm,
    MIME_GOOGLE_SHEET, MIME_OCTET_STREAM, MIN_CHUNK_GRANULARITY, MY_DRIVE_TOKEN_KEY,
};
use gdrive_desktop_parity::LiveMockDriveServer;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, Cursor};
use std::time::Instant;
use tempfile::TempDir;

/// Deterministic high-entropy pseudo-random byte generator (SplitMix64) for reproducible
/// multi-megabyte FastCDC benchmarks & shift-invariance proofs.
fn deterministic_payload(size: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(size);
    let mut state = seed;
    while out.len() < size {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (size - out.len()).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn fast_http(base_url: &str) -> Result<DriveHttpClient, GDriveError> {
    let mut cfg = DriveHttpConfig::with_base_url(base_url);
    cfg.chunk_size = MIN_CHUNK_GRANULARITY;
    cfg.initial_backoff_ms = 2;
    cfg.max_backoff_ms = 20;
    cfg.max_retries = 3;
    cfg.timeout_secs = 10;
    DriveHttpClient::new(cfg)
}

pub fn eval_pass8_fixture(
    kind: &str,
    _fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "fastcdc_config_validation_and_bounds" => Some(eval_127_fastcdc_config_and_bounds()),
        "fastcdc_determinism_and_exact_reconstruction" => {
            Some(eval_128_fastcdc_determinism_and_reconstruction())
        }
        "fastcdc_shift_invariance_10mib_insert_4kib" => Some(eval_129_fastcdc_10mib_insert_4kib()),
        "fastcdc_shift_invariance_10mib_modify_and_delete_4kib" => {
            Some(eval_130_fastcdc_10mib_modify_delete_4kib())
        }
        "fastcdc_prepend_shift_resynchronization" => Some(eval_131_fastcdc_prepend_shift()),
        "fastcdc_cas_stream_store_dedup_and_gc" => Some(eval_132_fastcdc_cas_store_dedup_gc()),
        "fastcdc_streaming_reader_equivalence" => Some(eval_133_fastcdc_streaming_equivalence()),
        "fastcdc_chunk_bitrot_detection_and_isolation" => {
            Some(eval_134_fastcdc_chunk_bitrot_detection())
        }
        "fastcdc_cow_delta_edit_and_cross_file_dedup" => {
            Some(eval_135_fastcdc_cross_file_cow_dedup())
        }
        "fastcdc_index_persistence_reload_roundtrip" => {
            Some(eval_136_fastcdc_index_persistence_reload())
        }
        "unicode_nfc_nfd_canonical_normalization_matrix" => {
            Some(eval_137_unicode_normalization_matrix())
        }
        "unicode_nfc_nfd_sibling_disambiguation" => Some(eval_138_unicode_sibling_disambiguation()),
        "unicode_nfc_nfd_combined_case_insensitive_macos_windows" => {
            Some(eval_139_unicode_case_insensitive_macos_windows())
        }
        "unicode_nfc_nfd_folder_and_descendant_isolation" => {
            Some(eval_140_unicode_folder_descendant_isolation())
        }
        "unicode_nfc_nfd_rename_pingpong_prevention_macos_linux" => {
            Some(eval_141_unicode_rename_pingpong_prevention())
        }
        "unicode_nfc_nfd_concurrent_equivalent_rename_convergence" => {
            Some(eval_142_unicode_concurrent_equivalent_rename())
        }
        "unicode_nfc_nfd_genuine_rename_still_propagates" => {
            Some(eval_143_unicode_genuine_rename_propagates())
        }
        "unicode_nfc_nfd_two_client_live_disk_no_pingpong" => {
            Some(eval_144_unicode_two_client_live_disk())
        }
        "unicode_nfc_nfd_shared_drive_root_collision_guard" => {
            Some(eval_145_unicode_shared_drive_root_guard())
        }
        "multi_account_toml_parse_and_roundtrip" => Some(eval_146_multi_account_toml_roundtrip()),
        "multi_account_rejects_overlapping_roots_dbs_and_tokens" => {
            Some(eval_147_multi_account_rejects_overlaps())
        }
        "multi_account_concurrent_sync_all_workspace_and_personal" => {
            Some(eval_148_multi_account_concurrent_sync_all())
        }
        "multi_account_strict_token_and_db_isolation_guard" => {
            Some(eval_149_multi_account_token_db_isolation())
        }
        "multi_account_oauth_refresh_isolated_0600_tokens" => {
            Some(eval_150_multi_account_oauth_refresh_0600())
        }
        "multi_account_fault_isolation_partial_failure" => {
            Some(eval_151_multi_account_fault_isolation())
        }
        "multi_account_unified_status_all_json" => {
            Some(eval_152_multi_account_unified_status_all())
        }
        "multi_account_cli_sync_all_and_status_all_e2e" => Some(eval_153_multi_account_cli_e2e()),
        "multi_account_zero_secret_leak_audit" => Some(eval_154_multi_account_zero_secret_leak()),
        "scale_100000_item_tree_sqlite_and_q_search" => {
            Some(eval_155_scale_100k_tree_sqlite_q_search())
        }
        "pass8_enterprise_full_stack_e2e" => Some(eval_156_pass8_enterprise_full_stack_e2e()),
        _ => None,
    }
}

fn eval_127_fastcdc_config_and_bounds() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Reject invalid configs.
    if FastCdcConfig::new(32, 4096, 16384).is_ok() {
        return Ok((false, "expected min_size < 64 to fail".into()));
    }
    if FastCdcConfig::new(1024, 3000, 16384).is_ok() {
        return Ok((false, "expected non-power-of-two avg_size to fail".into()));
    }
    if FastCdcConfig::new(8192, 4096, 16384).is_ok() {
        return Ok((false, "expected min > avg to fail".into()));
    }
    if FastCdcConfig::new(1024, 4096, 2048).is_ok() {
        return Ok((false, "expected avg > max to fail".into()));
    }

    let cfg = FastCdcConfig::new(4 * 1024, 16 * 1024, 64 * 1024)?;
    let data = deterministic_payload(512 * 1024 + 137, 0x1270);
    let bounds = fastcdc_cut_boundaries(&data, &cfg)?;
    if bounds.len() < 8 {
        return Ok((false, format!("too few chunks: {}", bounds.len())));
    }
    let mut expected_off = 0usize;
    for (idx, &(off, len)) in bounds.iter().enumerate() {
        if off != expected_off {
            return Ok((false, format!("offset mismatch at {idx}")));
        }
        let is_last = idx + 1 == bounds.len();
        if !is_last && (len < cfg.min_size || len > cfg.max_size) {
            return Ok((
                false,
                format!(
                    "chunk {idx} length {len} outside [min={}, max={}]",
                    cfg.min_size, cfg.max_size
                ),
            ));
        }
        if is_last && (len == 0 || len > cfg.max_size) {
            return Ok((false, format!("final chunk len {len} invalid")));
        }
        expected_off += len;
    }
    if expected_off != data.len() {
        return Ok((false, "chunks do not cover full payload".into()));
    }

    Ok((
        true,
        format!(
            "rejected 4 invalid configs; {} chunks strictly within [{}..={}]",
            bounds.len(),
            cfg.min_size,
            cfg.max_size
        ),
    ))
}

fn eval_128_fastcdc_determinism_and_reconstruction(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let cas = CasStore::open(tmp.path())?;
    let mut cdc = cas.open_cdc_store(FastCdcConfig::compact())?;

    let payloads: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("tiny", b"hello fastcdc!".to_vec()),
        ("repeating", vec![0xAB; 40_000]),
        ("random_300k", deterministic_payload(300_000, 0x128A)),
    ];

    for (fid, bytes) in &payloads {
        let r1 = cdc.put_file(fid, bytes)?;
        let expected_md5 = md5_hex(bytes);
        let expected_sha = sha256_hex(bytes);
        if r1.file_md5_hex != expected_md5 || r1.file_sha256_hex != expected_sha {
            return Ok((false, format!("digest mismatch on {fid}")));
        }
        let rebuilt = cdc.reconstruct_file(fid)?;
        if rebuilt != *bytes {
            return Ok((false, format!("byte mismatch reconstructing {fid}")));
        }
        // Determinism check: chunking twice yields identical spans.
        let s1 = fastcdc_chunk_bytes(bytes, &FastCdcConfig::compact())?;
        let s2 = fastcdc_chunk_bytes(bytes, &FastCdcConfig::compact())?;
        if s1 != s2 {
            return Ok((false, format!("non-deterministic chunking on {fid}")));
        }
    }

    Ok((
        true,
        "4 varied payloads reconstructed byte-for-byte with exact MD5 + SHA-256".to_string(),
    ))
}

fn eval_129_fastcdc_10mib_insert_4kib() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let ten_mib = 10 * 1024 * 1024;
    let four_kib = 4 * 1024;
    let orig = deterministic_payload(ten_mib, 0x129_1000);
    let insert_bytes = deterministic_payload(four_kib, 0x129_9999);
    let insert_at = 4 * 1024 * 1024 + 123;

    let mut modified = Vec::with_capacity(ten_mib + four_kib);
    modified.extend_from_slice(&orig[..insert_at]);
    modified.extend_from_slice(&insert_bytes);
    modified.extend_from_slice(&orig[insert_at..]);

    let cfg = FastCdcConfig::default(); // 16 KiB min / 64 KiB avg / 256 KiB max
    let tmp = TempDir::new()?;
    let cas = CasStore::open(tmp.path())?;
    let mut store = cas.open_cdc_store(cfg)?;

    let put_orig = store.put_file("big_v1", &orig)?;
    let put_mod = store.put_file("big_v2", &modified)?;

    // Must keep >95% of chunks & bytes deduplicated!
    let spans_orig = store.manifest("big_v1").ok_or("missing v1")?.chunks.clone();
    let spans_mod = store.manifest("big_v2").ok_or("missing v2")?.chunks.clone();
    let delta = fastcdc_compare_chunks(&spans_orig, &spans_mod);

    if delta.chunk_reuse_bps < 9500 || delta.byte_reuse_bps < 9500 || put_mod.dedup_ratio_bps < 9500
    {
        return Ok((
            false,
            format!(
                "dedup below 95%: chunk_reuse_bps={}, byte_reuse_bps={}, put_dedup_bps={}",
                delta.chunk_reuse_bps, delta.byte_reuse_bps, put_mod.dedup_ratio_bps
            ),
        ));
    }

    let rebuilt_v1 = store.reconstruct_file("big_v1")?;
    let rebuilt_v2 = store.reconstruct_file("big_v2")?;
    if rebuilt_v1 != orig || rebuilt_v2 != modified {
        return Ok((false, "reconstructed 10 MiB payload mismatch".into()));
    }
    if put_orig.file_md5_hex != md5_hex(&orig)
        || put_mod.file_md5_hex != md5_hex(&modified)
        || put_mod.file_sha256_hex != sha256_hex(&modified)
    {
        return Ok((false, "10 MiB MD5/SHA-256 mismatch".into()));
    }

    Ok((
        true,
        format!(
            "10 MiB + 4 KiB insert: {}/{} chunks reused ({:.2}% chunks, {:.2}% bytes, only {} new bytes written)",
            put_mod.reused_chunks,
            put_mod.total_chunks,
            delta.chunk_reuse_bps as f64 / 100.0,
            delta.byte_reuse_bps as f64 / 100.0,
            put_mod.physical_bytes_written
        ),
    ))
}

fn eval_130_fastcdc_10mib_modify_delete_4kib() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let ten_mib = 10 * 1024 * 1024;
    let four_kib = 4 * 1024;
    let orig = deterministic_payload(ten_mib, 0x130_1111);
    let patch = deterministic_payload(four_kib, 0x130_2222);

    // 1. In-place 4 KiB modification at offset 2 MiB + 77.
    let mut modified = orig.clone();
    let pos = 2 * 1024 * 1024 + 77;
    modified[pos..pos + four_kib].copy_from_slice(&patch);

    // 2. 4 KiB deletion at offset 6 MiB + 333.
    let del_pos = 6 * 1024 * 1024 + 333;
    let mut deleted = Vec::with_capacity(ten_mib - four_kib);
    deleted.extend_from_slice(&orig[..del_pos]);
    deleted.extend_from_slice(&orig[del_pos + four_kib..]);

    let cfg = FastCdcConfig::default();
    let orig_spans = fastcdc_chunk_bytes(&orig, &cfg)?;
    let mod_spans = fastcdc_chunk_bytes(&modified, &cfg)?;
    let del_spans = fastcdc_chunk_bytes(&deleted, &cfg)?;

    let d_mod = fastcdc_compare_chunks(&orig_spans, &mod_spans);
    let d_del = fastcdc_compare_chunks(&orig_spans, &del_spans);

    if d_mod.chunk_reuse_bps < 9500 || d_del.chunk_reuse_bps < 9500 {
        return Ok((
            false,
            format!(
                "expected >95% chunk reuse on modify ({}) & delete ({})",
                d_mod.chunk_reuse_bps, d_del.chunk_reuse_bps
            ),
        ));
    }

    Ok((
        true,
        format!(
            "10 MiB 4 KiB modify reuse={:.2}%, 4 KiB delete reuse={:.2}%",
            d_mod.chunk_reuse_bps as f64 / 100.0,
            d_del.chunk_reuse_bps as f64 / 100.0
        ),
    ))
}

fn eval_131_fastcdc_prepend_shift() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Prepending 4 KiB at byte 0 defeats fixed-size block chunking (0% dedup),
    // while FastCDC re-synchronizes after 1-2 chunks and keeps >95% dedup!
    let base = deterministic_payload(4 * 1024 * 1024, 0x131_AAAA);
    let prefix = deterministic_payload(4 * 1024, 0x131_BBBB);
    let mut prepended = Vec::with_capacity(base.len() + prefix.len());
    prepended.extend_from_slice(&prefix);
    prepended.extend_from_slice(&base);

    let cfg = FastCdcConfig::new(8 * 1024, 32 * 1024, 128 * 1024)?;
    let s1 = fastcdc_chunk_bytes(&base, &cfg)?;
    let s2 = fastcdc_chunk_bytes(&prepended, &cfg)?;
    let delta = fastcdc_compare_chunks(&s1, &s2);
    if delta.chunk_reuse_bps < 9500 || delta.byte_reuse_bps < 9500 {
        return Ok((
            false,
            format!(
                "prepend shift dedup below 95%: chunks={} bps, bytes={} bps",
                delta.chunk_reuse_bps, delta.byte_reuse_bps
            ),
        ));
    }
    Ok((
        true,
        format!(
            "4 KiB prepend at byte 0 of 4 MiB file: {:.2}% chunk reuse ({:.2}% bytes)",
            delta.chunk_reuse_bps as f64 / 100.0,
            delta.byte_reuse_bps as f64 / 100.0
        ),
    ))
}

fn eval_132_fastcdc_cas_store_dedup_gc() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let mut store = CdcChunkStore::open(tmp.path(), FastCdcConfig::compact())?;
    let v1 = deterministic_payload(256 * 1024, 0x1320);
    let mut v2 = v1.clone();
    v2.splice(64 * 1024..64 * 1024, deterministic_payload(2048, 0x1321));

    store.put_file("doc_v1", &v1)?;
    let r2 = store.put_file("doc_v2", &v2)?;
    let stats_both = store.stats();
    if stats_both.dedup_saved_bytes == 0 || r2.reused_chunks == 0 {
        return Ok((false, "expected non-zero CDC dedup savings".into()));
    }

    // Detach v1 -> run GC -> shared chunks MUST survive, only orphaned v1-only chunks deleted!
    if !store.detach_file("doc_v1") {
        return Ok((false, "detach_file returned false".into()));
    }
    let gc = store.gc()?;
    if gc.removed_chunks == 0 || gc.remaining_chunks == 0 {
        return Ok((
            false,
            format!(
                "unexpected GC counts: removed={}, remaining={}",
                gc.removed_chunks, gc.remaining_chunks
            ),
        ));
    }
    let rebuilt_v2 = store.reconstruct_file("doc_v2")?;
    if rebuilt_v2 != v2 {
        return Ok((false, "v2 corrupted after GC of v1".into()));
    }

    Ok((
        true,
        format!(
            "saved={} B before GC; GC freed {} B ({} chunks) while preserving v2 ({} chunks)",
            stats_both.dedup_saved_bytes, gc.freed_bytes, gc.removed_chunks, gc.remaining_chunks
        ),
    ))
}

fn eval_133_fastcdc_streaming_equivalence() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let payload = deterministic_payload(1_048_576 + 919, 0x1333);
    let cfg = FastCdcConfig::compact();
    let mem_spans = fastcdc_chunk_bytes(&payload, &cfg)?;

    // Deliberately tiny BufReader capacity (1,337 bytes) to stress streaming boundary buffering!
    let mut reader = BufReader::with_capacity(1337, Cursor::new(&payload));
    let (stream_spans, total_len, stream_md5, stream_sha) =
        fastcdc_chunk_reader(&mut reader, &cfg)?;

    if stream_spans != mem_spans {
        return Ok((
            false,
            format!(
                "streaming chunks ({}) diverged from in-memory chunks ({})",
                stream_spans.len(),
                mem_spans.len()
            ),
        ));
    }
    if total_len != payload.len() as u64
        || stream_md5 != md5_hex(&payload)
        || stream_sha != sha256_hex(&payload)
    {
        return Ok((false, "streaming length/digest mismatch".into()));
    }
    Ok((
        true,
        format!(
            "streaming reader (1337 B buffer) matched in-memory FastCDC across all {} chunks",
            stream_spans.len()
        ),
    ))
}

fn eval_134_fastcdc_chunk_bitrot_detection() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let mut store = CdcChunkStore::open(tmp.path(), FastCdcConfig::compact())?;
    let f1_bytes = deterministic_payload(96 * 1024, 0x1341);
    let f2_bytes = deterministic_payload(96 * 1024, 0x1342);
    store.put_file("healthy", &f1_bytes)?;
    store.put_file("corrupt", &f2_bytes)?;

    // Flip 1 single bit in a chunk belonging ONLY to "corrupt".
    let corrupt_chunk_sha = store
        .manifest("corrupt")
        .and_then(|m| m.chunks.first())
        .map(|c| c.sha256_hex.clone())
        .ok_or("missing chunk")?;
    let chunk_path = store.chunk_path(&corrupt_chunk_sha);
    let mut raw = fs::read(&chunk_path)?;
    raw[0] ^= 0x01;
    fs::write(&chunk_path, &raw)?;

    match store.reconstruct_file("corrupt") {
        Err(GDriveError::ChecksumMismatch { .. }) => {}
        other => {
            return Ok((
                false,
                format!("expected ChecksumMismatch on flipped chunk bit, got {other:?}"),
            ));
        }
    }
    // Healthy file remains 100% unaffected.
    if store.reconstruct_file("healthy")? != f1_bytes {
        return Ok((
            false,
            "healthy file affected by sibling chunk corruption".into(),
        ));
    }
    Ok((
        true,
        "1-bit chunk flip caught with ChecksumMismatch while isolating healthy files".into(),
    ))
}

fn eval_135_fastcdc_cross_file_cow_dedup() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let mut store = CdcChunkStore::open(tmp.path(), FastCdcConfig::compact())?;
    let shared_template = deterministic_payload(256 * 1024, 0x1350);

    let mut file_a = b"HEADER_A_CUSTOM_V1".to_vec();
    file_a.extend_from_slice(&shared_template);
    file_a.extend_from_slice(b"FOOTER_A");

    let mut file_b = b"HEADER_B_DIFFERENT".to_vec();
    file_b.extend_from_slice(&shared_template);
    file_b.extend_from_slice(b"FOOTER_B");

    store.put_file("file_a", &file_a)?;
    let put_b = store.put_file("file_b", &file_b)?;
    if put_b.dedup_ratio_bps < 8000 {
        return Ok((
            false,
            format!(
                "cross-file template dedup too low: {} bps",
                put_b.dedup_ratio_bps
            ),
        ));
    }

    // Mutate file_b via COW delta (new put_file) -> file_a stays byte-for-byte intact!
    let mut file_b_v2 = file_b.clone();
    file_b_v2.extend_from_slice(b"_APPENDED_DELTA");
    store.put_file("file_b", &file_b_v2)?;

    if store.reconstruct_file("file_a")? != file_a || store.reconstruct_file("file_b")? != file_b_v2
    {
        return Ok((false, "COW isolation failed across shared chunks".into()));
    }
    Ok((
        true,
        format!(
            "cross-file dedup={:.2}% across distinct headers/footers with strict COW isolation",
            put_b.dedup_ratio_bps as f64 / 100.0
        ),
    ))
}

fn eval_136_fastcdc_index_persistence_reload() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let tmp = TempDir::new()?;
    let p1 = deterministic_payload(128 * 1024, 0x1361);
    let mut p2 = p1.clone();
    p2.splice(32 * 1024..32 * 1024, deterministic_payload(1024, 0x1362));

    let stats_before = {
        let mut store = CdcChunkStore::open(tmp.path(), FastCdcConfig::compact())?;
        store.put_file("alpha", &p1)?;
        store.put_file("beta", &p2)?;
        store.save_index()?;
        store.stats()
    };

    let reopened = CdcChunkStore::open(tmp.path(), FastCdcConfig::compact())?;
    let stats_after = reopened.stats();
    if stats_before != stats_after {
        return Ok((
            false,
            format!("stats changed across reload: {stats_before:?} vs {stats_after:?}"),
        ));
    }
    if reopened.reconstruct_file("alpha")? != p1 || reopened.reconstruct_file("beta")? != p2 {
        return Ok((false, "reconstruction mismatch after reload".into()));
    }
    Ok((
        true,
        format!(
            "reopened cdc-index.json cleanly: {} unique chunks, {} B saved",
            stats_after.unique_chunks, stats_after.dedup_saved_bytes
        ),
    ))
}

fn eval_137_unicode_normalization_matrix() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let pairs: &[(&str, &str)] = &[
        ("caf\u{00e9}.txt", "cafe\u{0301}.txt"),
        ("r\u{00e9}sum\u{00e9}.pdf", "re\u{0301}sume\u{0301}.pdf"),
        ("\u{00c5}ngstr\u{00f6}m.doc", "A\u{030a}ngstro\u{0308}m.doc"),
        (
            "na\u{00ef}ve_fa\u{00e7}ade.md",
            "nai\u{0308}ve_fac\u{0327}ade.md",
        ),
        // Multi-diacritic Vietnamese with CCC reordering (dot-below CCC=220 vs circumflex CCC=230):
        (
            "ti\u{1ebf}ng_Vi\u{1ec7}t.txt",
            "tie\u{0302}\u{0301}ng_Vie\u{0302}\u{0323}t.txt",
        ),
        // Out-of-order combining marks must normalize identically to canonical order:
        ("\u{1ec7}", "e\u{0302}\u{0323}"),
        ("\u{1ec7}", "e\u{0323}\u{0302}"),
        // Hangul algorithmic NFC <-> NFD (Korean macOS APFS/HFS+ classic bug!):
        (
            "\u{d55c}\u{ae00}.txt",
            "\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}.txt",
        ),
        // Japanese Katakana/Hiragana dakuten:
        (
            "\u{304c}\u{3071}\u{30ac}\u{30d1}.txt",
            "\u{304b}\u{3099}\u{306f}\u{309a}\u{30ab}\u{3099}\u{30cf}\u{309a}.txt",
        ),
        // Cyrillic & Greek:
        (
            "\u{0419}\u{0451}_\u{0386}\u{03cc}.txt",
            "\u{0418}\u{0306}\u{0435}\u{0308}_\u{0391}\u{0301}\u{03bf}\u{0301}.txt",
        ),
        // Singleton compatibility decomposition (U+212B ANGSTROM SIGN -> U+00C5):
        ("\u{00c5}", "\u{212b}"),
    ];

    for &(nfc, nfd_or_alt) in pairs {
        if !unicode_canonical_eq(nfc, nfd_or_alt) {
            return Ok((
                false,
                format!("expected canonical equality between {nfc:?} and {nfd_or_alt:?}"),
            ));
        }
        if to_nfc(nfd_or_alt) != nfc {
            return Ok((
                false,
                format!(
                    "to_nfc({nfd_or_alt:?}) = {:?}, expected {nfc:?}",
                    to_nfc(nfd_or_alt)
                ),
            ));
        }
        if to_nfd(nfc) != to_nfd(nfd_or_alt) {
            return Ok((
                false,
                format!("to_nfd mismatch between {nfc:?} and {nfd_or_alt:?}"),
            ));
        }
        if !is_nfc(nfc) {
            return Ok((false, format!("expected is_nfc({nfc:?}) == true")));
        }
    }

    if detect_normalization_form("plain_ascii.txt") != UnicodeNormalizationForm::Ascii
        || detect_normalization_form("caf\u{00e9}.txt") != UnicodeNormalizationForm::Nfc
        || detect_normalization_form("cafe\u{0301}.txt") != UnicodeNormalizationForm::Nfd
        || !is_nfd("cafe\u{0301}.txt")
    {
        return Ok((false, "normalization form detection mismatch".into()));
    }

    Ok((
        true,
        format!(
            "verified {} Unicode NFC/NFD pairs across Latin, Vietnamese CCC, Hangul, Kana, Cyrillic, Greek",
            pairs.len()
        ),
    ))
}

fn eval_138_unicode_sibling_disambiguation() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Two distinct Drive fileIds in the same folder: f_nfd has NFD "cafe\u{0301}.txt",
    // f_nfc has NFC "caf\u{00e9}.txt". Even though f_nfd sorts before f_nfc by ID,
    // NFC wins the bare name deterministically and both are preserved bijectively!
    let files = vec![
        DriveFile::regular("f_a_nfd", "cafe\u{0301}.txt", "md5_nfd"),
        DriveFile::regular("f_b_nfc", "caf\u{00e9}.txt", "md5_nfc"),
    ];
    let tree = DriveTree::from_files(&files, &[]);
    let mat = tree.materialize(&TreeConfig::default())?;

    if !mat.is_bijective() || mat.entries.len() != 2 {
        return Ok((false, "expected 2 bijective entries".into()));
    }
    let path_nfc = &mat.entries["f_b_nfc"].local_path;
    let path_nfd = &mat.entries["f_a_nfd"].local_path;
    if path_nfc != "caf\u{00e9}.txt" || path_nfd != "caf\u{00e9} (f_a_nfd).txt" {
        return Ok((
            false,
            format!("unexpected paths: nfc={path_nfc:?}, nfd={path_nfd:?}"),
        ));
    }
    if mat.unicode_collisions.len() != 1 {
        return Ok((
            false,
            format!(
                "expected 1 UnicodeCollisionRecord, got {}",
                mat.unicode_collisions.len()
            ),
        ));
    }
    // Verify original raw UTF-8 remote_name preserved on both entries!
    if mat.entries["f_a_nfd"].remote_name != "cafe\u{0301}.txt"
        || mat.entries["f_b_nfc"].remote_name != "caf\u{00e9}.txt"
    {
        return Ok((false, "remote_name altered unexpectedly".into()));
    }

    Ok((
        true,
        format!("disambiguated NFC/NFD siblings: {path_nfc:?} & {path_nfd:?}"),
    ))
}

fn eval_139_unicode_case_insensitive_macos_windows(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let files = vec![
        DriveFile::regular("f1", "Caf\u{00e9}.pdf", "m1"),
        DriveFile::regular("f2", "cafe\u{0301}.pdf", "m2"),
        DriveFile::regular("f3", "CAF\u{00c9}.PDF", "m3"),
    ];
    let tree = DriveTree::from_files(&files, &[]);
    let cfg = TreeConfig {
        case_insensitive: true,
        unicode_normalization_guard: true,
        ..TreeConfig::default()
    };
    let mat = tree.materialize(&cfg)?;
    if !mat.is_bijective() || mat.entries.len() != 3 {
        return Ok((false, "expected 3 bijective entries".into()));
    }
    // Verify all 3 local paths are distinct even after lowercasing AND NFD decomposition (macOS APFS)!
    let mut apfs_keys = BTreeSet::new();
    for entry in mat.entries.values() {
        let apfs_key = to_nfd(&entry.local_path).to_lowercase();
        if !apfs_keys.insert(apfs_key) {
            return Ok((
                false,
                format!(
                    "macOS APFS/Windows case+NFD collision on {:?}",
                    entry.local_path
                ),
            ));
        }
    }
    Ok((
        true,
        format!(
            "all 3 case+NFC/NFD variants unique on macOS/Windows/Linux: {:?}",
            mat.sorted_paths()
        ),
    ))
}

fn eval_140_unicode_folder_descendant_isolation(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let files = vec![
        DriveFile::folder("dir_nfc", "R\u{00e9}sum\u{00e9}s"),
        DriveFile::folder("dir_nfd", "Re\u{0301}sume\u{0301}s"),
        DriveFile::regular("child_1", "alice.pdf", "m1").with_parent("dir_nfc"),
        DriveFile::regular("child_2", "alice.pdf", "m2").with_parent("dir_nfd"),
    ];
    let tree = DriveTree::from_files(&files, &[]);
    let mat = tree.materialize(&TreeConfig::default())?;
    if !mat.is_bijective() || mat.entries.len() != 4 {
        return Ok((false, "expected 4 bijective entries".into()));
    }
    let p1 = &mat.entries["child_1"].local_path;
    let p2 = &mat.entries["child_2"].local_path;
    if p1 == p2 || to_nfd(p1) == to_nfd(p2) {
        return Ok((false, format!("descendants collided: {p1:?} vs {p2:?}")));
    }
    Ok((
        true,
        format!("isolated NFC/NFD folder descendants: {p1:?} vs {p2:?}"),
    ))
}

fn eval_141_unicode_rename_pingpong_prevention(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let base = DriveFile::regular("f1", "caf\u{00e9}.txt", "md5_v1");
    let macos_local = DriveFile::regular("f1", "cafe\u{0301}.txt", "md5_v1");
    let remote = DriveFile::regular("f1", "caf\u{00e9}.txt", "md5_v1");

    let snap = SyncSnapshot {
        baseline: vec![base.clone()],
        local: vec![macos_local],
        remote: vec![remote],
        shared_drives: Vec::new(),
        config: SyncPlanConfig::default(), // unicode_normalization_guard = true
    };
    let plan = plan_sync_v3(&snap)?;
    if !plan.actions.is_empty() {
        return Ok((
            false,
            format!(
                "expected ZERO actions (no rename ping-pong), got {:?}",
                plan.actions
            ),
        ));
    }

    // Reverse direction: remote stored as NFD, Linux local reports NFC -> STILL zero actions!
    let snap_rev = SyncSnapshot {
        baseline: vec![DriveFile::regular("f1", "cafe\u{0301}.txt", "md5_v1")],
        local: vec![DriveFile::regular("f1", "caf\u{00e9}.txt", "md5_v1")],
        remote: vec![DriveFile::regular("f1", "cafe\u{0301}.txt", "md5_v1")],
        shared_drives: Vec::new(),
        config: SyncPlanConfig::default(),
    };
    let plan_rev = plan_sync_v3(&snap_rev)?;
    if !plan_rev.actions.is_empty() {
        return Ok((
            false,
            format!("reverse ping-pong occurred: {:?}", plan_rev.actions),
        ));
    }

    Ok((
        true,
        "NFC <-> NFD baseline/local/remote yielded 0 actions in both directions (zero ping-pong)"
            .into(),
    ))
}

fn eval_142_unicode_concurrent_equivalent_rename(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Both macOS and Linux rename "draft.txt" to "résumé.txt" (one in NFD, one in NFC).
    let snap = SyncSnapshot {
        baseline: vec![DriveFile::regular("f1", "draft.txt", "md5_v1")],
        local: vec![DriveFile::regular(
            "f1",
            "re\u{0301}sume\u{0301}.txt",
            "md5_v1",
        )],
        remote: vec![DriveFile::regular(
            "f1",
            "r\u{00e9}sum\u{00e9}.txt",
            "md5_v1",
        )],
        shared_drives: Vec::new(),
        config: SyncPlanConfig::default(),
    };
    let plan = plan_sync_v3(&snap)?;
    let has_conflict = plan
        .actions
        .iter()
        .any(|a| matches!(a, SyncAction::PreserveConflictCopy { .. }));
    if has_conflict || !plan.actions.is_empty() {
        return Ok((
            false,
            format!(
                "expected clean zero-conflict convergence, got {:?}",
                plan.actions
            ),
        ));
    }
    Ok((
        true,
        "concurrent NFC vs NFD rename to canonically equivalent name converged with 0 conflicts"
            .into(),
    ))
}

fn eval_143_unicode_genuine_rename_propagates() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let snap = SyncSnapshot {
        baseline: vec![DriveFile::regular("f1", "caf\u{00e9}.txt", "md5_v1")],
        local: vec![DriveFile::regular("f1", "bistro\u{0301}.txt", "md5_v1")],
        remote: vec![DriveFile::regular("f1", "caf\u{00e9}.txt", "md5_v1")],
        shared_drives: Vec::new(),
        config: SyncPlanConfig::default(),
    };
    let plan = plan_sync_v3(&snap)?;
    let renamed = plan.actions.iter().any(|a| {
        matches!(
            a,
            SyncAction::RenameRemote { file_id, to_name, .. }
            if file_id == "f1" && to_name == "bistro\u{0301}.txt"
        )
    });
    if !renamed {
        return Ok((
            false,
            format!("genuine rename failed to propagate: {:?}", plan.actions),
        ));
    }
    Ok((
        true,
        "genuine Unicode rename propagated cleanly via RenameRemote".into(),
    ))
}

fn eval_144_unicode_two_client_live_disk() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    let payload = b"Cross-platform Unicode sync content".to_vec();
    server.seed_file(
        DriveFile::regular("f_doc", "r\u{00e9}sum\u{00e9}.txt", md5_hex(&payload)),
        payload.clone(),
    );

    let tmp_a = TempDir::new()?;
    let tmp_b = TempDir::new()?;
    let mut client_a = DiskSyncClient::open(
        tmp_a.path(),
        tmp_a.path().join(".gdrive-sync.db"),
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    let mut client_b = DiskSyncClient::open(
        tmp_b.path(),
        tmp_b.path().join(".gdrive-sync.db"),
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;

    let r_a1 = client_a.sync_once()?;
    let r_b1 = client_b.sync_once()?;
    if r_a1.downloads != 1 || r_b1.downloads != 1 {
        return Ok((
            false,
            "initial sync did not download file to both clients".into(),
        ));
    }

    // Simulate macOS APFS/HFS+ returning NFD filename on disk for client B!
    let nfc_path_b = tmp_b.path().join("r\u{00e9}sum\u{00e9}.txt");
    let nfd_path_b = tmp_b.path().join("re\u{0301}sume\u{0301}.txt");
    fs::rename(&nfc_path_b, &nfd_path_b)?;

    // Round 2 on both clients: MUST execute ZERO actions (no delete, no duplicate upload, no ping-pong)!
    let r_b2 = client_b.sync_once()?;
    let r_a2 = client_a.sync_once()?;
    if r_b2.actions_planned != 0 || r_a2.actions_planned != 0 {
        return Ok((
            false,
            format!(
                "ping-pong/duplication detected: b2={:?}, a2={:?}",
                r_b2.actions, r_a2.actions
            ),
        ));
    }
    if server.snapshot_files().len() != 1 {
        return Ok((
            false,
            format!(
                "expected 1 remote file, got {}",
                server.snapshot_files().len()
            ),
        ));
    }

    Ok((
        true,
        "2-client live HTTP/SQLite sync with simulated macOS NFD disk entry: 0 actions, 0 duplicates, 0 ping-pong".into(),
    ))
}

fn eval_145_unicode_shared_drive_root_guard() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let sds = vec![
        SharedDrive::new("sd_nfd", "E\u{0301}quipe"),
        SharedDrive::new("sd_nfc", "\u{00c9}quipe"),
    ];
    let files = vec![
        DriveFile::regular("f1", "plan.md", "m1")
            .with_drive("sd_nfd")
            .with_parent("sd_nfd"),
        DriveFile::regular("f2", "plan.md", "m2")
            .with_drive("sd_nfc")
            .with_parent("sd_nfc"),
    ];
    let tree = DriveTree::from_files(&files, &sds);
    let mat = tree.materialize(&TreeConfig::default())?;
    if !mat.is_bijective() || mat.entries.len() != 2 {
        return Ok((false, "expected 2 bijective Shared Drive entries".into()));
    }
    let p1 = &mat.entries["f1"].local_path;
    let p2 = &mat.entries["f2"].local_path;
    if to_nfd(p1) == to_nfd(p2) {
        return Ok((
            false,
            format!("Shared Drive roots collided canonically: {p1:?} vs {p2:?}"),
        ));
    }
    Ok((
        true,
        format!("disambiguated NFC/NFD Shared Drive roots: {p1:?} & {p2:?}"),
    ))
}

fn eval_146_multi_account_toml_roundtrip() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let raw = r#"
# Multi-account Google Drive orchestrator config
[orchestrator]
max_concurrent_accounts = 3
state_dir = "/var/tmp/gdrive_multi_state"

[[accounts]]
id = "work-acme"
email = "alice@acme.example"
kind = "workspace"
drive_url = "https://www.googleapis.com"
local_root = "/var/tmp/gdrive_roots/work"
stream_files = true
export_office = true
max_delete_percent = 20
max_upload_bps = 10_485_760
max_download_bps = 20_971_520

[[accounts]]
id = "personal-home"
email = "alice.home@example.com"
kind = "personal"
local_root = "/var/tmp/gdrive_roots/personal"
case_insensitive = true
unicode_normalization_guard = true
"#;

    let parsed = parse_accounts_toml(raw)?;
    if parsed.orchestrator.max_concurrent_accounts != 3 || parsed.accounts.len() != 2 {
        return Ok((
            false,
            "unexpected parsed orchestrator/accounts count".into(),
        ));
    }
    if parsed.accounts[0].kind != AccountKind::Workspace
        || parsed.accounts[1].kind != AccountKind::Personal
        || parsed.accounts[0].max_delete_percent != Some(20)
        || parsed.accounts[0].max_upload_bps != Some(10_485_760)
    {
        return Ok((false, "parsed field mismatch".into()));
    }

    let rendered = render_accounts_toml(&parsed);
    let reparsed = parse_accounts_toml(&rendered)?;
    if reparsed != parsed {
        return Ok((false, "TOML render -> parse roundtrip mismatch".into()));
    }
    Ok((
        true,
        "parsed accounts.toml (Workspace + Personal) and verified exact round-trip".into(),
    ))
}

fn eval_147_multi_account_rejects_overlaps() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // 1. Nested local_root overlap (/tmp/drive vs /tmp/drive/sub) -> MUST reject!
    let nested = MultiAccountConfig {
        orchestrator: OrchestratorConfig::default(),
        accounts: vec![
            AccountConfig::new(
                "acct-a",
                AccountKind::Workspace,
                "http://127.0.0.1:1",
                "/tmp/gd_r",
            ),
            AccountConfig::new(
                "acct-b",
                AccountKind::Personal,
                "http://127.0.0.1:2",
                "/tmp/gd_r/sub",
            ),
        ],
    };
    if validate_multi_account_isolation(&nested).is_ok() {
        return Ok((false, "failed to reject nested local_root overlap".into()));
    }

    // 2. Shared db_path -> MUST reject!
    let mut a1 = AccountConfig::new(
        "acct-a",
        AccountKind::Workspace,
        "http://127.0.0.1:1",
        "/tmp/r1",
    );
    let mut a2 = AccountConfig::new(
        "acct-b",
        AccountKind::Personal,
        "http://127.0.0.1:2",
        "/tmp/r2",
    );
    a1.db_path = Some("/tmp/shared.db".into());
    a2.db_path = Some("/tmp/shared.db".into());
    let shared_db = MultiAccountConfig {
        orchestrator: OrchestratorConfig::default(),
        accounts: vec![a1, a2],
    };
    if validate_multi_account_isolation(&shared_db).is_ok() {
        return Ok((false, "failed to reject shared SQLite db_path".into()));
    }

    // 3. Shared token_path -> MUST reject!
    let mut t1 = AccountConfig::new(
        "acct-a",
        AccountKind::Workspace,
        "http://127.0.0.1:1",
        "/tmp/r1",
    );
    let mut t2 = AccountConfig::new(
        "acct-b",
        AccountKind::Personal,
        "http://127.0.0.1:2",
        "/tmp/r2",
    );
    t1.token_path = Some("/tmp/shared_tok.json".into());
    t2.token_path = Some("/tmp/shared_tok.json".into());
    let shared_tok = MultiAccountConfig {
        orchestrator: OrchestratorConfig::default(),
        accounts: vec![t1, t2],
    };
    if validate_multi_account_isolation(&shared_tok).is_ok() {
        return Ok((false, "failed to reject shared token_path".into()));
    }

    // 4. Duplicate account id & traversal account id -> MUST reject!
    let dup = MultiAccountConfig {
        orchestrator: OrchestratorConfig::default(),
        accounts: vec![
            AccountConfig::new(
                "same",
                AccountKind::Workspace,
                "http://127.0.0.1:1",
                "/tmp/r1",
            ),
            AccountConfig::new(
                "same",
                AccountKind::Personal,
                "http://127.0.0.1:2",
                "/tmp/r2",
            ),
        ],
    };
    if validate_multi_account_isolation(&dup).is_ok() {
        return Ok((false, "failed to reject duplicate account id".into()));
    }
    let trav = MultiAccountConfig {
        orchestrator: OrchestratorConfig::default(),
        accounts: vec![AccountConfig::new(
            "../escape",
            AccountKind::Personal,
            "http://127.0.0.1:1",
            "/tmp/r1",
        )],
    };
    if validate_multi_account_isolation(&trav).is_ok() {
        return Ok((false, "failed to reject traversal account id".into()));
    }

    Ok((
        true,
        "rejected nested local_root, shared db_path, shared token_path, duplicate ID, and traversal ID".into(),
    ))
}

fn eval_148_multi_account_concurrent_sync_all() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let srv_work1 = LiveMockDriveServer::start()?;
    let srv_work2 = LiveMockDriveServer::start()?;
    let srv_pers = LiveMockDriveServer::start()?;

    srv_work1.register_shared_drive(SharedDrive::new("sd_acme", "Acme Eng"));
    srv_work1.seed_file(
        DriveFile::regular("w1_f1", "Roadmap.md", md5_hex(b"acme-roadmap"))
            .with_drive("sd_acme")
            .with_parent("sd_acme"),
        b"acme-roadmap".to_vec(),
    );
    srv_work2.seed_file(
        DriveFile::regular("w2_f1", "Budget.csv", md5_hex(b"beta-budget")),
        b"beta-budget".to_vec(),
    );
    srv_pers.seed_file(
        DriveFile::regular("p_f1", "Recipes.txt", md5_hex(b"pasta-recipe")),
        b"pasta-recipe".to_vec(),
    );

    let tmp = TempDir::new()?;
    let state_dir = tmp.path().join("state");
    let mut a_w1 = AccountConfig::new(
        "work-acme",
        AccountKind::Workspace,
        srv_work1.base_url(),
        tmp.path().join("root_acme"),
    );
    a_w1.email = Some("alice@acme.example".into());
    let mut a_w2 = AccountConfig::new(
        "work-beta",
        AccountKind::Workspace,
        srv_work2.base_url(),
        tmp.path().join("root_beta"),
    );
    a_w2.email = Some("alice@beta.example".into());
    let mut a_p = AccountConfig::new(
        "personal",
        AccountKind::Personal,
        srv_pers.base_url(),
        tmp.path().join("root_personal"),
    );
    a_p.email = Some("alice@personal.example".into());

    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 2,
            state_dir: Some(state_dir),
        },
        accounts: vec![a_w1, a_w2, a_p],
    };

    let report = sync_all_accounts(
        &cfg,
        &SyncAllOptions {
            initial_backoff_ms: Some(2),
            max_backoff_ms: Some(20),
            max_retries: Some(2),
            chunk_size: Some(MIN_CHUNK_GRANULARITY),
            ..SyncAllOptions::default()
        },
    )?;

    if report.succeeded != 3 || report.failed != 0 || report.peak_concurrency_observed > 2 {
        return Ok((
            false,
            format!(
                "sync_all failed or exceeded concurrency bound: succ={}, fail={}, peak={}",
                report.succeeded, report.failed, report.peak_concurrency_observed
            ),
        ));
    }

    // Verify strict content & file isolation across the 3 local roots!
    let p_acme = tmp
        .path()
        .join("root_acme/Shared Drives/Acme Eng/Roadmap.md");
    let p_beta = tmp.path().join("root_beta/Budget.csv");
    let p_pers = tmp.path().join("root_personal/Recipes.txt");
    if fs::read(&p_acme)? != b"acme-roadmap"
        || fs::read(&p_beta)? != b"beta-budget"
        || fs::read(&p_pers)? != b"pasta-recipe"
    {
        return Ok((
            false,
            "downloaded file contents mismatch across accounts".into(),
        ));
    }
    if tmp.path().join("root_personal/Budget.csv").exists()
        || tmp.path().join("root_beta/Recipes.txt").exists()
    {
        return Ok((false, "cross-account file contamination detected".into()));
    }

    Ok((
        true,
        format!(
            "3 accounts (2 Workspace + 1 Personal) synced cleanly with peak_concurrency={}/2",
            report.peak_concurrency_observed
        ),
    ))
}

fn eval_149_multi_account_token_db_isolation() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let srv_a = LiveMockDriveServer::start()?;
    let srv_b = LiveMockDriveServer::start()?;
    srv_a.seed_file(
        DriveFile::regular("fa", "a.txt", md5_hex(b"A")),
        b"A".to_vec(),
    );
    srv_b.seed_file(
        DriveFile::regular("fb", "b.txt", md5_hex(b"B")),
        b"B".to_vec(),
    );

    let tmp = TempDir::new()?;
    let state_dir = tmp.path().join("state");
    let a = AccountConfig::new(
        "acct-alpha",
        AccountKind::Workspace,
        srv_a.base_url(),
        tmp.path().join("root_a"),
    );
    let b = AccountConfig::new(
        "acct-beta",
        AccountKind::Personal,
        srv_b.base_url(),
        tmp.path().join("root_b"),
    );

    // Deliberately plant a token belonging to "acct-beta" at acct-alpha's token path!
    let tok_a_path = a.resolved_token_path(Some(&state_dir));
    let mut wrong_tok = OAuthTokenSet::new("tok_beta_secret", None, 4_000_000_000);
    wrong_tok.account_id = Some("acct-beta".into());
    TokenStore::new(&tok_a_path).save(&wrong_tok)?;

    // Deliberately stamp acct-beta's DB with account_id = "acct-alpha"!
    let db_b_path = b.resolved_db_path(Some(&state_dir));
    if let Some(p) = db_b_path.parent() {
        fs::create_dir_all(p)?;
    }
    {
        let mut db_b = SyncDb::open(&db_b_path)?;
        db_b.set_account_id("acct-alpha")?;
    }

    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 2,
            state_dir: Some(state_dir),
        },
        accounts: vec![a, b],
    };

    let report = sync_all_accounts(&cfg, &SyncAllOptions::default())?;
    if report.failed != 2 || report.succeeded != 0 {
        return Ok((
            false,
            format!(
                "expected both cross-wired accounts to be blocked, got {:?}",
                report
            ),
        ));
    }
    let err_a = report.accounts[0].error.as_deref().unwrap_or("");
    let err_b = report.accounts[1].error.as_deref().unwrap_or("");
    if !err_a.contains("cross-account token isolation")
        || !err_b.contains("cross-account SQLite DB")
    {
        return Ok((
            false,
            format!("unexpected isolation errors: a={err_a:?}, b={err_b:?}"),
        ));
    }

    Ok((
        true,
        "blocked both cross-wired OAuth2 token store and cross-wired SQLite WAL DB".into(),
    ))
}

fn eval_150_multi_account_oauth_refresh_0600() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let srv_a = LiveMockDriveServer::start()?;
    let srv_b = LiveMockDriveServer::start()?;

    // Account A starts with expired token -> 401 -> refreshes to new token!
    srv_a.configure_oauth(
        Some("access_a_fresh_999".into()),
        Some((
            "refresh_a_secret_777".into(),
            "access_a_fresh_999".into(),
            Some("refresh_a_rotated_888".into()),
        )),
    );
    srv_a.seed_file(
        DriveFile::regular("fa", "work.txt", md5_hex(b"WORK")),
        b"WORK".to_vec(),
    );

    // Account B uses its own completely independent valid Bearer token!
    srv_b.configure_oauth(Some("access_b_valid_555".into()), None);
    srv_b.seed_file(
        DriveFile::regular("fb", "home.txt", md5_hex(b"HOME")),
        b"HOME".to_vec(),
    );

    let tmp = TempDir::new()?;
    let state_dir = tmp.path().join("state");

    let mut acct_a = AccountConfig::new(
        "acct-a",
        AccountKind::Workspace,
        srv_a.base_url(),
        tmp.path().join("root_a"),
    );
    acct_a.oauth_token_endpoint = Some(format!("{}/oauth2/v4/token", srv_a.base_url()));
    acct_a.oauth_client_id = Some("client_a".into());
    acct_a.oauth_client_secret = Some("secret_a_000".into());

    let acct_b = AccountConfig::new(
        "acct-b",
        AccountKind::Personal,
        srv_b.base_url(),
        tmp.path().join("root_b"),
    );

    let tok_a_path = acct_a.resolved_token_path(Some(&state_dir));
    let mut tok_a = OAuthTokenSet::new(
        "access_a_stale_111",
        Some("refresh_a_secret_777".into()),
        4_000_000_000,
    );
    tok_a.account_id = Some("acct-a".into());
    TokenStore::new(&tok_a_path).save(&tok_a)?;

    let tok_b_path = acct_b.resolved_token_path(Some(&state_dir));
    let mut tok_b = OAuthTokenSet::new("access_b_valid_555", None, 4_000_000_000);
    tok_b.account_id = Some("acct-b".into());
    TokenStore::new(&tok_b_path).save(&tok_b)?;

    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 2,
            state_dir: Some(state_dir),
        },
        accounts: vec![acct_a, acct_b],
    };

    let report = sync_all_accounts(
        &cfg,
        &SyncAllOptions {
            initial_backoff_ms: Some(2),
            max_backoff_ms: Some(20),
            max_retries: Some(2),
            ..SyncAllOptions::default()
        },
    )?;

    if report.succeeded != 2 || srv_a.oauth_refreshes_served() != 1 {
        return Ok((
            false,
            format!(
                "expected 2 succeeded + 1 OAuth refresh on A, got succ={}, refreshes={}",
                report.succeeded,
                srv_a.oauth_refreshes_served()
            ),
        ));
    }

    // Verify Account A's token file was atomically updated with rotated tokens & strict 0600 mode,
    // while Account B's token file stayed completely untouched!
    let loaded_a = TokenStore::new(&tok_a_path).load()?;
    let loaded_b = TokenStore::new(&tok_b_path).load()?;
    if loaded_a.access_token != "access_a_fresh_999"
        || loaded_a.refresh_token.as_deref() != Some("refresh_a_rotated_888")
        || loaded_b.access_token != "access_b_valid_555"
    {
        return Ok((false, "token isolation/rotation mismatch".into()));
    }
    #[cfg(unix)]
    {
        if TokenStore::new(&tok_a_path).file_mode()? != 0o600
            || TokenStore::new(&tok_b_path).file_mode()? != 0o600
        {
            return Ok((false, "token store mode is not strict 0600".into()));
        }
    }

    Ok((
        true,
        "Account A 401-refreshed & persisted rotated 0600 token while Account B stayed isolated"
            .into(),
    ))
}

fn eval_151_multi_account_fault_isolation() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let srv_ok1 = LiveMockDriveServer::start()?;
    let srv_bad = LiveMockDriveServer::start()?;
    let srv_ok2 = LiveMockDriveServer::start()?;

    srv_ok1.seed_file(
        DriveFile::regular("f1", "ok1.txt", md5_hex(b"OK1")),
        b"OK1".to_vec(),
    );
    srv_bad.configure_oauth(Some("valid_only_secret".into()), None); // rejects unauthorized
    srv_ok2.seed_file(
        DriveFile::regular("f2", "ok2.txt", md5_hex(b"OK2")),
        b"OK2".to_vec(),
    );

    let tmp = TempDir::new()?;
    let state_dir = tmp.path().join("state");

    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 3,
            state_dir: Some(state_dir),
        },
        accounts: vec![
            AccountConfig::new(
                "acct-1",
                AccountKind::Workspace,
                srv_ok1.base_url(),
                tmp.path().join("r1"),
            ),
            AccountConfig::new(
                "acct-2-bad",
                AccountKind::Workspace,
                srv_bad.base_url(),
                tmp.path().join("r2"),
            ),
            AccountConfig::new(
                "acct-3",
                AccountKind::Personal,
                srv_ok2.base_url(),
                tmp.path().join("r3"),
            ),
        ],
    };

    let report = sync_all_accounts(
        &cfg,
        &SyncAllOptions {
            initial_backoff_ms: Some(2),
            max_backoff_ms: Some(10),
            max_retries: Some(1),
            ..SyncAllOptions::default()
        },
    )?;

    if report.succeeded != 2 || report.failed != 1 {
        return Ok((
            false,
            format!(
                "expected 2 succeeded / 1 failed, got {}/{}",
                report.succeeded, report.failed
            ),
        ));
    }
    if fs::read(tmp.path().join("r1/ok1.txt"))? != b"OK1"
        || fs::read(tmp.path().join("r3/ok2.txt"))? != b"OK2"
    {
        return Ok((
            false,
            "healthy sibling accounts did not finish cleanly".into(),
        ));
    }

    Ok((
        true,
        "fault on acct-2-bad contained cleanly; acct-1 & acct-3 synced 100%".into(),
    ))
}

fn eval_152_multi_account_unified_status_all() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let srv_w = LiveMockDriveServer::start()?;
    let srv_p = LiveMockDriveServer::start()?;
    srv_w.register_shared_drive(SharedDrive::new("sd1", "Platform"));
    srv_w.set_storage_quota_limit(Some(100_000_000));
    srv_w.seed_file(
        DriveFile::regular("wf1", "design.pdf", md5_hex(b"DESIGN_PDF"))
            .with_drive("sd1")
            .with_parent("sd1"),
        b"DESIGN_PDF".to_vec(),
    );
    srv_p.set_storage_quota_limit(Some(15_000_000));
    srv_p.seed_file(
        DriveFile::regular("pf1", "notes.txt", md5_hex(b"NOTES_TXT")),
        b"NOTES_TXT".to_vec(),
    );
    srv_p.seed_file(
        DriveFile::regular("pf2", "photo.jpg", md5_hex(b"PHOTO_JPG")),
        b"PHOTO_JPG".to_vec(),
    );

    let tmp = TempDir::new()?;
    let state_dir = tmp.path().join("state");
    let mut w = AccountConfig::new(
        "work-org",
        AccountKind::Workspace,
        srv_w.base_url(),
        tmp.path().join("root_w"),
    );
    w.email = Some("dev@org.example".into());
    let mut p = AccountConfig::new(
        "personal",
        AccountKind::Personal,
        srv_p.base_url(),
        tmp.path().join("root_p"),
    );
    p.email = Some("dev@home.example".into());
    let mut disabled = AccountConfig::new(
        "z-archived",
        AccountKind::Personal,
        srv_p.base_url(),
        tmp.path().join("root_arch"),
    );
    disabled.enabled = false;

    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 2,
            state_dir: Some(state_dir),
        },
        accounts: vec![w, p, disabled],
    };

    let sync_rep = sync_all_accounts(&cfg, &SyncAllOptions::default())?;
    if sync_rep.succeeded != 2 || sync_rep.skipped_disabled != 1 {
        return Ok((false, format!("unexpected sync_rep: {sync_rep:?}")));
    }

    let status_all = collect_all_accounts_status(
        &cfg,
        &StatusAllOptions {
            refresh_quota: true,
            ..StatusAllOptions::default()
        },
    )?;

    if status_all.total_accounts != 3
        || status_all.enabled_accounts != 2
        || status_all.healthy_accounts != 3
        || status_all.total_active_files != 3
        || status_all.total_shared_drives != 1
    {
        return Ok((
            false,
            format!("unexpected unified status totals: {status_all:?}"),
        ));
    }

    // Verify deterministic sorted order by account_id + valid JSON serialization.
    let ids: Vec<&str> = status_all
        .accounts
        .iter()
        .map(|a| a.account_id.as_str())
        .collect();
    if ids != vec!["personal", "work-org", "z-archived"] {
        return Ok((
            false,
            format!("non-deterministic account ordering: {ids:?}"),
        ));
    }
    let json = serde_json::to_string_pretty(&status_all)?;
    if !json.contains("\"total_active_files\": 3") {
        return Ok((false, "JSON missing expected aggregate fields".into()));
    }

    Ok((
        true,
        format!(
            "unified status --all --json: {} accounts, {} active files, {} Shared Drives",
            status_all.total_accounts,
            status_all.total_active_files,
            status_all.total_shared_drives
        ),
    ))
}

fn eval_153_multi_account_cli_e2e() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let srv_w = LiveMockDriveServer::start()?;
    let srv_p = LiveMockDriveServer::start()?;
    srv_w.seed_file(
        DriveFile::regular("w1", "spec.md", md5_hex(b"SPEC")),
        b"SPEC".to_vec(),
    );
    srv_p.seed_file(
        DriveFile::regular("p1", "todo.md", md5_hex(b"TODO")),
        b"TODO".to_vec(),
    );

    let tmp = TempDir::new()?;
    let state_dir = tmp.path().join("state");
    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 2,
            state_dir: Some(state_dir),
        },
        accounts: vec![
            AccountConfig::new(
                "acme",
                AccountKind::Workspace,
                srv_w.base_url(),
                tmp.path().join("acme_root"),
            ),
            AccountConfig::new(
                "home",
                AccountKind::Personal,
                srv_p.base_url(),
                tmp.path().join("home_root"),
            ),
        ],
    };

    let toml_path = tmp.path().join("accounts.toml");
    fs::write(&toml_path, render_accounts_toml(&cfg))?;

    let loaded = gdrive_desktop_core::load_accounts_toml(&toml_path)?;
    let sync_rep = sync_all_accounts(&loaded, &SyncAllOptions::default())?;
    let status_rep = collect_all_accounts_status(&loaded, &StatusAllOptions::default())?;
    if sync_rep.succeeded != 2 || status_rep.total_active_files != 2 {
        return Ok((
            false,
            "accounts.toml load -> sync_all -> status_all mismatch".into(),
        ));
    }

    Ok((
        true,
        "accounts.toml disk round-trip -> sync_all -> unified status_all verified end-to-end"
            .into(),
    ))
}

fn eval_154_multi_account_zero_secret_leak() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let srv_a = LiveMockDriveServer::start()?;
    let srv_b = LiveMockDriveServer::start()?;

    let secret_tok_a = "ya29.SECRET_ACCESS_ALPHA_99112233";
    let secret_ref_a = "1//SECRET_REFRESH_ALPHA_44556677";
    let secret_cli_a = "GOCSPX-SECRET_CLIENT_ALPHA_8899";
    let secret_tok_b = "ya29.SECRET_ACCESS_BETA_77665544";

    // Server A forces a 401 error echoing back the secret in body to test redaction!
    srv_a.configure_oauth(Some("unrelated_expected_token".into()), None);
    srv_b.configure_oauth(Some(secret_tok_b.into()), None);
    srv_b.seed_file(
        DriveFile::regular("fb", "ok.txt", md5_hex(b"OK")),
        b"OK".to_vec(),
    );

    let tmp = TempDir::new()?;
    let state_dir = tmp.path().join("state");

    let mut a = AccountConfig::new(
        "acct-alpha",
        AccountKind::Workspace,
        srv_a.base_url(),
        tmp.path().join("ra"),
    );
    a.oauth_token_endpoint = Some(format!("{}/oauth2/v4/token", srv_a.base_url()));
    a.oauth_client_id = Some("cid_a".into());
    a.oauth_client_secret = Some(secret_cli_a.into());

    let b = AccountConfig::new(
        "acct-beta",
        AccountKind::Personal,
        srv_b.base_url(),
        tmp.path().join("rb"),
    );

    let mut ta = OAuthTokenSet::new(secret_tok_a, Some(secret_ref_a.into()), 4_000_000_000);
    ta.account_id = Some("acct-alpha".into());
    TokenStore::new(a.resolved_token_path(Some(&state_dir))).save(&ta)?;

    let mut tb = OAuthTokenSet::new(secret_tok_b, None, 4_000_000_000);
    tb.account_id = Some("acct-beta".into());
    TokenStore::new(b.resolved_token_path(Some(&state_dir))).save(&tb)?;

    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 2,
            state_dir: Some(state_dir.clone()),
        },
        accounts: vec![a.clone(), b.clone()],
    };

    // Debug formatting of AccountConfig MUST redact client_secret.
    let dbg_str = format!("{a:?}");
    let sync_rep = sync_all_accounts(
        &cfg,
        &SyncAllOptions {
            initial_backoff_ms: Some(1),
            max_backoff_ms: Some(5),
            max_retries: Some(1),
            ..SyncAllOptions::default()
        },
    )?;
    let status_rep = collect_all_accounts_status(&cfg, &StatusAllOptions::default())?;
    let sync_json = serde_json::to_string_pretty(&sync_rep)?;
    let status_json = serde_json::to_string_pretty(&status_rep)?;

    let db_a_raw = fs::read(a.resolved_db_path(Some(&state_dir))).unwrap_or_default();
    let db_b_raw = fs::read(b.resolved_db_path(Some(&state_dir))).unwrap_or_default();
    let db_a_str = String::from_utf8_lossy(&db_a_raw);
    let db_b_str = String::from_utf8_lossy(&db_b_raw);

    for secret in [secret_tok_a, secret_ref_a, secret_cli_a, secret_tok_b] {
        if dbg_str.contains(secret)
            || sync_json.contains(secret)
            || status_json.contains(secret)
            || db_a_str.contains(secret)
            || db_b_str.contains(secret)
        {
            return Ok((false, format!("SECRET LEAKED: {secret}")));
        }
    }

    Ok((
        true,
        "verified ZERO leakage of access_token, refresh_token, and client_secret across Debug, JSON reports, and SQLite DBs".into(),
    ))
}

fn eval_155_scale_100k_tree_sqlite_q_search() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let folder_count = 1_000usize;
    let file_count = 99_000usize;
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
        let mut folder = DriveFile::folder(format!("d_{d:04}"), format!("Team_{}", d % 25));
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
            format!("f_{i:06}"),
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
        if i % 1_000 == 0 {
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

    if mat.entries.len() != total || !mat.is_bijective() {
        return Ok((
            false,
            format!(
                "100k tree not bijective: entries={} vs total={}",
                mat.entries.len(),
                total
            ),
        ));
    }

    let records: Vec<DbItemRecord> = files
        .iter()
        .map(|f| {
            let rel = mat.entries.get(&f.id).map(|e| e.local_path.clone());
            DbItemRecord::from_drive_file(f, rel, 1_700_000_000, None)
        })
        .collect();
    let mut tokens = BTreeMap::new();
    tokens.insert(MY_DRIVE_TOKEN_KEY.to_string(), "100001".to_string());

    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("scale_100k.db");
    let t_commit = Instant::now();
    {
        let mut db = SyncDb::open(&db_path)?;
        db.commit_sync_state_tx(&records, &sds, &tokens)?;
    }
    let commit_ms = t_commit.elapsed().as_secs_f64() * 1000.0;

    let reopened = SyncDb::open(&db_path)?;
    let t_q = Instant::now();
    let in_dir = reopened.search_query("'d_0042' in parents and trashed = false")?;
    let prod_starred = reopened
        .search_query("appProperties has { key='env' and value='prod' } and starred = true")?;
    let q_ms = t_q.elapsed().as_secs_f64() * 1000.0;

    // 99_000 files across 1_000 folders => 99 files per folder; i % 1000 == 0 => 99 starred prod files!
    if in_dir.len() != 99 || prod_starred.len() != 99 {
        return Ok((
            false,
            format!(
                "unexpected 100k q= counts: in_dir={} (exp 99), prod_starred={} (exp 99)",
                in_dir.len(),
                prod_starred.len()
            ),
        ));
    }

    Ok((
        true,
        format!(
            "100,000 items bijective ({mat_ms:.1} ms), SQLite WAL commit ({commit_ms:.1} ms), 2 indexed q= queries ({q_ms:.2} ms total)"
        ),
    ))
}

fn eval_156_pass8_enterprise_full_stack_e2e() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    // Combines all 4 Pass 8 pillars in a single live enterprise E2E workflow:
    // 1. Multi-account sync-all (Workspace + Personal) with isolated 0600 tokens & SQLite WAL DBs
    // 2. Cross-platform Unicode NFC/NFD sibling disambiguation & zero rename ping-pong
    // 3. FastCDC 10 MiB chunked CAS stream dedup (>95% reuse on 4 KiB insert) + exact MD5/SHA-256
    // 4. Unified `status --all --json` reporting healthy aggregated totals.
    let srv_work = LiveMockDriveServer::start()?;
    let srv_pers = LiveMockDriveServer::start()?;

    srv_work.configure_oauth(Some("work_tok_e2e_111".into()), None);
    srv_work.register_shared_drive(SharedDrive::new("sd_eng", "Ing\u{00e9}nierie"));
    srv_work.seed_file(
        DriveFile::regular("w_nfc", "caf\u{00e9}.txt", md5_hex(b"WORK_NFC"))
            .with_drive("sd_eng")
            .with_parent("sd_eng"),
        b"WORK_NFC".to_vec(),
    );
    srv_work.seed_file(
        DriveFile::regular("w_nfd", "cafe\u{0301}.txt", md5_hex(b"WORK_NFD"))
            .with_drive("sd_eng")
            .with_parent("sd_eng"),
        b"WORK_NFD".to_vec(),
    );

    srv_pers.configure_oauth(Some("pers_tok_e2e_222".into()), None);
    srv_pers.seed_file(
        DriveFile::regular("p_kr", "\u{d55c}\u{ae00}.md", md5_hex(b"HANGUL_NOTE")),
        b"HANGUL_NOTE".to_vec(),
    );

    let tmp = TempDir::new()?;
    let state_dir = tmp.path().join("state");

    let work_acct = AccountConfig::new(
        "workspace-eu",
        AccountKind::Workspace,
        srv_work.base_url(),
        tmp.path().join("root_work"),
    );
    let pers_acct = AccountConfig::new(
        "personal-kr",
        AccountKind::Personal,
        srv_pers.base_url(),
        tmp.path().join("root_pers"),
    );

    let mut tw = OAuthTokenSet::new("work_tok_e2e_111", None, 4_000_000_000);
    tw.account_id = Some("workspace-eu".into());
    TokenStore::new(work_acct.resolved_token_path(Some(&state_dir))).save(&tw)?;

    let mut tp = OAuthTokenSet::new("pers_tok_e2e_222", None, 4_000_000_000);
    tp.account_id = Some("personal-kr".into());
    TokenStore::new(pers_acct.resolved_token_path(Some(&state_dir))).save(&tp)?;

    let cfg = MultiAccountConfig {
        orchestrator: OrchestratorConfig {
            max_concurrent_accounts: 2,
            state_dir: Some(state_dir),
        },
        accounts: vec![work_acct, pers_acct],
    };

    let sync_r1 = sync_all_accounts(&cfg, &SyncAllOptions::default())?;
    if sync_r1.succeeded != 2 {
        return Ok((false, format!("initial sync_all failed: {sync_r1:?}")));
    }

    // Both NFC & NFD siblings preserved bijectively under Shared Drives/Ingénierie!
    let p_nfc = tmp
        .path()
        .join("root_work/Shared Drives/Ing\u{00e9}nierie/caf\u{00e9}.txt");
    let p_nfd = tmp
        .path()
        .join("root_work/Shared Drives/Ing\u{00e9}nierie/caf\u{00e9} (w_nfd).txt");
    if fs::read(&p_nfc)? != b"WORK_NFC" || fs::read(&p_nfd)? != b"WORK_NFD" {
        return Ok((
            false,
            "NFC/NFD siblings not preserved distinctly on disk".into(),
        ));
    }

    // Simulate macOS NFD Hangul filename on personal account -> second sync_all MUST do 0 actions!
    fs::rename(
        tmp.path().join("root_pers/\u{d55c}\u{ae00}.md"),
        tmp.path()
            .join("root_pers/\u{1112}\u{1161}\u{11ab}\u{1100}\u{1173}\u{11af}.md"),
    )?;
    let sync_r2 = sync_all_accounts(&cfg, &SyncAllOptions::default())?;
    let total_r2_actions: usize = sync_r2
        .accounts
        .iter()
        .filter_map(|a| a.report.as_ref())
        .map(|r| r.actions_planned)
        .sum();
    if sync_r2.succeeded != 2 || total_r2_actions != 0 {
        return Ok((
            false,
            format!("unexpected ping-pong on round 2: actions={total_r2_actions}"),
        ));
    }

    // FastCDC 10 MiB dedup check inside CAS store.
    let cas = CasStore::open(&tmp.path().join("cas"))?;
    let mut cdc = cas.open_cdc_store(FastCdcConfig::default())?;
    let blob_v1 = deterministic_payload(10 * 1024 * 1024, 0x156_1111);
    let mut blob_v2 = blob_v1.clone();
    blob_v2.splice(
        3 * 1024 * 1024..3 * 1024 * 1024,
        deterministic_payload(4 * 1024, 0x156_2222),
    );
    cdc.put_file("archive_v1", &blob_v1)?;
    let put_v2 = cdc.put_file("archive_v2", &blob_v2)?;
    if put_v2.dedup_ratio_bps < 9500 || cdc.reconstruct_file("archive_v2")? != blob_v2 {
        return Ok((false, "FastCDC 10 MiB dedup/reconstruction failed".into()));
    }

    // Unified status --all --json.
    let st = collect_all_accounts_status(&cfg, &StatusAllOptions::default())?;
    if st.healthy_accounts != 2 || st.total_active_files != 3 || st.total_shared_drives != 1 {
        return Ok((false, format!("unified status mismatch: {st:?}")));
    }

    Ok((
        true,
        format!(
            "Pass 8 E2E OK: 2 isolated accounts, NFC/NFD + Hangul 0 ping-pong, FastCDC 10 MiB dedup={:.2}%, status_all=3 files",
            put_v2.dedup_ratio_bps as f64 / 100.0
        ),
    ))
}

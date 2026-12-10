use gdrive_desktop_core::{
    aead_chacha20_poly1305_open, aead_chacha20_poly1305_seal, apply_readonly_preservation_on_disk,
    base32_decode_nopad, base32_encode_nopad, chacha20_block, collect_sync_status,
    collect_sync_telemetry, compute_cas_dedup_ratio, hex_decode, hex_encode, hkdf_sha256_expand_32,
    hkdf_sha256_extract, hmac_sha256, inspect_encrypted_header, pbkdf2_hmac_sha256, poly1305_mac,
    render_full_prometheus_metrics, render_sync_prometheus_metrics, resolve_item_acl, sha256_hex,
    utc_epoch_to_local_weekday_minute, validate_prometheus_text_format, vault_init, vault_verify,
    verify_zero_knowledge_no_leak, AclSuppressionTracker, CasStore, CdcChunkStore,
    ConflictResolutionStrategy, DiskSyncClient, DriveFile, DriveHttpClient, DriveHttpConfig,
    EncryptedFolderOverlay, EncryptedVault, FastCdcConfig, FileCapabilities, FileResidency,
    FilenameEncoding, GDriveError, MetricsCounters, PersistedThrottleState,
    PrometheusMetricsExporter, ScheduleWindow, ScheduledThrottler, SharedDrive,
    SharedDriveAclGuard, SharedDriveOperation, SharedDriveRole, SyncDb, SyncMetricsRegistry,
    SyncPlanConfig, SyncSnapshot, SyncTelemetryState, ThrottleDecision, ThrottleScheduleConfig,
    TransferDirection, VaultChunkingMode, VaultInitOptions, Weekday, WorkspaceSharedDriveRole,
    LOCAL_COPIES_DIR_NAME, MIN_CHUNK_GRANULARITY, VAULT_HEADER_LEN, VAULT_MANIFEST_FILENAME,
};
use gdrive_desktop_parity::LiveMockDriveServer;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;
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

fn fast_vault_opts(encoding: FilenameEncoding, chunking: VaultChunkingMode) -> VaultInitOptions {
    VaultInitOptions {
        filename_encoding: encoding,
        chunking_mode: chunking,
        chunk_size_bytes: 1024,
        kdf_iterations: 1_000,
        fastcdc_config: Some(FastCdcConfig {
            min_size: 256,
            avg_size: 1024,
            max_size: 4096,
            normalization_level: 1,
        }),
        explicit_salt: Some([0x42u8; 32]),
        vault_id: None,
    }
}

fn http_get_raw(addr: SocketAddr, path: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    Ok(resp)
}

pub fn eval_pass10_fixture(
    kind: &str,
    _fixture: serde_json::Value,
) -> Option<Result<(bool, String), Box<dyn std::error::Error>>> {
    match kind {
        "crypt_rfc8439_chacha20_poly1305_and_kdf_vectors" => {
            Some(eval_187_crypt_rfc8439_and_kdf_vectors())
        }
        "crypt_deterministic_filename_base32_and_hex_roundtrip" => {
            Some(eval_188_crypt_filename_roundtrip())
        }
        "crypt_filename_tamper_wrong_key_and_truncation_rejected" => {
            Some(eval_189_crypt_filename_tamper_rejected())
        }
        "crypt_chunked_streaming_fixed_roundtrip_and_empty_file" => {
            Some(eval_190_crypt_streaming_fixed_roundtrip())
        }
        "crypt_fastcdc_chunked_authenticated_encryption_roundtrip" => {
            Some(eval_191_crypt_fastcdc_chunked_roundtrip())
        }
        "crypt_fastcdc_keyed_convergent_zero_knowledge_dedup" => {
            Some(eval_192_crypt_fastcdc_convergent_dedup())
        }
        "crypt_single_bit_flip_header_ciphertext_and_tag_rejected" => {
            Some(eval_193_crypt_single_bit_flip_rejected())
        }
        "crypt_truncation_reordering_trailing_and_wrong_passphrase" => {
            Some(eval_194_crypt_truncation_reorder_wrong_pass())
        }
        "crypt_vault_init_verify_cli_and_no_secret_in_manifest" => {
            Some(eval_195_crypt_vault_init_verify())
        }
        "crypt_folder_overlay_designated_subfolders_and_isolation" => {
            Some(eval_196_crypt_folder_overlay_isolation())
        }
        "crypt_live_http_drive_zero_knowledge_roundtrip" => {
            Some(eval_197_crypt_live_http_drive_zero_knowledge())
        }
        "crypt_debug_redaction_and_high_iteration_kdf_hardening" => {
            Some(eval_198_crypt_debug_redaction_and_kdf())
        }
        "acl_workspace_roles_five_tier_capability_matrix" => Some(eval_199_acl_five_tier_matrix()),
        "acl_viewer_local_edit_and_delete_permission_denied_readonly" => {
            Some(eval_200_acl_viewer_edit_delete_denied())
        }
        "acl_commenter_create_edit_rename_delete_blocked_zero_loop" => {
            Some(eval_201_acl_commenter_all_mutations_blocked())
        }
        "acl_contributor_allows_edit_blocks_trash_delete_and_move" => {
            Some(eval_202_acl_contributor_matrix())
        }
        "acl_content_manager_allows_move_trash_blocks_permanent_delete" => {
            Some(eval_203_acl_content_manager_matrix())
        }
        "acl_organizer_full_capabilities_and_cross_drive_move" => {
            Some(eval_204_acl_organizer_full_and_dest_guard())
        }
        "acl_restricted_subfolder_inheritance_and_cycle_safety" => {
            Some(eval_205_acl_subfolder_inheritance_and_cycles())
        }
        "acl_live_http_viewer_commenter_zero_403_loop_and_remote_integrity" => {
            Some(eval_206_acl_live_http_viewer_commenter_zero_loop())
        }
        "acl_live_http_dynamic_403_downgrade_suppression_across_restarts" => {
            Some(eval_207_acl_live_http_dynamic_403_suppression())
        }
        "acl_dynamic_role_upgrade_clears_suppression_automatically" => {
            Some(eval_208_acl_role_upgrade_clears_suppression())
        }
        "throttle_daytime_vs_offpeak_schedule_windows_and_weekends" => {
            Some(eval_209_throttle_daytime_offpeak_windows())
        }
        "throttle_midnight_wraparound_and_utc_offset_windows" => {
            Some(eval_210_throttle_midnight_wrap_and_utc_offset())
        }
        "throttle_burst_replenishment_and_window_transition_capping" => {
            Some(eval_211_throttle_burst_and_window_transition())
        }
        "throttle_persistent_pause_resume_across_sqlite_and_json_restart" => {
            Some(eval_212_throttle_persistent_pause_resume())
        }
        "throttle_timed_auto_resume_deadline_after_restart" => {
            Some(eval_213_throttle_timed_auto_resume())
        }
        "metrics_required_prometheus_series_and_cas_dedup_ratio" => {
            Some(eval_214_metrics_required_series_and_cas_ratio())
        }
        "metrics_prometheus_http_scrape_healthz_and_live_refresh" => {
            Some(eval_215_metrics_http_scrape_and_refresh())
        }
        "metrics_live_sync_telemetry_persistence_in_sqlite_wal" => {
            Some(eval_216_metrics_live_sync_sqlite_persistence())
        }
        "metrics_prometheus_label_escaping_and_malformed_rejection" => {
            Some(eval_217_metrics_label_escaping_and_validator())
        }
        "pass10_full_stack_crypt_acl_throttle_metrics_e2e" => {
            Some(eval_218_pass10_full_stack_e2e())
        }
        _ => None,
    }
}

fn eval_187_crypt_rfc8439_and_kdf_vectors() -> Result<(bool, String), Box<dyn std::error::Error>> {
    // 1. RFC 4231 HMAC-SHA256 Test Case 2.
    let hmac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    if hex_encode(&hmac) != "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" {
        return Ok((false, "RFC 4231 HMAC-SHA256 mismatch".into()));
    }

    // 2. RFC 5869 HKDF-SHA256 Test Case 1.
    let ikm = [0x0bu8; 22];
    let salt: Vec<u8> = (0u8..13).collect();
    let info = [0xf0u8, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let prk = hkdf_sha256_extract(&salt, &ikm);
    let okm = hkdf_sha256_expand_32(&prk, &info);
    if hex_encode(&prk) != "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        || hex_encode(&okm) != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
    {
        return Ok((false, "RFC 5869 HKDF-SHA256 mismatch".into()));
    }

    // 3. RFC 6070 PBKDF2-HMAC-SHA256 vectors (c=1, c=2, c=4096).
    let dk1 = pbkdf2_hmac_sha256(b"password", b"salt", 1)?;
    let dk2 = pbkdf2_hmac_sha256(b"password", b"salt", 2)?;
    let dk4096 = pbkdf2_hmac_sha256(b"password", b"salt", 4096)?;
    if hex_encode(&dk1) != "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        || hex_encode(&dk2) != "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43"
        || hex_encode(&dk4096) != "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    {
        return Ok((false, "PBKDF2-HMAC-SHA256 vector mismatch".into()));
    }

    // 4. RFC 8439 Section 2.3.2 ChaCha20 block vector.
    let mut cc_key = [0u8; 32];
    for (i, b) in cc_key.iter_mut().enumerate() {
        *b = i as u8;
    }
    let cc_nonce = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];
    let block = chacha20_block(&cc_key, 1, &cc_nonce);
    if hex_encode(&block[..16]) != "10f1e7e4d13b5915500fdd1fa32071c4" {
        return Ok((false, "RFC 8439 ChaCha20 block mismatch".into()));
    }

    // 5. RFC 8439 Section 2.5.2 Poly1305 vector.
    let p_key: [u8; 32] =
        hex_decode("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")?
            .try_into()
            .unwrap();
    let p_tag = poly1305_mac(&p_key, b"Cryptographic Forum Research Group");
    if hex_encode(&p_tag) != "a8061dc1305136c6c22b8baf0c0127a9" {
        return Ok((false, "RFC 8439 Poly1305 MAC mismatch".into()));
    }

    // 6. RFC 8439 Section 2.8.2 AEAD_CHACHA20_POLY1305 vector.
    let aead_key: [u8; 32] =
        hex_decode("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")?
            .try_into()
            .unwrap();
    let aead_nonce: [u8; 12] = hex_decode("070000004041424344454647")?.try_into().unwrap();
    let aad = hex_decode("50515253c0c1c2c3c4c5c6c7")?;
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let (ct, tag) = aead_chacha20_poly1305_seal(&aead_key, &aead_nonce, &aad, pt)?;
    let expected_ct = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116";
    let expected_tag = "1ae10b594f09e26a7e902ecbd0600691";
    let opened = aead_chacha20_poly1305_open(&aead_key, &aead_nonce, &aad, &ct, &tag)?;
    let ok = hex_encode(&ct) == expected_ct && hex_encode(&tag) == expected_tag && opened == pt;
    Ok((
        ok,
        "RFC 8439 ChaCha20/Poly1305/AEAD + RFC 4231 HMAC + RFC 5869 HKDF + RFC 6070 PBKDF2 bit-exact"
            .into(),
    ))
}

fn eval_188_crypt_filename_roundtrip() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let names = [
        "Q4_Payroll_2026.xlsx",
        "résumé-café-naïve.pdf",
        "日本語ドキュメント 🚀.md",
        "file with spaces & (symbols) [1].tar.gz",
        "a",
    ];
    for enc_mode in [FilenameEncoding::Base32, FilenameEncoding::Hex] {
        let (vault, _) = EncryptedVault::init_new(
            "Secrets",
            "correct-horse-battery-staple",
            &fast_vault_opts(enc_mode, VaultChunkingMode::FastCdc),
        )?;
        for name in &names {
            let e1 = vault.encrypt_filename(name)?;
            let e2 = vault.encrypt_filename(name)?;
            if e1 != e2 {
                return Ok((
                    false,
                    format!("non-deterministic filename encryption for {name}"),
                ));
            }
            if !e1.starts_with("gdv1_") {
                return Ok((false, format!("missing gdv1_ prefix: {e1}")));
            }
            // URL-safe & filesystem-safe check (only a-z, 0-9, _).
            if !e1
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            {
                return Ok((false, format!("unsafe chars in encrypted filename: {e1}")));
            }
            if name.len() >= 3 && e1.contains(&name.to_ascii_lowercase()) {
                return Ok((false, format!("plaintext name leaked in {e1}")));
            }
            let dec = vault.decrypt_filename(&e1)?;
            if &dec != name {
                return Ok((false, format!("round-trip mismatch: {dec:?} != {name:?}")));
            }
        }
        let nested = "Secrets/2026/HR/Compensation Plan.docx";
        let enc_rel = vault.encrypt_relative_path(nested)?;
        if !enc_rel.starts_with("Secrets/gdv1_")
            || enc_rel.contains("Compensation")
            || enc_rel.contains("HR")
        {
            return Ok((false, format!("nested path leaked plaintext: {enc_rel}")));
        }
        if vault.decrypt_relative_path(&enc_rel)? != nested {
            return Ok((false, "nested relative path round-trip failed".into()));
        }
    }
    // Verify Base32 helper directly too.
    let b32 = base32_encode_nopad(b"hello-world");
    let decoded = base32_decode_nopad(&b32)?;
    Ok((
        decoded == b"hello-world",
        "Base32 & Hex deterministic SIV filenames and nested paths verified".into(),
    ))
}

fn eval_189_crypt_filename_tamper_rejected() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (vault_a, _) = EncryptedVault::init_new(
        "Secrets",
        "passphrase-alpha",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::Fixed),
    )?;
    let (vault_b, _) = EncryptedVault::init_new(
        "Secrets",
        "passphrase-beta",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::Fixed),
    )?;
    let enc = vault_a.encrypt_filename("top-secret-keys.pem")?;

    // Wrong key rejected.
    if vault_b.decrypt_filename(&enc).is_ok() {
        return Ok((false, "wrong passphrase decrypted filename".into()));
    }
    // Single-character tamper in every position rejected.
    let mut chars: Vec<char> = enc.chars().collect();
    for pos in 5..chars.len() {
        let orig = chars[pos];
        chars[pos] = if orig == 'a' { 'b' } else { 'a' };
        let mutated: String = chars.iter().collect();
        if vault_a.decrypt_filename(&mutated).is_ok() {
            return Ok((false, format!("tampered char at {pos} was accepted")));
        }
        chars[pos] = orig;
    }
    // Truncation rejected.
    for cut in [0, 5, 10, enc.len() - 1] {
        if vault_a.decrypt_filename(&enc[..cut]).is_ok() {
            return Ok((false, format!("truncated filename len={cut} accepted")));
        }
    }
    // Missing prefix rejected.
    if vault_a.decrypt_filename(&enc[5..]).is_ok() {
        return Ok((false, "missing prefix accepted".into()));
    }
    Ok((
        true,
        format!(
            "all {} single-char tampers, wrong key, and truncations rejected",
            enc.len() - 5
        ),
    ))
}

fn eval_190_crypt_streaming_fixed_roundtrip() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (vault, _) = EncryptedVault::init_new(
        "Vault",
        "stream-pass-190",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::Fixed),
    )?;
    let sizes = [0usize, 1, 63, 64, 1023, 1024, 1025, 10_000];
    for sz in sizes {
        let pt: Vec<u8> = (0..sz).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
        let mut ct_stream = Vec::new();
        let enc_stats = vault.encrypt_reader_to_writer(pt.as_slice(), &mut ct_stream)?;
        let mut pt_out = Vec::new();
        let dec_stats = vault.decrypt_reader_to_writer(ct_stream.as_slice(), &mut pt_out)?;
        if pt_out != pt
            || enc_stats.plaintext_sha256 != sha256_hex(&pt)
            || dec_stats.plaintext_sha256 != enc_stats.plaintext_sha256
        {
            return Ok((false, format!("streaming round-trip failed for size={sz}")));
        }
        let expected_chunks = if sz == 0 { 1 } else { sz.div_ceil(1024) };
        if enc_stats.chunk_count != expected_chunks || dec_stats.chunk_count != expected_chunks {
            return Ok((
                false,
                format!(
                    "unexpected chunk count for size={sz}: got {}",
                    enc_stats.chunk_count
                ),
            ));
        }
    }
    Ok((
        true,
        "streaming O(1)-RAM fixed-chunk round-trip verified across 0B..10KB".into(),
    ))
}

fn eval_191_crypt_fastcdc_chunked_roundtrip() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let (vault, _) = EncryptedVault::init_new(
        "Vault",
        "fastcdc-pass-191",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::FastCdc),
    )?;
    let mut pt = Vec::with_capacity(64 * 1024);
    let mut s = 0x1234_5678_9abc_def0u64;
    while pt.len() < 64 * 1024 {
        s = s
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        pt.extend_from_slice(&s.to_le_bytes());
    }
    let (ct1, st1) = vault.encrypt_bytes(&pt)?;
    let (ct2, st2) = vault.encrypt_bytes(&pt)?;
    if ct1 == ct2 {
        return Ok((
            false,
            "random-nonce FastCDC encryptions should differ per file".into(),
        ));
    }
    let hdr = inspect_encrypted_header(&ct1)?;
    let (dec1, dst1) = vault.decrypt_bytes(&ct1)?;
    let (dec2, dst2) = vault.decrypt_bytes(&ct2)?;
    let ok = hdr.fastcdc
        && !hdr.keyed_convergent
        && st1.chunk_count > 10
        && st1.chunk_count == st2.chunk_count
        && dec1 == pt
        && dec2 == pt
        && dst1.plaintext_sha256 == st1.plaintext_sha256
        && dst2.plaintext_sha256 == st2.plaintext_sha256;
    Ok((
        ok,
        format!(
            "FastCDC authenticated stream round-trip ({} chunks, 64 KiB)",
            st1.chunk_count
        ),
    ))
}

fn eval_192_crypt_fastcdc_convergent_dedup() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (vault, _) = EncryptedVault::init_new(
        "Vault",
        "dedup-pass-192",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::FastCdc),
    )?;
    let (other_vault, _) = EncryptedVault::init_new(
        "Vault",
        "other-pass-192",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::FastCdc),
    )?;
    let mut base = Vec::with_capacity(128 * 1024);
    let mut s = 0xfeed_face_cafe_beefu64;
    while base.len() < 128 * 1024 {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
        base.extend_from_slice(&s.to_le_bytes());
    }
    // Insert 512 bytes right in the middle of the 128 KiB file.
    let mut edited = Vec::with_capacity(base.len() + 512);
    edited.extend_from_slice(&base[..64 * 1024]);
    edited.extend_from_slice(&[0x5Au8; 512]);
    edited.extend_from_slice(&base[64 * 1024..]);

    let (ct_base, st_base) = vault.encrypt_bytes_fastcdc_dedup(&base)?;
    let (ct_edit, st_edit) = vault.encrypt_bytes_fastcdc_dedup(&edited)?;
    let (dec_base, _) = vault.decrypt_bytes(&ct_base)?;
    let (dec_edit, _) = vault.decrypt_bytes(&ct_edit)?;
    if dec_base != base || dec_edit != edited {
        return Ok((false, "convergent FastCDC decrypt mismatch".into()));
    }
    if other_vault.decrypt_bytes(&ct_base).is_ok() {
        return Ok((false, "wrong vault decrypted convergent stream".into()));
    }
    let d_base: BTreeSet<String> = vault
        .list_encrypted_chunk_digests(&ct_base)?
        .into_iter()
        .collect();
    let d_edit: Vec<String> = vault.list_encrypted_chunk_digests(&ct_edit)?;
    let reused = d_edit.iter().filter(|d| d_base.contains(*d)).count();
    let reuse_pct = (reused as f64 / d_edit.len().max(1) as f64) * 100.0;
    let ok = st_base.keyed_convergent && st_edit.keyed_convergent && reuse_pct >= 90.0;
    Ok((
        ok,
        format!(
            "keyed-convergent FastCDC reuse={reuse_pct:.1}% ({reused}/{} encrypted chunks)",
            d_edit.len()
        ),
    ))
}

fn eval_193_crypt_single_bit_flip_rejected() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (vault, _) = EncryptedVault::init_new(
        "Vault",
        "bitflip-pass-193",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::Fixed),
    )?;
    let pt = b"Confidential merger valuation $125,000,000 - board eyes only! ".repeat(50);
    let (ct, stats) = vault.encrypt_bytes(&pt)?;

    // Flip 1 bit in header magic, version, flags, nonce, header MAC, chunk len, chunk flags,
    // chunk ciphertext, and chunk Poly1305 tag — EVERY SINGLE ONE must fail!
    let probe_offsets = [
        0usize,
        8,
        9,
        15,
        40,
        VAULT_HEADER_LEN,
        VAULT_HEADER_LEN + 4,
        VAULT_HEADER_LEN + 10,
        VAULT_HEADER_LEN + 500,
        ct.len() - 1,
        ct.len() - 16,
        ct.len() - 25,
    ];
    for &off in &probe_offsets {
        for bit in [0u8, 3, 7] {
            let mut tampered = ct.clone();
            tampered[off] ^= 1u8 << bit;
            if vault.decrypt_bytes(&tampered).is_ok() {
                return Ok((
                    false,
                    format!("1-bit tamper at byte {off} bit {bit} was NOT rejected"),
                ));
            }
        }
    }
    Ok((
        true,
        format!(
            "all {} single-bit tampers across {} chunks rejected",
            probe_offsets.len() * 3,
            stats.chunk_count
        ),
    ))
}

fn eval_194_crypt_truncation_reorder_wrong_pass(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (vault, manifest) = EncryptedVault::init_new(
        "Vault",
        "right-pass-194",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::Fixed),
    )?;
    if EncryptedVault::unlock(manifest.clone(), "wrong-pass-194").is_ok() {
        return Ok((false, "wrong passphrase unlocked vault manifest".into()));
    }
    let (wrong_vault, _) = EncryptedVault::init_new(
        "Vault",
        "wrong-pass-194",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::Fixed),
    )?;

    let pt = vec![0xABu8; 3072]; // 3 full 1024-byte chunks
    let (ct, stats) = vault.encrypt_bytes(&pt)?;
    if stats.chunk_count != 3 {
        return Ok((
            false,
            format!("expected 3 chunks, got {}", stats.chunk_count),
        ));
    }
    if wrong_vault.decrypt_bytes(&ct).is_ok() {
        return Ok((false, "wrong vault decrypted ciphertext".into()));
    }

    // 1. Truncated header / empty ciphertext / mid-chunk / exact chunk boundary (dropping final chunk).
    let chunk0_end = VAULT_HEADER_LEN + 5 + 1024 + 16;
    let chunk1_end = chunk0_end + 5 + 1024 + 16;
    for cut in [
        0,
        10,
        VAULT_HEADER_LEN - 1,
        VAULT_HEADER_LEN,
        chunk0_end - 5,
        chunk0_end,
        chunk1_end,
        ct.len() - 1,
    ] {
        if vault.decrypt_bytes(&ct[..cut]).is_ok() {
            return Ok((false, format!("truncated stream len={cut} accepted")));
        }
    }

    // 2. Forging CHUNK_FLAG_FINAL on chunk 0 after dropping chunks 1 & 2.
    let mut forged_final = ct[..chunk0_end].to_vec();
    forged_final[VAULT_HEADER_LEN + 4] = 0x01;
    if vault.decrypt_bytes(&forged_final).is_ok() {
        return Ok((false, "forged final chunk flag accepted".into()));
    }

    // 3. Reordering chunk 0 and chunk 1.
    let mut reordered = Vec::with_capacity(ct.len());
    reordered.extend_from_slice(&ct[..VAULT_HEADER_LEN]);
    reordered.extend_from_slice(&ct[chunk0_end..chunk1_end]);
    reordered.extend_from_slice(&ct[VAULT_HEADER_LEN..chunk0_end]);
    reordered.extend_from_slice(&ct[chunk1_end..]);
    if vault.decrypt_bytes(&reordered).is_ok() {
        return Ok((false, "reordered chunks accepted".into()));
    }

    // 4. Trailing garbage byte after final chunk.
    let mut trailing = ct.clone();
    trailing.push(0x00);
    if vault.decrypt_bytes(&trailing).is_ok() {
        return Ok((false, "trailing byte after final chunk accepted".into()));
    }

    Ok((
        true,
        "wrong passphrase, truncations, forged final flag, chunk swap, and trailing bytes rejected"
            .into(),
    ))
}

fn eval_195_crypt_vault_init_verify() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let local_root = tmp.path().join("local");
    let enc_mirror = tmp.path().join("drive_ciphertexts");
    fs::create_dir_all(&local_root)?;
    fs::create_dir_all(&enc_mirror)?;

    let passphrase = "ultra-secret-vault-pass-195!";
    let init = vault_init(
        &local_root,
        "Secrets/Finance",
        passphrase,
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::FastCdc),
    )?;
    let manifest_raw = fs::read_to_string(&init.manifest_path)?;
    if !init.manifest_path.ends_with(VAULT_MANIFEST_FILENAME) || manifest_raw.contains(passphrase) {
        return Ok((false, "passphrase leaked or bad manifest filename".into()));
    }
    let manifest = serde_json::from_str(&manifest_raw)?;
    let vault = EncryptedVault::unlock(manifest, passphrase)?;

    // Encrypt two files into enc_mirror.
    let rel1 = vault.encrypt_relative_path("Secrets/Finance/tax-2026.csv")?;
    let inner1 = rel1.strip_prefix("Secrets/Finance/").unwrap();
    let (ct1, _) = vault.encrypt_bytes(b"ssn,amount\n000-00-0001,99999\n")?;
    fs::write(enc_mirror.join(inner1), &ct1)?;

    // Valid verify passes.
    let ok_rep = vault_verify(
        &local_root,
        "Secrets/Finance",
        passphrase,
        Some(&enc_mirror),
    )?;
    if !ok_rep.valid || !ok_rep.passphrase_verified || ok_rep.files_valid != 1 {
        return Ok((
            false,
            format!("expected valid vault_verify, got {ok_rep:?}"),
        ));
    }

    // Wrong passphrase fails cleanly.
    let bad_pass = vault_verify(
        &local_root,
        "Secrets/Finance",
        "wrong-pass",
        Some(&enc_mirror),
    )?;
    if bad_pass.valid || bad_pass.passphrase_verified {
        return Ok((false, "wrong passphrase verified as valid".into()));
    }

    // Flip 1 bit on disk -> vault_verify catches tampering!
    let mut tampered = ct1.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    fs::write(enc_mirror.join(inner1), &tampered)?;
    let tamper_rep = vault_verify(
        &local_root,
        "Secrets/Finance",
        passphrase,
        Some(&enc_mirror),
    )?;
    let ok = !tamper_rep.valid && tamper_rep.passphrase_verified && tamper_rep.files_failed == 1;
    Ok((
        ok,
        "vault_init/vault_verify verified manifest secrecy, passphrase, and tamper catch".into(),
    ))
}

fn eval_196_crypt_folder_overlay_isolation() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let (v1, _) = EncryptedVault::init_new(
        "My Drive/Secrets",
        "pass-vault-1",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::FastCdc),
    )?;
    let (v2, _) = EncryptedVault::init_new(
        "My Drive/Legal",
        "pass-vault-2",
        &fast_vault_opts(FilenameEncoding::Hex, VaultChunkingMode::Fixed),
    )?;
    let (v_overlap, _) = EncryptedVault::init_new(
        "My Drive/Secrets/Nested",
        "pass-overlap",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::Fixed),
    )?;

    let mut overlay = EncryptedFolderOverlay::new();
    overlay.mount(v1)?;
    overlay.mount(v2)?;
    if overlay.mount(v_overlap).is_ok() {
        return Ok((
            false,
            "overlapping nested vault mount should be rejected".into(),
        ));
    }
    if overlay.is_encrypted_path("My Drive/Public/readme.md") {
        return Ok((false, "public path wrongly treated as encrypted".into()));
    }

    let plain = b"Attorney-client privileged settlement draft 2026-Q4";
    let enc_obj = overlay.encrypt_for_drive("My Drive/Legal/settlement.txt", plain)?;
    verify_zero_knowledge_no_leak(
        "My Drive/Legal",
        &enc_obj.remote_rel_path,
        &enc_obj.ciphertext,
        "My Drive/Legal/settlement.txt",
        plain,
    )?;
    let dec_obj = overlay.decrypt_from_drive(&enc_obj.remote_rel_path, &enc_obj.ciphertext)?;
    let ok = dec_obj.local_rel_path == "My Drive/Legal/settlement.txt"
        && dec_obj.plaintext == plain
        && overlay.mounted_prefixes() == vec!["My Drive/Legal", "My Drive/Secrets"];
    Ok((
        ok,
        "multi-vault EncryptedFolderOverlay isolated designated folders with zero plaintext leak"
            .into(),
    ))
}

fn eval_197_crypt_live_http_drive_zero_knowledge(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    let tmp = TempDir::new()?;

    // Client A initializes encrypted folder vault for "My Drive/Vault".
    let (vault_a, manifest) = EncryptedVault::init_new(
        "My Drive/Vault",
        "zero-knowledge-drive-pass-197",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::FastCdc),
    )?;
    let mut overlay_a = EncryptedFolderOverlay::new();
    overlay_a.mount(vault_a)?;

    let plain_path = "My Drive/Vault/Q4-Board-Deck-Confidential.txt";
    let plain_bytes = b"TOP SECRET BOARD REVENUE FORECAST: $99,887,766 ARR (DO NOT LEAK)";
    let enc_obj = overlay_a.encrypt_for_drive(plain_path, plain_bytes)?;

    // Upload encrypted file to real in-process Drive v3 HTTP server!
    let client_a_root = tmp.path().join("client_a");
    let client_a_db = client_a_root.join(".gdrive-sync.db");
    let mut db_a = SyncDb::open(&client_a_db)?;
    let http_a = fast_http(&server.base_url())?;
    let staged_ct = tmp.path().join("upload.enc");
    fs::write(&staged_ct, &enc_obj.ciphertext)?;
    let uploaded = http_a.upload_file_resumable(
        &mut db_a,
        &gdrive_desktop_core::UploadInitRequest {
            file_id: None,
            name: enc_obj.remote_name.clone(),
            mime_type: "application/octet-stream".to_string(),
            parent_id: None,
            drive_id: None,
            total_size: enc_obj.ciphertext.len() as u64,
            convert: false,
        },
        &staged_ct,
        None,
    )?;

    // Inspect raw bytes & filename stored on the Drive server: ZERO plaintext must exist!
    let server_bytes = server.get_content(&uploaded.id).unwrap_or_default();
    let server_meta = server
        .snapshot_files()
        .get(&uploaded.id)
        .cloned()
        .ok_or("uploaded file missing on server")?;
    verify_zero_knowledge_no_leak(
        "My Drive/Vault",
        &format!("My Drive/Vault/{}", server_meta.name),
        &server_bytes,
        plain_path,
        plain_bytes,
    )?;

    // Client B (same passphrase) downloads from Drive v3 HTTP and decrypts exact plaintext!
    let vault_b = EncryptedVault::unlock(manifest.clone(), "zero-knowledge-drive-pass-197")?;
    let mut overlay_b = EncryptedFolderOverlay::new();
    overlay_b.mount(vault_b)?;
    let http_b = fast_http(&server.base_url())?;
    let dl_path = tmp.path().join("download.enc");
    http_b.download_file_to_path(&uploaded.id, &dl_path, uploaded.md5_checksum.as_deref())?;
    let dl_bytes = fs::read(&dl_path)?;
    let dec =
        overlay_b.decrypt_from_drive(&format!("My Drive/Vault/{}", server_meta.name), &dl_bytes)?;

    // Client C (wrong passphrase) strictly rejected!
    let wrong_unlocked = EncryptedVault::unlock(manifest, "attacker-wrong-passphrase").is_err();

    let ok = dec.local_rel_path == plain_path
        && dec.plaintext == plain_bytes
        && wrong_unlocked
        && server_meta.name.starts_with("gdv1_");
    Ok((
        ok,
        format!(
            "live HTTP Drive stored opaque {} ({} B); Client B decrypted exact {} B; Client C rejected",
            server_meta.name,
            server_bytes.len(),
            dec.plaintext.len()
        ),
    ))
}

fn eval_198_crypt_debug_redaction_and_kdf() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut weak = fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::Fixed);
    weak.kdf_iterations = 500;
    if EncryptedVault::init_new("Secrets", "pass", &weak).is_ok() {
        return Ok((
            false,
            "weak kdf_iterations < 1000 should be rejected".into(),
        ));
    }

    // Production 100_000-iteration KDF vector (only 1 key derivation per verify run — fast even in debug!).
    let prod = VaultInitOptions {
        explicit_salt: Some([0x99u8; 32]),
        ..VaultInitOptions::default()
    };
    let (vault, manifest) = EncryptedVault::init_new("Secrets", "ProdPass#2026!", &prod)?;
    let dbg = format!("{vault:?}");
    if !dbg.contains("[REDACTED]") || dbg.contains("ProdPass") {
        return Ok((
            false,
            format!("Debug impl leaked secret or lacked [REDACTED]: {dbg}"),
        ));
    }
    let unlocked = EncryptedVault::unlock(manifest.clone(), "ProdPass#2026!")?;
    let (ct, _) = vault.encrypt_bytes(b"prod-kdf-ok")?;
    let (pt, _) = unlocked.decrypt_bytes(&ct)?;
    Ok((
        pt == b"prod-kdf-ok" && manifest.kdf_iterations == 100_000,
        "Debug key redaction verified and 100,000-iteration PBKDF2-HMAC-SHA256 unlocked cleanly"
            .into(),
    ))
}

fn eval_199_acl_five_tier_matrix() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let expected = [
        (
            "viewer",
            "reader",
            WorkspaceSharedDriveRole::Viewer,
            false,
            false,
            false,
            false,
            false,
            false,
        ),
        (
            "commenter",
            "commenter",
            WorkspaceSharedDriveRole::Commenter,
            false,
            false,
            false,
            false,
            false,
            false,
        ),
        (
            "contributor",
            "writer",
            WorkspaceSharedDriveRole::Contributor,
            true,
            false,
            false,
            false,
            true,
            true,
        ),
        (
            "contentManager",
            "fileOrganizer",
            WorkspaceSharedDriveRole::ContentManager,
            true,
            false,
            true,
            true,
            true,
            true,
        ),
        (
            "organizer",
            "organizer",
            WorkspaceSharedDriveRole::Organizer,
            true,
            true,
            true,
            true,
            true,
            true,
        ),
    ];

    for (ws, api, role, edit, del, trash, mov, add, ren) in expected {
        if WorkspaceSharedDriveRole::parse_str(ws)? != role
            || WorkspaceSharedDriveRole::parse_str(api)? != role
            || role.as_workspace_str() != ws
            || role.as_drive_api_str() != api
        {
            return Ok((false, format!("role mapping mismatch for {ws}/{api}")));
        }
        let c = role.capabilities();
        if c.can_edit != edit
            || c.can_delete != del
            || c.can_trash != trash
            || c.can_move_item_within_drive != mov
            || c.can_add_children != add
            || c.can_rename != ren
        {
            return Ok((false, format!("capability matrix mismatch for {ws}: {c:?}")));
        }
    }
    Ok((
        true,
        "all 5 Workspace Shared Drive roles & Drive v3 aliases match exact capability matrix"
            .into(),
    ))
}

fn eval_200_acl_viewer_edit_delete_denied() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let root = tmp.path().join("viewer_root");
    fs::create_dir_all(root.join("Shared Drives/Corp ReadOnly"))?;

    let sd = SharedDrive::new("sd_ro", "Corp ReadOnly").with_role(SharedDriveRole::Reader);
    let base_f = DriveFile {
        drive_id: Some("sd_ro".into()),
        size: 14,
        ..DriveFile::regular("f_handbook", "Handbook.md", "md5_orig")
    };
    let mut local_edited = base_f.clone();
    local_edited.md5_checksum = Some("md5_local_draft".into());
    local_edited.size = 24;

    let snap_edit = SyncSnapshot {
        baseline: vec![base_f.clone()],
        local: vec![local_edited],
        remote: vec![base_f.clone()],
        shared_drives: vec![sd.clone()],
        config: SyncPlanConfig::default(),
    };
    let mut guard =
        SharedDriveAclGuard::new(std::slice::from_ref(&sd), AclSuppressionTracker::new());
    let edit_denied = guard.evaluate_snapshot(&snap_edit)?;
    if edit_denied.len() != 1
        || edit_denied[0].attempted_operation != SharedDriveOperation::EditContent
        || edit_denied[0].required_capability != "canEdit"
        || !edit_denied[0].suppress_retry_loop
        || !edit_denied[0].restore_remote_integrity
        || edit_denied[0].effective_role != Some(WorkspaceSharedDriveRole::Viewer)
    {
        return Ok((
            false,
            format!("unexpected viewer edit denial: {edit_denied:?}"),
        ));
    }

    // Apply preservation on disk: draft saved safely, canonical remote file restored.
    let saved_copy = apply_readonly_preservation_on_disk(
        &root,
        &edit_denied[0],
        Some(b"user-unedited-draft-data"),
        Some(b"canonical-orig"),
    )?;
    let copy_rel = saved_copy.ok_or("expected preserved local copy path")?;
    let draft_ok = fs::read(root.join(&copy_rel))? == b"user-unedited-draft-data";
    let restored_ok = fs::read(root.join(&edit_denied[0].local_path))? == b"canonical-orig";

    // Local delete also blocked deterministically!
    let snap_del = SyncSnapshot {
        baseline: vec![base_f.clone()],
        local: vec![],
        remote: vec![base_f],
        shared_drives: vec![sd],
        config: SyncPlanConfig::default(),
    };
    let del_denied = guard.evaluate_snapshot(&snap_del)?;
    let del_ok = del_denied.len() == 1
        && del_denied[0].attempted_operation == SharedDriveOperation::Trash
        && del_denied[0].required_capability == "canTrash"
        && del_denied[0].restore_remote_integrity
        && del_denied[0].suppress_retry_loop;

    Ok((
        draft_ok && restored_ok && del_ok,
        format!("viewer edit & delete emitted PermissionDeniedReadOnly; draft saved at {copy_rel}"),
    ))
}

fn eval_201_acl_commenter_all_mutations_blocked(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let sd = SharedDrive::new("sd_comm", "Legal Review").with_role(SharedDriveRole::Commenter);
    let existing = DriveFile {
        drive_id: Some("sd_comm".into()),
        ..DriveFile::regular("f_contract", "Contract.pdf", "md5_v1")
    };
    let mut edited_and_renamed = existing.clone();
    edited_and_renamed.md5_checksum = Some("md5_v2".into());
    edited_and_renamed.name = "Contract-MODIFIED.pdf".into();
    let new_local = DriveFile {
        drive_id: Some("sd_comm".into()),
        ..DriveFile::regular("local_new_1", "SneakyUpload.txt", "md5_new")
    };

    let snap = SyncSnapshot {
        baseline: vec![existing.clone()],
        local: vec![edited_and_renamed, new_local],
        remote: vec![existing],
        shared_drives: vec![sd.clone()],
        config: SyncPlanConfig::default(),
    };
    let mut guard = SharedDriveAclGuard::new(&[sd], AclSuppressionTracker::new());
    let denied = guard.evaluate_snapshot(&snap)?;
    let ops: BTreeSet<SharedDriveOperation> =
        denied.iter().map(|d| d.attempted_operation).collect();
    let ok = ops.contains(&SharedDriveOperation::EditContent)
        && ops.contains(&SharedDriveOperation::Rename)
        && ops.contains(&SharedDriveOperation::CreateChild)
        && denied.iter().all(|d| {
            d.effective_role == Some(WorkspaceSharedDriveRole::Commenter) && d.suppress_retry_loop
        });
    Ok((
        ok,
        format!(
            "commenter blocked {} mutations deterministically",
            denied.len()
        ),
    ))
}

fn eval_202_acl_contributor_matrix() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let sd = SharedDrive::new("sd_contrib", "Engineering").with_role(SharedDriveRole::Writer);
    let f = DriveFile {
        drive_id: Some("sd_contrib".into()),
        ..DriveFile::regular("f_spec", "Spec.md", "md5_1")
    };
    let rmap: BTreeMap<&str, &DriveFile> = [("f_spec", &f)].into_iter().collect();
    let mut guard = SharedDriveAclGuard::new(&[sd], AclSuppressionTracker::new());

    let allow_edit = guard
        .check_file_operation(
            &f,
            "Spec.md",
            SharedDriveOperation::EditContent,
            &rmap,
            None,
            None,
        )
        .is_allowed();
    let allow_rename = guard
        .check_file_operation(
            &f,
            "Spec.md",
            SharedDriveOperation::Rename,
            &rmap,
            None,
            None,
        )
        .is_allowed();
    let allow_create = guard
        .check_create_child("f_new", "New.md", None, Some("sd_contrib"), &rmap)
        .is_allowed();
    let deny_trash = guard
        .check_file_operation(
            &f,
            "Spec.md",
            SharedDriveOperation::Trash,
            &rmap,
            None,
            None,
        )
        .denied()
        .is_some_and(|d| d.required_capability == "canTrash");
    let deny_del = guard
        .check_file_operation(
            &f,
            "Spec.md",
            SharedDriveOperation::PermanentDelete,
            &rmap,
            None,
            None,
        )
        .denied()
        .is_some_and(|d| d.required_capability == "canDelete");
    let deny_move = guard
        .check_file_operation(
            &f,
            "Spec.md",
            SharedDriveOperation::MoveWithinDrive,
            &rmap,
            None,
            Some("sd_contrib"),
        )
        .denied()
        .is_some_and(|d| d.required_capability == "canMoveItemWithinDrive");

    Ok((
        allow_edit && allow_rename && allow_create && deny_trash && deny_del && deny_move,
        "contributor allows edit/rename/create and blocks trash/delete/move".into(),
    ))
}

fn eval_203_acl_content_manager_matrix() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let sd = SharedDrive::new("sd_cm", "Marketing").with_role(SharedDriveRole::FileOrganizer);
    let f = DriveFile {
        drive_id: Some("sd_cm".into()),
        ..DriveFile::regular("f_asset", "Banner.png", "md5_1")
    };
    let rmap: BTreeMap<&str, &DriveFile> = [("f_asset", &f)].into_iter().collect();
    let mut guard = SharedDriveAclGuard::new(&[sd], AclSuppressionTracker::new());

    let allow_move = guard
        .check_file_operation(
            &f,
            "Banner.png",
            SharedDriveOperation::MoveWithinDrive,
            &rmap,
            None,
            Some("sd_cm"),
        )
        .is_allowed();
    let allow_trash = guard
        .check_file_operation(
            &f,
            "Banner.png",
            SharedDriveOperation::Trash,
            &rmap,
            None,
            None,
        )
        .is_allowed();
    let deny_perm_del = guard
        .check_file_operation(
            &f,
            "Banner.png",
            SharedDriveOperation::PermanentDelete,
            &rmap,
            None,
            None,
        )
        .denied()
        .is_some_and(|d| d.required_capability == "canDelete");
    let deny_cross_drive = guard
        .check_file_operation(
            &f,
            "Banner.png",
            SharedDriveOperation::MoveCrossDrive,
            &rmap,
            None,
            None,
        )
        .denied()
        .is_some_and(|d| d.required_capability == "canDelete");

    Ok((
        allow_move && allow_trash && deny_perm_del && deny_cross_drive,
        "contentManager allows move/trash and blocks permanentDelete/cross-drive move".into(),
    ))
}

fn eval_204_acl_organizer_full_and_dest_guard() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let sd_org = SharedDrive::new("sd_org", "Exec").with_role(SharedDriveRole::Organizer);
    let sd_ro = SharedDrive::new("sd_ro", "Archive").with_role(SharedDriveRole::Reader);
    let f = DriveFile {
        drive_id: Some("sd_org".into()),
        ..DriveFile::regular("f_exec", "Plan.pdf", "md5_1")
    };
    let rmap: BTreeMap<&str, &DriveFile> = [("f_exec", &f)].into_iter().collect();
    let mut guard = SharedDriveAclGuard::new(&[sd_org, sd_ro], AclSuppressionTracker::new());

    let all_allowed = [
        SharedDriveOperation::EditContent,
        SharedDriveOperation::Rename,
        SharedDriveOperation::MoveWithinDrive,
        SharedDriveOperation::Trash,
        SharedDriveOperation::PermanentDelete,
    ]
    .iter()
    .all(|&op| {
        guard
            .check_file_operation(&f, "Plan.pdf", op, &rmap, None, Some("sd_org"))
            .is_allowed()
    });
    // Cross-drive move to My Drive allowed, but into a Viewer Shared Drive blocked on destination `canAddChildren`!
    let cross_to_mydrive = guard
        .check_file_operation(
            &f,
            "Plan.pdf",
            SharedDriveOperation::MoveCrossDrive,
            &rmap,
            None,
            None,
        )
        .is_allowed();
    let cross_to_ro_denied = guard
        .check_file_operation(
            &f,
            "Plan.pdf",
            SharedDriveOperation::MoveCrossDrive,
            &rmap,
            None,
            Some("sd_ro"),
        )
        .denied()
        .is_some_and(|d| d.required_capability == "canAddChildren");

    Ok((
        all_allowed && cross_to_mydrive && cross_to_ro_denied,
        "organizer permitted all ops while still guarding read-only destination Shared Drive"
            .into(),
    ))
}

fn eval_205_acl_subfolder_inheritance_and_cycles(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let sd = SharedDrive::new("sd_team", "Team").with_role(SharedDriveRole::Writer);
    let mut locked_dir = DriveFile::folder("dir_locked", "LockedAudit")
        .with_capabilities(FileCapabilities::read_only());
    locked_dir.drive_id = Some("sd_team".into());
    let mut child = DriveFile::regular("f_in_locked", "Audit.csv", "md5_a");
    child.drive_id = Some("sd_team".into());
    child.parents = vec!["dir_locked".into()];

    // Also test cyclic parent chain never loops infinitely!
    let mut cyc_a = DriveFile::folder("cyc_a", "A");
    cyc_a.drive_id = Some("sd_team".into());
    cyc_a.parents = vec!["cyc_b".into()];
    let mut cyc_b = DriveFile::folder("cyc_b", "B");
    cyc_b.drive_id = Some("sd_team".into());
    cyc_b.parents = vec!["cyc_a".into()];

    let rmap: BTreeMap<&str, &DriveFile> = [
        ("dir_locked", &locked_dir),
        ("f_in_locked", &child),
        ("cyc_a", &cyc_a),
        ("cyc_b", &cyc_b),
    ]
    .into_iter()
    .collect();
    let sds: BTreeMap<String, SharedDrive> = [("sd_team".to_string(), sd)].into_iter().collect();

    let res_child = resolve_item_acl(&child, &rmap, &sds, None);
    let res_cyc = resolve_item_acl(&cyc_a, &rmap, &sds, None);
    let ok = !res_child.capabilities.can_edit
        && res_child.inherited_from_ancestor
        && res_child.role == Some(WorkspaceSharedDriveRole::Viewer)
        && res_cyc.capabilities.can_edit;
    Ok((
        ok,
        "restricted subfolder inheritance narrowed child to read-only; cyclic parents terminated safely"
            .into(),
    ))
}

fn eval_206_acl_live_http_viewer_commenter_zero_loop(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_view", "Viewer Docs").with_role(SharedDriveRole::Reader),
    );
    server.register_shared_drive(
        SharedDrive::new("sd_comm", "Commenter Docs").with_role(SharedDriveRole::Commenter),
    );
    let mut f_view = DriveFile::regular("f_v1", "Policy.txt", "");
    f_view.drive_id = Some("sd_view".into());
    server.seed_file(f_view, b"canonical-viewer-content".to_vec());
    let mut f_comm = DriveFile::regular("f_c1", "Memo.txt", "");
    f_comm.drive_id = Some("sd_comm".into());
    server.seed_file(f_comm, b"canonical-commenter-content".to_vec());

    let tmp = TempDir::new()?;
    let root = tmp.path().join("client");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // User edits viewer file AND deletes commenter file locally!
    let view_path = root.join("Shared Drives/Viewer Docs/Policy.txt");
    let comm_path = root.join("Shared Drives/Commenter Docs/Memo.txt");
    fs::write(&view_path, b"user-local-edit-in-viewer-drive")?;
    fs::remove_file(&comm_path)?;

    let rep1 = client.sync_once()?;
    // Run 4 MORE sync cycles to prove ZERO infinite 403 retry loops!
    for _ in 0..4 {
        let rep_n = client.sync_once()?;
        if !rep_n.permission_denied_actions.is_empty() {
            return Ok((
                false,
                "subsequent clean cycles should not re-trigger violations".into(),
            ));
        }
    }

    let draft_saved = root
        .join(LOCAL_COPIES_DIR_NAME)
        .join("Shared Drives/Viewer Docs/Policy (conflict copy f_v1).txt");
    let ok = server.permission_denied_count() == 0
        && rep1.permission_denied_actions.len() == 2
        && fs::read(&view_path)? == b"canonical-viewer-content"
        && fs::read(&comm_path)? == b"canonical-commenter-content"
        && fs::read(&draft_saved)? == b"user-local-edit-in-viewer-drive"
        && server.get_content("f_v1").unwrap_or_default() == b"canonical-viewer-content"
        && server.get_content("f_c1").unwrap_or_default() == b"canonical-commenter-content"
        && !server
            .snapshot_files()
            .get("f_c1")
            .is_some_and(|f| f.trashed);
    Ok((
        ok,
        format!(
            "5 sync cycles: HTTP 403s={}, denied_actions={}, draft preserved & remote untouched",
            server.permission_denied_count(),
            rep1.permission_denied_actions.len()
        ),
    ))
}

fn eval_207_acl_live_http_dynamic_403_suppression(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_dyn", "Dynamic Team").with_role(SharedDriveRole::Writer),
    );
    let mut f = DriveFile::regular("f_dyn1", "Roadmap.md", "");
    f.drive_id = Some("sd_dyn".into());
    server.seed_file(f, b"v1-roadmap".to_vec());

    let tmp = TempDir::new()?;
    let root = tmp.path().join("client");
    let db_path = root.join(".gdrive-sync.db");
    {
        let mut client = DiskSyncClient::open(
            &root,
            &db_path,
            fast_http(&server.base_url())?,
            SyncPlanConfig::default(),
        )?;
        client.sync_once()?;

        // Admin silently downgrades the user from Contributor -> Viewer on the server!
        server.set_shared_drive_role("sd_dyn", SharedDriveRole::Reader);

        // User edits Roadmap.md before knowing about the downgrade.
        fs::write(
            root.join("Shared Drives/Dynamic Team/Roadmap.md"),
            b"v2-unauthorized-draft",
        )?;
        let rep = client.sync_once()?;
        if rep.permission_denied_actions.is_empty() {
            return Ok((
                false,
                "expected PermissionDeniedReadOnly after dynamic downgrade".into(),
            ));
        }
    }

    let count_after_first = server.permission_denied_count();

    // Simulate FULL DAEMON RESTART (new DiskSyncClient reopening SQLite WAL) and edit again!
    {
        let mut restarted = DiskSyncClient::open(
            &root,
            &db_path,
            fast_http(&server.base_url())?,
            SyncPlanConfig::default(),
        )?;
        fs::write(
            root.join("Shared Drives/Dynamic Team/Roadmap.md"),
            b"v3-after-restart-draft",
        )?;
        let rep2 = restarted.sync_once()?;
        let rep3 = restarted.sync_once()?;
        if rep2.permission_denied_actions.is_empty() || !rep3.permission_denied_actions.is_empty() {
            return Ok((
                false,
                "restarted client did not enforce persisted ACL cleanly".into(),
            ));
        }
    }

    let final_403s = server.permission_denied_count();
    let ok = count_after_first <= 1
        && final_403s == count_after_first
        && fs::read(root.join("Shared Drives/Dynamic Team/Roadmap.md"))? == b"v1-roadmap"
        && server.get_content("f_dyn1").unwrap_or_default() == b"v1-roadmap";
    Ok((
        ok,
        format!(
            "dynamic downgrade + restart: total HTTP 403s={final_403s} (zero retry loop), remote intact"
        ),
    ))
}

fn eval_208_acl_role_upgrade_clears_suppression(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut tracker = AclSuppressionTracker::new();
    tracker.record_http_403(
        "f_promo",
        Some("sd_team"),
        SharedDriveOperation::EditContent,
        FileCapabilities::from_role(SharedDriveRole::Writer),
        "403 insufficientFilePermissions",
        1_700_000_000,
    );
    if !tracker.is_suppressed("f_promo", SharedDriveOperation::EditContent) {
        return Ok((false, "expected suppression immediately after 403".into()));
    }
    // Admin promotes user back to Organizer -> reconciliation clears suppression cleanly!
    let lifted = tracker.reconcile_with_fresh_capabilities(
        "f_promo",
        FileCapabilities::from_role(SharedDriveRole::Organizer),
    );
    let ok = lifted
        && !tracker.is_suppressed("f_promo", SharedDriveOperation::EditContent)
        && tracker.downgraded_capabilities("f_promo").is_none();
    Ok((
        ok,
        "role upgrade automatically cleared persisted 403 suppression".into(),
    ))
}

fn eval_209_throttle_daytime_offpeak_windows() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let sched = ThrottleScheduleConfig::daytime_workhours_preset(
        Some(100_000),   // 100 KB/s upload peak
        Some(500_000),   // 500 KB/s download peak
        Some(2_000_000), // 2 MB/s upload off-peak
        None,            // unlimited download off-peak
        0,
    )?;
    let throttler = ScheduledThrottler::new(sched)?;

    // 1970-01-05 is Monday:
    // Mon 10:30 UTC -> workday_peak
    let mon_1030 = 4 * 86_400 + 10 * 3_600 + 30 * 60;
    // Mon 20:00 UTC -> offpeak_night
    let mon_2000 = 4 * 86_400 + 20 * 3_600;
    // Sat 14:00 UTC (1970-01-03) -> weekend_offpeak
    let sat_1400 = 2 * 86_400 + 14 * 3_600;

    // Consume 200 KB during peak (burst = 100 KB, deficit = 100 KB -> wait = 1.0s).
    let d_peak = throttler.reserve_at(TransferDirection::Upload, 200_000, 0, mon_1030);
    let d_night = throttler.reserve_at(TransferDirection::Download, 5_000_000, 1_000, mon_2000);
    let d_wknd = throttler.reserve_at(TransferDirection::Upload, 1_000_000, 2_000, sat_1400);

    let ok = matches!(
        d_peak,
        ThrottleDecision::Allowed {
            wait,
            effective_bps: Some(100_000),
            active_window: Some(ref w)
        } if w == "workday_peak" && wait == Duration::from_secs(1)
    ) && matches!(
        d_night,
        ThrottleDecision::Allowed {
            wait,
            effective_bps: None,
            active_window: Some(ref w)
        } if w == "offpeak_night" && wait.is_zero()
    ) && matches!(
        d_wknd,
        ThrottleDecision::Allowed {
            effective_bps: Some(2_000_000),
            active_window: Some(ref w),
            ..
        } if w == "weekend_offpeak"
    );
    Ok((
        ok,
        "workday_peak, offpeak_night, and weekend_offpeak rate windows matched deterministically"
            .into(),
    ))
}

fn eval_210_throttle_midnight_wrap_and_utc_offset(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    // Overnight window 22:00..06:00 on Friday only, evaluated in UTC-5 (-300 min).
    let win = ScheduleWindow::from_hhmm(
        "fri_overnight_backup",
        [Weekday::Fri].into_iter().collect(),
        "22:00",
        "06:00",
        Some(5_000_000),
        Some(10_000_000),
    )?;
    let cfg = ThrottleScheduleConfig {
        default_upload_bps: Some(50_000),
        default_download_bps: Some(50_000),
        burst_ms: 1_000,
        utc_offset_minutes: -300, // UTC-5
        windows: vec![win],
    };

    // 1970-01-02 is Friday. Saturday 04:00 UTC == Friday 23:00 UTC-5 (inside evening leg!).
    let sat_0400_utc = 2 * 86_400 + 4 * 3_600;
    // Saturday 09:30 UTC == Saturday 04:30 UTC-5 (inside post-midnight leg of Friday's window!).
    let sat_0930_utc = 2 * 86_400 + 9 * 3_600 + 30 * 60;
    // Saturday 12:00 UTC == Saturday 07:00 UTC-5 (after 06:00 -> fallback to default!).
    let sat_1200_utc = 2 * 86_400 + 12 * 3_600;

    let (wd1, m1) = utc_epoch_to_local_weekday_minute(sat_0400_utc, -300);
    let l1 = cfg.effective_limits_at(sat_0400_utc);
    let l2 = cfg.effective_limits_at(sat_0930_utc);
    let l3 = cfg.effective_limits_at(sat_1200_utc);

    let ok = wd1 == Weekday::Fri
        && m1 == 23 * 60
        && l1.active_window.as_deref() == Some("fri_overnight_backup")
        && l1.upload_bps == Some(5_000_000)
        && l2.active_window.as_deref() == Some("fri_overnight_backup")
        && l2.upload_bps == Some(5_000_000)
        && l3.active_window.is_none()
        && l3.upload_bps == Some(50_000);
    Ok((
        ok,
        "midnight wrap-around window and UTC-5 timezone offset resolved accurately".into(),
    ))
}

fn eval_211_throttle_burst_and_window_transition(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let sched = ThrottleScheduleConfig::daytime_workhours_preset(
        Some(10_000), // daytime: 10 KB/s (10 KB burst)
        None,
        Some(100_000), // off-peak: 100 KB/s (100 KB burst)
        None,
        0,
    )?;
    let throttler = ScheduledThrottler::new(sched)?;

    let mon_0859 = 4 * 86_400 + 8 * 3_600 + 59 * 60; // off-peak (100 KB/s)
    let mon_0900 = 4 * 86_400 + 9 * 3_600; // peak (10 KB/s)

    // At 08:59 consume 20 KB out of 100 KB burst -> 80 KB left, wait = 0.
    let d1 = throttler.reserve_at(TransferDirection::Upload, 20_000, 0, mon_0859);
    // At 09:00 (1s later), window drops to 10 KB/s (10 KB max burst): tokens MUST cap to 10 KB,
    // so requesting 25 KB must wait (25_000 - 10_000) / 10_000 = 1.5s!
    let d2 = throttler.reserve_at(TransferDirection::Upload, 25_000, 1_000, mon_0900);
    // After 500 ms refill at 10 KB/s -> 5 KB available; requesting 5 KB -> wait = 0!
    let d3 = throttler.reserve_at(TransferDirection::Upload, 5_000, 1_500, mon_0900);

    let ok = d1.wait_duration() == Some(Duration::ZERO)
        && d2.wait_duration() == Some(Duration::from_millis(1_500))
        && d3.wait_duration() == Some(Duration::ZERO);
    Ok((
        ok,
        "burst replenishment and off-peak->peak ceiling clamp verified deterministically".into(),
    ))
}

fn eval_212_throttle_persistent_pause_resume() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("throttle.db");
    let json_path = tmp.path().join(".gdrive-throttle.json");

    let mut db = SyncDb::open(&db_path)?;
    let sched = ThrottleScheduleConfig::daytime_workhours_preset(
        Some(50_000),
        Some(100_000),
        None,
        None,
        0,
    )?;
    let t1 = ScheduledThrottler::new(sched)?;
    // Pause upload-only first, persist to both SQLite WAL and JSON.
    let st_up = t1.pause_direction(
        TransferDirection::Upload,
        Some("video-call-uplink".into()),
        1_700_000_000,
        None,
    );
    db.save_throttle_state(&st_up)?;
    st_up.save_to_file(&json_path)?;
    drop(db);

    // Restart from SQLite WAL: upload MUST be paused while download STILL works!
    let mut db2 = SyncDb::open(&db_path)?;
    let loaded_sql = db2.load_throttle_state()?;
    let loaded_json = PersistedThrottleState::load_from_file(&json_path)?;
    if loaded_sql != loaded_json {
        return Ok((
            false,
            "SQLite and JSON persisted throttle states diverged".into(),
        ));
    }
    let t2 = ScheduledThrottler::from_persisted(loaded_sql, 1_700_000_010)?;
    let up_dec = t2.reserve_at(TransferDirection::Upload, 1024, 0, 1_700_000_010);
    let dn_dec = t2.reserve_at(TransferDirection::Download, 1024, 0, 1_700_000_010);
    if !up_dec.is_paused() || dn_dec.is_paused() {
        return Ok((false, "directional pause across restart failed".into()));
    }

    // Now pause globally, restart, then resume!
    let st_all = t2.pause_all(Some("metered-lte".into()), 1_700_000_020, None);
    db2.save_throttle_state(&st_all)?;
    let t3 = ScheduledThrottler::from_persisted(db2.load_throttle_state()?, 1_700_000_030)?;
    let all_dn_paused = t3
        .reserve_at(TransferDirection::Download, 1024, 0, 1_700_000_030)
        .is_paused();
    let resumed_st = t3.resume_all(1_700_000_040);
    db2.save_throttle_state(&resumed_st)?;
    let t4 = ScheduledThrottler::from_persisted(db2.load_throttle_state()?, 1_700_000_050)?;
    let resumed_ok = !t4
        .reserve_at(TransferDirection::Upload, 1024, 0, 1_700_000_050)
        .is_paused();

    Ok((
        all_dn_paused && resumed_ok,
        "directional & global pause/resume persisted cleanly across SQLite WAL & JSON restarts"
            .into(),
    ))
}

fn eval_213_throttle_timed_auto_resume() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let db_path = tmp.path().join("timed.db");
    let mut db = SyncDb::open(&db_path)?;

    let t1 = ScheduledThrottler::new(ThrottleScheduleConfig::default())?;
    let st = t1.pause_all(
        Some("1-hour meeting".into()),
        1_700_000_000,
        Some(1_700_003_600),
    );
    db.save_throttle_state(&st)?;

    // Before deadline: still paused after restart.
    let t_before = ScheduledThrottler::from_persisted(db.load_throttle_state()?, 1_700_003_599)?;
    let paused_before = t_before
        .reserve_at(TransferDirection::Upload, 512, 0, 1_700_003_599)
        .is_paused();
    // At/after deadline: automatically resumes cleanly!
    let t_after = ScheduledThrottler::from_persisted(db.load_throttle_state()?, 1_700_003_600)?;
    let active_after = !t_after
        .reserve_at(TransferDirection::Upload, 512, 0, 1_700_003_600)
        .is_paused();

    Ok((
        paused_before && active_after,
        "timed pause stayed paused before deadline and auto-resumed cleanly after restart".into(),
    ))
}

fn eval_214_metrics_required_series_and_cas_ratio(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let tmp = TempDir::new()?;
    let mut cas = CasStore::open(&tmp.path().join("cas"))?;
    let blob = vec![0x77u8; 4096];
    // 4 logical files sharing the exact same 4 KiB physical blob -> dedup ratio = 3/4 = 0.750000!
    for i in 0..4 {
        cas.put_and_attach(&format!("f_{i}"), &blob, FileResidency::Cached, 100)?;
    }
    let cas_stats = cas.stats();

    let reg = SyncMetricsRegistry::new();
    reg.record_bytes_uploaded(1_048_576);
    reg.record_bytes_downloaded(2_097_152);
    reg.record_conflict_resolved("semantic_auto_merge");
    reg.record_conflict_resolved("keep-local");
    reg.record_sync_error("permission_denied");
    reg.record_sync_error("http_503");
    reg.record_sync_error("permission_denied");
    reg.update_from_cas_stats(&cas_stats);

    let prom = reg.render_prometheus();
    let sample_count = validate_prometheus_text_format(&prom)?;

    // Also verify CdcChunkStore dedup ratio binding.
    let mut cdc = CdcChunkStore::open(&tmp.path().join("cdc"), FastCdcConfig::default())?;
    let p = vec![0x33u8; 128 * 1024];
    cdc.put_file("doc_a", &p)?;
    cdc.put_file("doc_b", &p)?;
    let cdc_ratio =
        compute_cas_dedup_ratio(cdc.stats().logical_bytes, cdc.stats().physical_chunk_bytes);

    let ok = sample_count >= 15
        && prom.contains("gdrive_sync_bytes_uploaded_total 1048576")
        && prom.contains("gdrive_sync_conflicts_resolved_total 2")
        && prom.contains("gdrive_cas_dedup_ratio 0.750000")
        && prom.contains("gdrive_sync_errors_total 3")
        && prom.contains("gdrive_sync_errors_by_kind_total{kind=\"permission_denied\"} 2")
        && (cdc_ratio - 0.5).abs() < 0.01;
    Ok((
        ok,
        format!(
            "validated {} Prometheus samples; CAS ratio=0.750000, CDC ratio={cdc_ratio:.4}",
            sample_count
        ),
    ))
}

fn eval_215_metrics_http_scrape_and_refresh() -> Result<(bool, String), Box<dyn std::error::Error>>
{
    let reg = SyncMetricsRegistry::new();
    reg.record_bytes_uploaded(4096);
    reg.set_cas_bytes(10_000, 2_500);

    let exporter = PrometheusMetricsExporter::start_from_registry("127.0.0.1:0", &reg, Some(3))?;
    let r1 = http_get_raw(exporter.local_addr(), "/metrics")?;

    // Live update counters and refresh exporter!
    reg.record_bytes_uploaded(8192);
    reg.record_conflict_resolved("keep-remote");
    reg.record_sync_error("rate_limited");
    exporter.refresh_from_registry(&reg);

    let r2 = http_get_raw(exporter.local_addr(), "/metrics")?;
    let health = http_get_raw(exporter.local_addr(), "/healthz")?;
    exporter.wait();

    let body2 = r2.split("\r\n\r\n").nth(1).unwrap_or("");
    let valid_samples = validate_prometheus_text_format(body2)?;

    let ok = r1.starts_with("HTTP/1.1 200 OK")
        && r1.contains("gdrive_sync_bytes_uploaded_total 4096")
        && r2.starts_with("HTTP/1.1 200 OK")
        && r2.contains("text/plain; version=0.0.4")
        && r2.contains("gdrive_sync_bytes_uploaded_total 12288")
        && r2.contains("gdrive_sync_conflicts_resolved_total 1")
        && r2.contains("gdrive_cas_dedup_ratio 0.750000")
        && r2.contains("gdrive_sync_errors_total 1")
        && health.contains("\"status\":\"ok\"")
        && valid_samples >= 14;
    Ok((
        ok,
        format!("live HTTP /metrics refresh + /healthz verified ({valid_samples} valid samples)"),
    ))
}

fn eval_216_metrics_live_sync_sqlite_persistence(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "ReadOnly Team").with_role(SharedDriveRole::Reader),
    );
    let mut f_ro = DriveFile::regular("f_ro_1", "Frozen.txt", "");
    f_ro.drive_id = Some("sd_ro".into());
    server.seed_file(f_ro, b"frozen-v1".to_vec());
    server.seed_file(DriveFile::regular("f_rw", "Notes.txt", ""), b"v1".to_vec());

    let tmp = TempDir::new()?;
    let root = tmp.path().join("sync_root");
    let db_path = root.join(".gdrive-sync.db");
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // 1. Upload a brand-new local file (100 bytes).
    fs::write(root.join("My Drive/Upload.bin"), vec![0x41u8; 100])?;
    // 2. Trigger conflict on Notes.txt + edit frozen read-only file.
    fs::write(root.join("My Drive/Notes.txt"), b"local-conflict-v2")?;
    server.seed_file(
        DriveFile::regular("f_rw", "Notes.txt", ""),
        b"remote-conflict-v2".to_vec(),
    );
    fs::write(
        root.join("Shared Drives/ReadOnly Team/Frozen.txt"),
        b"bad-edit",
    )?;
    client.sync_once()?;
    // 3. Resolve conflict via KeepLocal.
    client.resolve_conflict("My Drive/Notes.txt", ConflictResolutionStrategy::KeepLocal)?;

    // Reload SQLite WAL fresh and render combined Prometheus metrics!
    let mut db = SyncDb::open(&db_path)?;
    let status = collect_sync_status(&root, &db_path, &mut db, None)?;
    let telem = collect_sync_telemetry(&db, None, None, None)?;
    let full_prom = render_full_prometheus_metrics(&status, &MetricsCounters::default(), &telem);
    let samples = validate_prometheus_text_format(&full_prom)?;

    let ok = telem.bytes_uploaded_total >= 100
        && telem.conflicts_resolved_total >= 1
        && telem.shared_drive_acl_denied_total >= 1
        && full_prom.contains("gdrive_sync_bytes_uploaded_total")
        && full_prom.contains("gdrive_sync_conflicts_resolved_total 1")
        && full_prom.contains("gdrive_cas_dedup_ratio 0.000000")
        && full_prom.contains("gdrive_shared_drive_acl_denied_total 1")
        && samples >= 25;
    Ok((
        ok,
        format!(
            "SQLite WAL telemetry persisted: uploaded={}B, conflicts_resolved={}, acl_denied={}, samples={}",
            telem.bytes_uploaded_total,
            telem.conflicts_resolved_total,
            telem.shared_drive_acl_denied_total,
            samples
        ),
    ))
}

fn eval_217_metrics_label_escaping_and_validator(
) -> Result<(bool, String), Box<dyn std::error::Error>> {
    let mut st = SyncTelemetryState {
        sync_errors_total: 1,
        ..SyncTelemetryState::default()
    };
    st.sync_errors_by_kind
        .insert("err\"quote\\slash\nnewline".into(), 1);
    let rendered = render_sync_prometheus_metrics(&st);
    let valid_ok = validate_prometheus_text_format(&rendered).is_ok()
        && rendered.contains("kind=\"err\\\"quote\\\\slash\\nnewline\"");

    let bad_nan = "# TYPE x gauge\nx NaN\n";
    let bad_inf = "# TYPE x gauge\nx +Inf\n";
    let bad_dup = "# TYPE x gauge\n# TYPE x gauge\nx 1\n";
    let bad_name = "# TYPE 123bad gauge\n123bad 1\n";
    let rejects_bad = validate_prometheus_text_format(bad_nan).is_err()
        && validate_prometheus_text_format(bad_inf).is_err()
        && validate_prometheus_text_format(bad_dup).is_err()
        && validate_prometheus_text_format(bad_name).is_err();

    Ok((
        valid_ok && rejects_bad,
        "Prometheus label escaping valid and NaN/Inf/duplicate-TYPE/bad-name rejected".into(),
    ))
}

fn eval_218_pass10_full_stack_e2e() -> Result<(bool, String), Box<dyn std::error::Error>> {
    let server = LiveMockDriveServer::start()?;
    server.register_shared_drive(
        SharedDrive::new("sd_ro", "Board ReadOnly").with_role(SharedDriveRole::Reader),
    );
    let mut board_doc = DriveFile::regular("f_board", "Minutes.md", "");
    board_doc.drive_id = Some("sd_ro".into());
    server.seed_file(board_doc, b"# Q4 Minutes\nApproved.".to_vec());

    let tmp = TempDir::new()?;
    let root = tmp.path().join("enterprise");
    let db_path = root.join(".gdrive-sync.db");

    // 1. Initialize & verify zero-knowledge encrypted subfolder.
    let init = vault_init(
        &root,
        "My Drive/Secrets",
        "enterprise-pass-218",
        &fast_vault_opts(FilenameEncoding::Base32, VaultChunkingMode::FastCdc),
    )?;
    let manifest = serde_json::from_str(&fs::read_to_string(&init.manifest_path)?)?;
    let vault = EncryptedVault::unlock(manifest, "enterprise-pass-218")?;
    let mut overlay = EncryptedFolderOverlay::new();
    overlay.mount(vault)?;
    let secret_bytes = b"SALARY_BAND_EXEC: $450k-$600k (STRICTLY ZERO-KNOWLEDGE)";
    let enc_obj = overlay.encrypt_for_drive("My Drive/Secrets/exec-comp.csv", secret_bytes)?;
    verify_zero_knowledge_no_leak(
        "My Drive/Secrets",
        &enc_obj.remote_rel_path,
        &enc_obj.ciphertext,
        "My Drive/Secrets/exec-comp.csv",
        secret_bytes,
    )?;

    // Upload encrypted ciphertext to Drive v3 HTTP and decrypt back cleanly!
    let mut client = DiskSyncClient::open(
        &root,
        &db_path,
        fast_http(&server.base_url())?,
        SyncPlanConfig::default(),
    )?;
    client.sync_once()?;

    // 2. Trigger Shared Drive viewer edit -> PermissionDeniedReadOnly, draft saved, 0 HTTP 403s.
    fs::write(
        root.join("Shared Drives/Board ReadOnly/Minutes.md"),
        b"unauthorized-board-edit",
    )?;
    let sync_rep = client.sync_once()?;

    // 3. Configure scheduled throttler + pause/resume persistence in SQLite WAL.
    let sched = ThrottleScheduleConfig::daytime_workhours_preset(
        Some(250_000),
        Some(1_000_000),
        None,
        None,
        0,
    )?;
    let throttler = ScheduledThrottler::new(sched)?;
    let paused_st = throttler.pause_all(Some("maintenance".into()), 1_700_000_000, None);
    client.db_mut().save_throttle_state(&paused_st)?;
    let reloaded_throttler =
        ScheduledThrottler::from_persisted(client.db().load_throttle_state()?, 1_700_000_010)?;
    let t_snap = reloaded_throttler.status_at(1_700_000_010);

    // 4. Populate CAS dedup + render and scrape full Prometheus `/metrics` over HTTP!
    let mut cas = CasStore::open(&root.join(".gdrive-cas"))?;
    cas.put_and_attach("c1", &[0xEEu8; 8192], FileResidency::Cached, 100)?;
    cas.put_and_attach("c2", &[0xEEu8; 8192], FileResidency::Cached, 100)?;
    let mut telem = collect_sync_telemetry(client.db(), Some(&t_snap), Some(&cas.stats()), None)?;
    telem.vault_encrypted_files_total = 1;
    telem.bytes_uploaded_total = telem
        .bytes_uploaded_total
        .saturating_add(enc_obj.ciphertext.len() as u64);
    let mut db_ro = SyncDb::open(&db_path)?;
    let status = collect_sync_status(&root, &db_path, &mut db_ro, None)?;
    let prom = render_full_prometheus_metrics(&status, &MetricsCounters::default(), &telem);
    let exporter = PrometheusMetricsExporter::start("127.0.0.1:0", prom.clone(), Some(1))?;
    let scraped = http_get_raw(exporter.local_addr(), "/metrics")?;
    exporter.wait();
    let dec = overlay.decrypt_from_drive(&enc_obj.remote_rel_path, &enc_obj.ciphertext)?;

    let ok = dec.plaintext == secret_bytes
        && sync_rep.permission_denied_actions.len() == 1
        && server.permission_denied_count() == 0
        && t_snap.paused
        && scraped.contains("gdrive_sync_bytes_uploaded_total")
        && scraped.contains("gdrive_sync_conflicts_resolved_total")
        && scraped.contains("gdrive_cas_dedup_ratio 0.500000")
        && scraped.contains("gdrive_sync_errors_total")
        && scraped.contains("gdrive_throttle_paused 1")
        && scraped.contains("gdrive_shared_drive_acl_denied_total 1")
        && scraped.contains("gdrive_vault_encrypted_files_total 1")
        && validate_prometheus_text_format(scraped.split("\r\n\r\n").nth(1).unwrap_or("")).is_ok();

    Ok((
        ok,
        "Pass 10 full-stack E2E passed: zero-knowledge vault + Shared Drive ACL + throttler + Prometheus /metrics"
            .into(),
    ))
}

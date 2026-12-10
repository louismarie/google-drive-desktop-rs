use crate::checksum::{md5_hex, sha256_hex, Md5Hasher, Sha256Hasher};
use crate::error::GDriveError;
use crate::http_drive::write_bytes_atomically;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Minimum allowed FastCDC chunk size bound (64 bytes).
pub const MIN_CDC_CHUNK_SIZE: usize = 64;
/// Default FastCDC minimum chunk size (16 KiB).
pub const DEFAULT_CDC_MIN_SIZE: usize = 16 * 1024;
/// Default FastCDC average target chunk size (64 KiB).
pub const DEFAULT_CDC_AVG_SIZE: usize = 64 * 1024;
/// Default FastCDC maximum chunk size (256 KiB).
pub const DEFAULT_CDC_MAX_SIZE: usize = 256 * 1024;
/// Default FastCDC normalization level (`nc = 2`, per Xia et al. USENIX ATC '16).
pub const DEFAULT_CDC_NORMALIZATION_LEVEL: u8 = 1;

/// Deterministic 256-entry 64-bit Gear rolling hash table (SplitMix64-derived from pi seed).
const GEAR_TABLE: [u64; 256] = [
    0x2cb0_f69f_4abe_a221,
    0x9417_0347_2314_8989,
    0xdd55_5950_609d_fe03,
    0xdbaf_b150_deb1_2800,
    0x7e78_9b2e_6c44_2cb6,
    0xf41e_5636_c7e4_f8c4,
    0x0959_d150_f8fb_a7e4,
    0xa973_16f1_3cdb_9eea,
    0x74cd_8258_f952_0068,
    0x55c7_4a62_e116_868b,
    0xd2f4_c799_a202_3cbd,
    0xdf98_cb79_a37b_51b9,
    0x396f_5885_524f_3905,
    0xaf1d_5638_6ca3_b276,
    0xa9ff_be6b_5104_e85a,
    0x6bd0_c51b_9fd5_33b3,
    0x980c_e91c_50ab_4b56,
    0x28ac_3957_80fe_62c5,
    0x7689_12e3_a6bc_edc7,
    0x50b3_e8c9_332c_7c88,
    0xce3b_bfe5_20bd_47da,
    0xcba6_c8e8_e0bb_7c4f,
    0xbf19_4db8_434a_346d,
    0x7d8f_2a7b_6041_6d7f,
    0x0849_d1f6_e0e1_0a5e,
    0x7654_b590_d064_e22f,
    0x16d1_da95_07df_3af2,
    0xf63a_ef10_89ea_30e4,
    0x9ade_6673_cc6c_522b,
    0x4c75_bc27_4e37_087c,
    0xd35e_12b4_9f51_f27b,
    0x22dd_f2ff_cee4_81ea,
    0x0600_7fb1_3c59_a1f1,
    0x8966_a38c_651e_a4da,
    0x2524_2f01_8fc0_1ac6,
    0xa73e_c74f_a31b_717c,
    0x7ee0_abdd_9797_d3a2,
    0x5c06_ff7d_c4ac_1880,
    0x8434_e410_42c2_8a7d,
    0x770a_372d_6432_7351,
    0xeed9_40da_d9e9_c06d,
    0x8977_e936_4652_4825,
    0xa989_7f0a_62a5_1616,
    0xa35d_4250_c53f_2b3a,
    0x4072_542a_94b9_c33e,
    0x3154_a7a6_2447_e8ab,
    0x6868_6571_2a1a_245e,
    0x0fba_6772_7d7b_3b98,
    0x0634_e202_4536_912f,
    0xd9ff_52a2_6cf9_881a,
    0x9435_dc03_99f9_32da,
    0x18d3_9fc1_af93_e7f0,
    0x12f7_147c_1e7f_46ab,
    0xdedf_6678_3edd_b4a0,
    0x6f75_4806_1455_4798,
    0xe40e_95e8_ef84_bde2,
    0xbb41_fe60_1fef_b566,
    0x5c37_02e4_c7bf_19f1,
    0x8c7d_1d0d_3d4a_8ec5,
    0xee77_9996_ba62_dccb,
    0x80cc_b15b_f530_844b,
    0xdf56_e7dc_4d57_959c,
    0x9eb8_6a81_fe90_b68e,
    0x6a25_741f_a696_fbd3,
    0x7009_3463_85a4_5644,
    0x8f4a_cc8c_1520_dd73,
    0x75a5_9d61_ae0f_8464,
    0xd960_0a5f_4b8b_735c,
    0x90ee_70d4_c277_4058,
    0x8a5f_6c4b_9a61_3341,
    0xbae9_4e09_7390_fd42,
    0x6537_2770_8a8c_ae7c,
    0x54a6_4593_163b_976f,
    0x551f_b926_1926_a565,
    0x903b_2aad_4c38_672a,
    0x8373_1d92_9aa1_ff24,
    0x4831_1d2e_c01f_36ed,
    0x53a5_db5b_92e3_13ef,
    0xd3b8_cb60_8aab_8b70,
    0x0f02_2cd0_22ea_0cbf,
    0xba7e_97a1_2f21_baa6,
    0xb895_acc1_e36f_3046,
    0x88cb_4b1a_dbf0_f0c0,
    0xa08f_47ed_d89b_430b,
    0x4060_ccb3_6efd_6c18,
    0x0dcf_835f_b6b9_345e,
    0x38df_4ac4_6ee5_762b,
    0x9863_6035_7932_dcbd,
    0xbdeb_8d63_741f_e7d9,
    0x5d23_cb0a_edff_c430,
    0x6a5e_fe3a_8421_00a4,
    0x0d4c_c01b_f4e0_9a16,
    0x03db_ef42_17c9_7212,
    0x3d8d_ed6c_69c8_b3ac,
    0x53d2_90fa_4dce_e280,
    0x00ce_7064_7800_0997,
    0xbdf7_b12c_5675_6763,
    0x06c9_9071_719d_c103,
    0xd589_7678_e0df_3fee,
    0x7442_9d9a_c72f_7146,
    0x9730_ae76_9149_cbba,
    0x10ec_1a63_6fd6_612d,
    0x5dc5_d9ea_650f_a766,
    0xb360_e068_cac3_adc2,
    0xf8df_11cb_5ce1_7a0c,
    0xa929_2bba_e219_1df9,
    0x3f3d_1691_57da_4aef,
    0x41d2_dab3_3367_f9df,
    0x95e6_71ee_fbd3_3cae,
    0xd5be_dcac_b64a_8fa9,
    0xe494_760f_1ba4_5656,
    0x21b5_56b8_b6ee_2c5f,
    0xa1ed_31d3_d69b_05cc,
    0x0258_19f9_71a3_9e83,
    0xb9b3_379a_4081_919a,
    0x5507_5864_0bf1_4a28,
    0x151f_eebb_4e04_0f10,
    0x4234_90df_7adf_c8b3,
    0x8bae_8d6e_276c_88e4,
    0x526d_d4f7_2081_1612,
    0xffd5_fb93_b0b2_d28c,
    0xa9ab_b68f_8302_15a8,
    0x1751_110c_78d0_39fe,
    0x103f_09c7_6e08_c0b5,
    0x2862_583c_e905_324f,
    0x9398_2975_1e94_5862,
    0xfd2b_af95_4395_47ee,
    0x3f96_e3e8_8a7e_3ef0,
    0x3db3_4783_d40d_6e72,
    0xb2fd_49e4_1fa2_5861,
    0x18d2_c928_bf0b_c4a3,
    0x2806_ff0a_63ce_82b4,
    0x8674_8de3_e144_04e4,
    0xa22a_e3b5_ff1a_68ce,
    0x3162_14df_224e_0d71,
    0xd8fb_60f9_bcdd_e6b5,
    0x7593_1e90_d5b6_88cd,
    0x9797_4eee_0cea_70ba,
    0x3c0e_3e31_c228_6c53,
    0x538b_c977_baa5_c994,
    0xf384_a290_8191_bd29,
    0x0e28_d068_38b5_55d6,
    0xe3cf_2205_411e_6d7a,
    0xedec_b325_806e_77f0,
    0x5b84_63e7_456b_20b8,
    0x5569_ba97_1a13_cabd,
    0x97d3_d2e3_44f1_e484,
    0x1770_4ebf_a549_1f08,
    0xd068_9687_95a3_2b72,
    0x7d57_9c7c_04ae_a72a,
    0x056f_6c5d_6e07_d38d,
    0x8267_cc6e_c506_9efc,
    0xdf27_0c1e_f218_52df,
    0x75f3_cfa3_ff5b_74a8,
    0x9453_cd41_c909_3294,
    0xad8c_c50d_0215_8220,
    0x494a_8e68_b681_1522,
    0xfdc2_dc1f_b526_a978,
    0xa00d_7fb4_7afa_2772,
    0x02a5_a6b2_2b45_d376,
    0xdb7a_3206_86bd_2cbb,
    0xbb7e_c9db_8ed8_4107,
    0xa041_9a50_6cb5_35ef,
    0x7516_78b4_c82d_1e2a,
    0xd6a0_398c_a01e_f5ac,
    0xbec9_d0e6_fd0b_27e8,
    0x363e_d5d9_97c5_10ea,
    0xaa8c_fd10_1861_575f,
    0xc35f_6c57_190c_3646,
    0xaa58_edd1_230b_6282,
    0xaee6_bb4c_9950_9c3a,
    0x6a1e_8c62_db7b_532b,
    0xd275_c05e_4924_350a,
    0xdd5c_0daa_5d4b_823e,
    0xa9ae_1099_9c1f_45da,
    0xd077_8e07_6a84_6e20,
    0x6f73_04ae_cd9b_bf45,
    0x692a_b383_113c_68ae,
    0x8b02_8035_6f48_4328,
    0x9986_6efb_37b7_2076,
    0xb579_7760_c710_8ba6,
    0x439f_ebc3_3d5c_0ca0,
    0xa306_a36c_73e8_1d09,
    0xa927_b037_250b_c6b9,
    0xdf2b_de70_9a68_740b,
    0xedcd_7067_20f9_32cc,
    0x61a8_84c3_01ee_6d4e,
    0x8108_0842_90f3_f2ef,
    0x2832_1ea1_1485_bd62,
    0x969e_36e0_e6f9_b6de,
    0x3e6b_1d5c_f28c_5483,
    0xc72e_bc00_7007_6b77,
    0x13d7_3121_a7a4_48f6,
    0x2274_3fa7_95fe_b53a,
    0x2bd6_08cc_a780_3150,
    0xcae4_b572_3d21_581c,
    0x8e70_bbb8_7a85_a239,
    0xd980_23b8_73b1_29ae,
    0x77b6_9e4f_cfe5_3920,
    0x0508_e387_973f_9b5f,
    0xbf29_66d2_83c6_4f11,
    0xaecd_f570_19e2_3471,
    0x36e7_a8e9_98fe_1e04,
    0x0780_542b_b39c_8cd9,
    0x4095_e66d_ab7a_ee65,
    0x2086_7042_01a7_469e,
    0x5a5d_6984_42d2_e216,
    0xe421_1067_3948_5e0c,
    0xea88_e48d_6eed_d5ed,
    0xf8f9_1dad_5142_564d,
    0x0504_199b_2e70_f466,
    0xa0b0_e2c6_526d_6ee5,
    0xfb3b_ef18_a0e0_c8a9,
    0x197b_1a52_36d9_566b,
    0xb14e_3945_730a_5bdf,
    0xb9b7_d690_6877_ea75,
    0xf618_a46b_8de6_1fc1,
    0x3fb8_8949_7a2f_1241,
    0xb3ae_eaf7_fefa_8bc5,
    0xcbe1_00a2_efd6_3f9a,
    0x3556_1525_43cc_4204,
    0xd960_5d47_0d63_ab58,
    0x1554_5749_b38b_81b5,
    0x22db_5baa_269e_9752,
    0x7800_40e3_0aa2_c9e6,
    0xc180_448b_0640_c9cb,
    0x6b2a_4924_83c9_456e,
    0xa76c_ee29_e128_036c,
    0x089f_699d_6bb0_f074,
    0x29fa_f344_4484_6eca,
    0xb3c9_8202_3f05_a58b,
    0xe6ef_c665_81e0_3a5a,
    0x5293_9eb6_4b75_8485,
    0xf935_4e3d_f005_a534,
    0xc68b_2a01_2aa9_9d70,
    0xea7d_677d_c139_7e0f,
    0x1734_bd4c_86de_6e03,
    0x0356_a824_5938_8a9f,
    0xc43a_a3ec_e426_6ee2,
    0x893b_c7d1_412e_ae2d,
    0x3aab_4974_4f9b_080e,
    0xed29_4b9d_fc77_6923,
    0xcd6e_499b_5d4d_ade2,
    0x9550_e1f6_c3b3_6609,
    0x2283_c0a2_7f96_4ef1,
    0x3a97_6091_9b27_6c63,
    0xdec8_b250_69a7_0cfb,
    0x3b5f_ab43_05a8_19c8,
    0x37ac_cf03_3fb2_6034,
    0x9c01_f1c5_2e85_78dd,
    0xc810_f467_6d87_01df,
    0x6233_712c_854b_1dfc,
    0x90fa_9224_6448_45d6,
    0x9305_a3af_e347_f3d0,
    0xd5e6_6dbd_1941_872b,
    0xe23f_a3d2_ba84_472e,
];

#[inline]
fn gear_word(byte: u8) -> u64 {
    GEAR_TABLE.get(usize::from(byte)).copied().unwrap_or(0)
}

/// Configuration for pure-Rust Gear-hash FastCDC content-defined chunking.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct FastCdcConfig {
    pub min_size: usize,
    pub avg_size: usize,
    pub max_size: usize,
    /// Normalization level (`0..=3`): shifts cutpoint mask by `±nc` bits around `avg_size`
    /// to tighten the chunk-size distribution around `avg_size`.
    pub normalization_level: u8,
}

impl Default for FastCdcConfig {
    fn default() -> Self {
        Self {
            min_size: DEFAULT_CDC_MIN_SIZE,
            avg_size: DEFAULT_CDC_AVG_SIZE,
            max_size: DEFAULT_CDC_MAX_SIZE,
            normalization_level: DEFAULT_CDC_NORMALIZATION_LEVEL,
        }
    }
}

impl FastCdcConfig {
    /// Creates and validates a [`FastCdcConfig`] with `min_size <= avg_size <= max_size`.
    pub fn new(min_size: usize, avg_size: usize, max_size: usize) -> Result<Self, GDriveError> {
        let cfg = Self {
            min_size,
            avg_size,
            max_size,
            normalization_level: DEFAULT_CDC_NORMALIZATION_LEVEL,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Creates a compact preset (2 KiB min / 8 KiB avg / 32 KiB max) suited for smaller files.
    pub fn compact() -> Self {
        Self {
            min_size: 2 * 1024,
            avg_size: 8 * 1024,
            max_size: 32 * 1024,
            normalization_level: DEFAULT_CDC_NORMALIZATION_LEVEL,
        }
    }

    /// Validates all chunking bounds and mask invariants.
    pub fn validate(&self) -> Result<(), GDriveError> {
        if self.min_size < MIN_CDC_CHUNK_SIZE {
            return Err(GDriveError::InvalidConfig(format!(
                "FastCDC min_size {} must be >= {}",
                self.min_size, MIN_CDC_CHUNK_SIZE
            )));
        }
        if !self.avg_size.is_power_of_two() {
            return Err(GDriveError::InvalidConfig(format!(
                "FastCDC avg_size {} must be a power of two",
                self.avg_size
            )));
        }
        if self.min_size > self.avg_size || self.avg_size > self.max_size {
            return Err(GDriveError::InvalidConfig(format!(
                "FastCDC bounds must satisfy min_size ({}) <= avg_size ({}) <= max_size ({})",
                self.min_size, self.avg_size, self.max_size
            )));
        }
        if self.normalization_level > 3 {
            return Err(GDriveError::InvalidConfig(format!(
                "FastCDC normalization_level {} must be in 0..=3",
                self.normalization_level
            )));
        }
        Ok(())
    }

    /// Computes normalized `(mask_s, mask_l)` placed in the upper bits of the 64-bit Gear
    /// fingerprint so every mask bit reflects a full 32..64-byte sliding history window.
    fn normalized_masks(&self) -> (u64, u64) {
        let avg_bits = self.avg_size.trailing_zeros();
        let nc = u32::from(self.normalization_level);
        let bits_s = avg_bits.saturating_add(nc).clamp(1, 32);
        let bits_l = avg_bits.saturating_sub(nc).clamp(1, 32);
        let mask_s = u64::MAX.wrapping_shl(64 - bits_s);
        let mask_l = u64::MAX.wrapping_shl(64 - bits_l);
        (mask_s, mask_l)
    }
}

/// Metadata descriptor for a single content-defined chunk inside a file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcChunkSpan {
    pub offset: u64,
    pub length: usize,
    pub sha256_hex: String,
    pub md5_hex: String,
}

/// Complete content-defined chunk manifest for one logical file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcChunkManifest {
    pub file_id: String,
    pub total_size: u64,
    pub file_md5_hex: String,
    pub file_sha256_hex: String,
    pub config: FastCdcConfig,
    pub chunks: Vec<CdcChunkSpan>,
}

/// Delta comparison summary between two content-defined chunk lists (e.g., before/after an edit).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcDeltaReport {
    pub old_chunks: usize,
    pub new_chunks: usize,
    pub reused_chunks: usize,
    pub added_chunks: usize,
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub reused_bytes: u64,
    pub added_bytes: u64,
    /// Chunk-level deduplication ratio in basis points (`0..=10000`, where `9500` = `95.00%`).
    pub chunk_reuse_bps: u64,
    /// Byte-level deduplication ratio in basis points (`0..=10000`, where `9500` = `95.00%`).
    pub byte_reuse_bps: u64,
}

/// Outcome returned when storing a file into [`CdcChunkStore`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcPutReport {
    pub file_id: String,
    pub total_size: u64,
    pub total_chunks: usize,
    pub reused_chunks: usize,
    pub new_chunks: usize,
    pub reused_bytes: u64,
    pub physical_bytes_written: u64,
    /// Byte deduplication ratio in basis points (`0..=10000`).
    pub dedup_ratio_bps: u64,
    pub file_md5_hex: String,
    pub file_sha256_hex: String,
}

/// Aggregate deduplication statistics for [`CdcChunkStore`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcStoreStats {
    pub unique_chunks: usize,
    pub total_manifests: usize,
    pub physical_chunk_bytes: u64,
    pub logical_bytes: u64,
    pub dedup_saved_bytes: u64,
    /// Savings ratio in basis points (`0..=10000`).
    pub dedup_saved_bps: u64,
}

/// Deterministic report produced by [`CdcChunkStore::gc`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcGcReport {
    pub initial_chunks: usize,
    pub removed_chunks: usize,
    pub freed_bytes: u64,
    pub remaining_chunks: usize,
    pub remaining_bytes: u64,
}

/// Metadata tracked for each unique physical FastCDC chunk on disk.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CdcChunkEntry {
    pub sha256_hex: String,
    pub md5_hex: String,
    pub size: usize,
    pub ref_count: usize,
}

/// Finds the next FastCDC cutpoint length inside `slice` (`1..=slice.len()`).
///
/// Guarantees:
/// - If `slice.len() <= config.min_size`, returns `slice.len()`.
/// - Otherwise returns a cut length in `config.min_size..=slice.len().min(config.max_size)`.
/// - Pure Gear rolling hash with high-bit normalized masks for shift-invariance.
pub fn fastcdc_next_cut(slice: &[u8], config: &FastCdcConfig) -> usize {
    let len = slice.len();
    if len <= config.min_size {
        return len;
    }

    let max_end = len.min(config.max_size);
    let normal_end = len.min(config.avg_size).max(config.min_size);
    let (mask_s, mask_l) = config.normalized_masks();

    // Warm the 64-byte rolling window up to `min_size` so bit 63 immediately reflects 64 bytes
    // of content context when cut-point evaluation begins at `min_size`.
    let warm_start = config.min_size.saturating_sub(64);
    let mut fp: u64 = 0;
    if let Some(warmup) = slice.get(warm_start..config.min_size) {
        for &b in warmup {
            fp = (fp << 1).wrapping_add(gear_word(b));
        }
    }

    // Phase 1 (`min_size .. normal_end`): stricter mask `mask_s`.
    if let Some(phase1) = slice.get(config.min_size..normal_end) {
        for (rel, &b) in phase1.iter().enumerate() {
            fp = (fp << 1).wrapping_add(gear_word(b));
            if (fp & mask_s) == 0 {
                return config.min_size + rel + 1;
            }
        }
    }

    // Phase 2 (`normal_end .. max_end`): looser mask `mask_l`.
    if let Some(phase2) = slice.get(normal_end..max_end) {
        for (rel, &b) in phase2.iter().enumerate() {
            fp = (fp << 1).wrapping_add(gear_word(b));
            if (fp & mask_l) == 0 {
                return normal_end + rel + 1;
            }
        }
    }

    max_end
}

/// Partitions `data` into content-defined `(offset, length)` chunk boundaries using FastCDC.
pub fn fastcdc_cut_boundaries(
    data: &[u8],
    config: &FastCdcConfig,
) -> Result<Vec<(usize, usize)>, GDriveError> {
    config.validate()?;
    if data.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity((data.len() / config.avg_size).saturating_add(2));
    let mut offset = 0usize;
    while offset < data.len() {
        let Some(remaining) = data.get(offset..) else {
            break;
        };
        let cut = fastcdc_next_cut(remaining, config);
        if cut == 0 {
            break;
        }
        out.push((offset, cut));
        offset = offset.saturating_add(cut);
    }
    Ok(out)
}

/// Chunks `data` with FastCDC and computes SHA-256 + MD5 digests for every chunk.
pub fn fastcdc_chunk_bytes(
    data: &[u8],
    config: &FastCdcConfig,
) -> Result<Vec<CdcChunkSpan>, GDriveError> {
    let boundaries = fastcdc_cut_boundaries(data, config)?;
    let mut spans = Vec::with_capacity(boundaries.len());
    for (offset, length) in boundaries {
        let end = offset.saturating_add(length);
        let slice = data.get(offset..end).unwrap_or(&[]);
        spans.push(CdcChunkSpan {
            offset: offset as u64,
            length,
            sha256_hex: sha256_hex(slice),
            md5_hex: md5_hex(slice),
        });
    }
    Ok(spans)
}

/// Streams `reader` in bounded `O(max_size)` RAM and produces the exact same FastCDC chunks
/// and full-file `(md5_hex, sha256_hex)` digests as in-memory [`fastcdc_chunk_bytes`].
pub fn fastcdc_chunk_reader<R: Read>(
    reader: &mut R,
    config: &FastCdcConfig,
) -> Result<(Vec<CdcChunkSpan>, u64, String, String), GDriveError> {
    config.validate()?;
    let mut buf: Vec<u8> = Vec::with_capacity(config.max_size.saturating_mul(2));
    let mut read_scratch = vec![0u8; 64 * 1024];
    let mut spans = Vec::new();
    let mut file_md5 = Md5Hasher::new();
    let mut file_sha256 = Sha256Hasher::new();
    let mut offset: u64 = 0;
    let mut eof = false;

    loop {
        while !eof && buf.len() < config.max_size {
            let n = reader.read(&mut read_scratch)?;
            if n == 0 {
                eof = true;
                break;
            }
            if let Some(chunk) = read_scratch.get(..n) {
                file_md5.update(chunk);
                file_sha256.update(chunk);
                buf.extend_from_slice(chunk);
            }
        }

        if buf.is_empty() {
            break;
        }

        // Only cut when we have at least `max_size` buffered OR we reached EOF,
        // guaranteeing 100% identical boundaries to in-memory chunking.
        if !eof && buf.len() < config.max_size {
            continue;
        }

        let cut = fastcdc_next_cut(&buf, config);
        if cut == 0 {
            break;
        }
        let piece = buf.get(..cut).unwrap_or(&[]);
        spans.push(CdcChunkSpan {
            offset,
            length: cut,
            sha256_hex: sha256_hex(piece),
            md5_hex: md5_hex(piece),
        });
        offset = offset.saturating_add(cut as u64);
        buf.drain(..cut);

        if eof && buf.is_empty() {
            break;
        }
    }

    Ok((
        spans,
        offset,
        file_md5.finalize_hex(),
        file_sha256.finalize_hex(),
    ))
}

/// Compares two FastCDC chunk sequences (`old` vs `new`) to quantify content-defined dedup reuse.
pub fn fastcdc_compare_chunks(old: &[CdcChunkSpan], new: &[CdcChunkSpan]) -> CdcDeltaReport {
    let old_hashes: BTreeSet<&str> = old.iter().map(|c| c.sha256_hex.as_str()).collect();
    let old_bytes: u64 = old.iter().map(|c| c.length as u64).sum();
    let new_bytes: u64 = new.iter().map(|c| c.length as u64).sum();

    let mut reused_chunks = 0usize;
    let mut added_chunks = 0usize;
    let mut reused_bytes = 0u64;
    let mut added_bytes = 0u64;

    for chunk in new {
        if old_hashes.contains(chunk.sha256_hex.as_str()) {
            reused_chunks += 1;
            reused_bytes = reused_bytes.saturating_add(chunk.length as u64);
        } else {
            added_chunks += 1;
            added_bytes = added_bytes.saturating_add(chunk.length as u64);
        }
    }

    let chunk_reuse_bps = if new.is_empty() {
        10_000
    } else {
        let num = (reused_chunks as u128).saturating_mul(10_000);
        u64::try_from(num / (new.len() as u128)).unwrap_or(10_000)
    };
    let byte_reuse_bps = if new_bytes == 0 {
        10_000
    } else {
        let num = (reused_bytes as u128).saturating_mul(10_000);
        u64::try_from(num / (new_bytes as u128)).unwrap_or(10_000)
    };

    CdcDeltaReport {
        old_chunks: old.len(),
        new_chunks: new.len(),
        reused_chunks,
        added_chunks,
        old_bytes,
        new_bytes,
        reused_bytes,
        added_bytes,
        chunk_reuse_bps,
        byte_reuse_bps,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CdcIndexSnapshot {
    chunks: BTreeMap<String, CdcChunkEntry>,
    manifests: BTreeMap<String, CdcChunkManifest>,
}

/// Content-defined block-level CAS chunk store layered over the local stream cache directory.
///
/// Stores deduplicated FastCDC chunks under `<root_dir>/cdc/chunks/<aa>/<sha256>.chunk` and
/// atomic file manifests under `<root_dir>/cdc/cdc-index.json`, guaranteeing byte-for-byte
/// reconstruction with exact MD5 and SHA-256 integrity verification.
pub struct CdcChunkStore {
    root_dir: PathBuf,
    config: FastCdcConfig,
    chunks: BTreeMap<String, CdcChunkEntry>,
    manifests: BTreeMap<String, CdcChunkManifest>,
}

impl CdcChunkStore {
    /// Opens (or initializes) a FastCDC chunk store rooted inside `cas_root_dir`.
    pub fn open(cas_root_dir: &Path, config: FastCdcConfig) -> Result<Self, GDriveError> {
        config.validate()?;
        let cdc_dir = cas_root_dir.join("cdc");
        let chunks_dir = cdc_dir.join("chunks");
        fs::create_dir_all(&chunks_dir)?;

        let index_path = cdc_dir.join("cdc-index.json");
        let snapshot: CdcIndexSnapshot = if index_path.exists() {
            let raw = fs::read_to_string(&index_path)?;
            serde_json::from_str(&raw)?
        } else {
            CdcIndexSnapshot::default()
        };

        let mut store = Self {
            root_dir: cdc_dir,
            config,
            chunks: snapshot.chunks,
            manifests: snapshot.manifests,
        };
        store.recompute_ref_counts();
        Ok(store)
    }

    /// Returns the active [`FastCdcConfig`].
    pub fn config(&self) -> FastCdcConfig {
        self.config
    }

    /// Returns the on-disk path for a chunk keyed by `sha256_hex`.
    pub fn chunk_path(&self, sha256_hex: &str) -> PathBuf {
        let shard = sha256_hex.get(..2).unwrap_or("00");
        self.root_dir
            .join("chunks")
            .join(shard)
            .join(format!("{sha256_hex}.chunk"))
    }

    /// Atomically persists the chunk index and file manifests (`cdc-index.json`).
    pub fn save_index(&self) -> Result<(), GDriveError> {
        let snapshot = CdcIndexSnapshot {
            chunks: self.chunks.clone(),
            manifests: self.manifests.clone(),
        };
        let json = serde_json::to_string_pretty(&snapshot)?;
        let index_path = self.root_dir.join("cdc-index.json");
        write_bytes_atomically(&index_path, json.as_bytes())?;
        Ok(())
    }

    /// Chunks `bytes` with FastCDC, deduplicating identical chunks on disk, and binds `file_id`
    /// to its deterministic [`CdcChunkManifest`].
    pub fn put_file(&mut self, file_id: &str, bytes: &[u8]) -> Result<CdcPutReport, GDriveError> {
        if file_id.trim().is_empty() {
            return Err(GDriveError::InvalidFileId(file_id.to_string()));
        }

        let boundaries = fastcdc_cut_boundaries(bytes, &self.config)?;
        let mut spans = Vec::with_capacity(boundaries.len());
        let mut file_md5 = Md5Hasher::new();
        let mut file_sha256 = Sha256Hasher::new();
        let mut reused_chunks = 0usize;
        let mut new_chunks = 0usize;
        let mut reused_bytes = 0u64;
        let mut physical_bytes_written = 0u64;

        for (offset, length) in boundaries {
            let end = offset.saturating_add(length);
            let slice = bytes.get(offset..end).unwrap_or(&[]);
            file_md5.update(slice);
            file_sha256.update(slice);

            let chunk_sha = sha256_hex(slice);
            let chunk_md5 = md5_hex(slice);
            let path = self.chunk_path(&chunk_sha);

            if self.chunks.contains_key(&chunk_sha) && path.exists() {
                reused_chunks += 1;
                reused_bytes = reused_bytes.saturating_add(length as u64);
            } else {
                write_chunk_atomically(&path, slice)?;
                self.chunks.insert(
                    chunk_sha.clone(),
                    CdcChunkEntry {
                        sha256_hex: chunk_sha.clone(),
                        md5_hex: chunk_md5.clone(),
                        size: length,
                        ref_count: 0,
                    },
                );
                new_chunks += 1;
                physical_bytes_written = physical_bytes_written.saturating_add(length as u64);
            }

            spans.push(CdcChunkSpan {
                offset: offset as u64,
                length,
                sha256_hex: chunk_sha,
                md5_hex: chunk_md5,
            });
        }

        let file_md5_hex = file_md5.finalize_hex();
        let file_sha256_hex = file_sha256.finalize_hex();
        let total_size = bytes.len() as u64;
        let total_chunks = spans.len();

        let manifest = CdcChunkManifest {
            file_id: file_id.to_string(),
            total_size,
            file_md5_hex: file_md5_hex.clone(),
            file_sha256_hex: file_sha256_hex.clone(),
            config: self.config,
            chunks: spans,
        };
        self.manifests.insert(file_id.to_string(), manifest);
        self.recompute_ref_counts();

        let dedup_ratio_bps = if total_size == 0 {
            10_000
        } else {
            let num = (reused_bytes as u128).saturating_mul(10_000);
            u64::try_from(num / (total_size as u128)).unwrap_or(10_000)
        };

        Ok(CdcPutReport {
            file_id: file_id.to_string(),
            total_size,
            total_chunks,
            reused_chunks,
            new_chunks,
            reused_bytes,
            physical_bytes_written,
            dedup_ratio_bps,
            file_md5_hex,
            file_sha256_hex,
        })
    }

    /// Returns the stored [`CdcChunkManifest`] for `file_id`, if present.
    pub fn manifest(&self, file_id: &str) -> Option<&CdcChunkManifest> {
        self.manifests.get(file_id)
    }

    /// Reconstructs `file_id` byte-for-byte from its deduplicated chunks while verifying every
    /// chunk's SHA-256 and the assembled file's exact MD5 and SHA-256 checksums.
    pub fn reconstruct_file(&self, file_id: &str) -> Result<Vec<u8>, GDriveError> {
        let manifest = self
            .manifests
            .get(file_id)
            .ok_or_else(|| GDriveError::NotFound(format!("CDC manifest for {file_id}")))?;

        let cap = usize::try_from(manifest.total_size).unwrap_or(0);
        let mut out = Vec::with_capacity(cap);
        let mut file_md5 = Md5Hasher::new();
        let mut file_sha256 = Sha256Hasher::new();

        for span in &manifest.chunks {
            let path = self.chunk_path(&span.sha256_hex);
            if !path.exists() {
                return Err(GDriveError::NotFound(format!(
                    "missing CDC chunk {} for file {}",
                    span.sha256_hex, file_id
                )));
            }
            let chunk_bytes = fs::read(&path)?;
            let actual_sha = sha256_hex(&chunk_bytes);
            if actual_sha != span.sha256_hex {
                return Err(GDriveError::ChecksumMismatch {
                    file_id: file_id.to_string(),
                    expected: span.sha256_hex.clone(),
                    actual: actual_sha,
                });
            }
            file_md5.update(&chunk_bytes);
            file_sha256.update(&chunk_bytes);
            out.extend_from_slice(&chunk_bytes);
        }

        let actual_md5 = file_md5.finalize_hex();
        if actual_md5 != manifest.file_md5_hex {
            return Err(GDriveError::ChecksumMismatch {
                file_id: file_id.to_string(),
                expected: manifest.file_md5_hex.clone(),
                actual: actual_md5,
            });
        }
        let actual_sha = file_sha256.finalize_hex();
        if actual_sha != manifest.file_sha256_hex {
            return Err(GDriveError::ChecksumMismatch {
                file_id: file_id.to_string(),
                expected: manifest.file_sha256_hex.clone(),
                actual: actual_sha,
            });
        }

        Ok(out)
    }

    /// Detaches `file_id`'s manifest and decrements chunk reference counts.
    /// Physical chunks reaching `ref_count == 0` are reclaimed on the next [`Self::gc`].
    pub fn detach_file(&mut self, file_id: &str) -> bool {
        let removed = self.manifests.remove(file_id).is_some();
        if removed {
            self.recompute_ref_counts();
        }
        removed
    }

    /// Reclaims all unreferenced physical chunks (`ref_count == 0`) while keeping every chunk
    /// still referenced by at least one active manifest untouched.
    pub fn gc(&mut self) -> Result<CdcGcReport, GDriveError> {
        self.recompute_ref_counts();
        let initial_chunks = self.chunks.len();
        let zero_ids: Vec<String> = self
            .chunks
            .iter()
            .filter(|(_, entry)| entry.ref_count == 0)
            .map(|(k, _)| k.clone())
            .collect();

        let mut removed_chunks = 0usize;
        let mut freed_bytes = 0u64;

        for sha in zero_ids {
            if let Some(entry) = self.chunks.remove(&sha) {
                let path = self.chunk_path(&sha);
                if path.exists() {
                    let _ = fs::remove_file(&path);
                }
                removed_chunks += 1;
                freed_bytes = freed_bytes.saturating_add(entry.size as u64);
            }
        }

        let remaining_bytes: u64 = self.chunks.values().map(|c| c.size as u64).sum();
        Ok(CdcGcReport {
            initial_chunks,
            removed_chunks,
            freed_bytes,
            remaining_chunks: self.chunks.len(),
            remaining_bytes,
        })
    }

    /// Computes aggregate physical vs logical deduplication statistics.
    pub fn stats(&self) -> CdcStoreStats {
        let physical_chunk_bytes: u64 = self.chunks.values().map(|c| c.size as u64).sum();
        let logical_bytes: u64 = self.manifests.values().map(|m| m.total_size).sum();
        let dedup_saved_bytes = logical_bytes.saturating_sub(physical_chunk_bytes);
        let dedup_saved_bps = if logical_bytes == 0 {
            0
        } else {
            let num = (dedup_saved_bytes as u128).saturating_mul(10_000);
            u64::try_from(num / (logical_bytes as u128)).unwrap_or(0)
        };
        CdcStoreStats {
            unique_chunks: self.chunks.len(),
            total_manifests: self.manifests.len(),
            physical_chunk_bytes,
            logical_bytes,
            dedup_saved_bytes,
            dedup_saved_bps,
        }
    }

    /// Returns metadata for a specific stored chunk by `sha256_hex`, if present.
    pub fn chunk_entry(&self, sha256_hex: &str) -> Option<&CdcChunkEntry> {
        self.chunks.get(sha256_hex)
    }

    /// Returns `true` if `sha256_hex` is a strictly valid lowercase 64-char SHA-256 digest
    /// and its physical chunk file is present in this CAS store.
    pub fn has_chunk(&self, sha256_hex: &str) -> bool {
        if !is_valid_sha256_hex(sha256_hex) {
            return false;
        }
        self.chunks.contains_key(sha256_hex) && self.chunk_path(sha256_hex).exists()
    }

    /// Reads and SHA-256 verifies a single stored chunk by lowercase 64-char hex digest.
    ///
    /// Strictly rejects non-canonical / path-traversal digest strings with `GDriveError::PathTraversal`
    /// and detects on-disk bit-rot with `GDriveError::ChecksumMismatch`.
    pub fn read_verified_chunk(&self, digest_hex: &str) -> Result<Option<Vec<u8>>, GDriveError> {
        if !is_valid_sha256_hex(digest_hex) {
            return Err(GDriveError::PathTraversal {
                path: format!("invalid chunk SHA-256 digest: {digest_hex:?}"),
            });
        }
        if !self.chunks.contains_key(digest_hex) {
            return Ok(None);
        }
        let path = self.chunk_path(digest_hex);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)?;
        let actual = sha256_hex(&bytes);
        if actual != digest_hex {
            return Err(GDriveError::ChecksumMismatch {
                file_id: format!("chunk:{digest_hex}"),
                expected: digest_hex.to_string(),
                actual,
            });
        }
        Ok(Some(bytes))
    }

    /// Verifies `bytes` against `expected_sha256_hex` BEFORE atomically writing to the CAS chunk
    /// store and indexing it.
    ///
    /// Returns `Ok(true)` if a new physical chunk was written, or `Ok(false)` if the identical
    /// verified chunk was already present on disk. On checksum mismatch, ZERO bytes are written.
    pub fn put_verified_chunk(
        &mut self,
        expected_sha256_hex: &str,
        bytes: &[u8],
    ) -> Result<bool, GDriveError> {
        if !is_valid_sha256_hex(expected_sha256_hex) {
            return Err(GDriveError::PathTraversal {
                path: format!("invalid chunk SHA-256 digest: {expected_sha256_hex:?}"),
            });
        }
        let actual = sha256_hex(bytes);
        if actual != expected_sha256_hex {
            return Err(GDriveError::ChecksumMismatch {
                file_id: format!("chunk:{expected_sha256_hex}"),
                expected: expected_sha256_hex.to_string(),
                actual,
            });
        }
        let path = self.chunk_path(expected_sha256_hex);
        if self.chunks.contains_key(expected_sha256_hex) && path.exists() {
            return Ok(false);
        }
        let chunk_md5 = md5_hex(bytes);
        write_chunk_atomically(&path, bytes)?;
        self.chunks.insert(
            expected_sha256_hex.to_string(),
            CdcChunkEntry {
                sha256_hex: expected_sha256_hex.to_string(),
                md5_hex: chunk_md5,
                size: bytes.len(),
                ref_count: 0,
            },
        );
        Ok(true)
    }

    /// Registers an externally supplied [`CdcChunkManifest`] (e.g. after a verified LAN peer pull)
    /// once all referenced chunk digests exist in this store.
    pub fn register_manifest(&mut self, manifest: CdcChunkManifest) -> Result<(), GDriveError> {
        if manifest.file_id.trim().is_empty() {
            return Err(GDriveError::InvalidFileId(manifest.file_id));
        }
        manifest.config.validate()?;
        let mut expected_offset: u64 = 0;
        for span in &manifest.chunks {
            if !is_valid_sha256_hex(&span.sha256_hex) {
                return Err(GDriveError::PathTraversal {
                    path: format!("invalid manifest chunk digest: {:?}", span.sha256_hex),
                });
            }
            if span.offset != expected_offset {
                return Err(GDriveError::Protocol(format!(
                    "non-contiguous manifest chunk offset for {}: expected {}, got {}",
                    manifest.file_id, expected_offset, span.offset
                )));
            }
            if !self.has_chunk(&span.sha256_hex) {
                return Err(GDriveError::NotFound(format!(
                    "missing CDC chunk {} for manifest {}",
                    span.sha256_hex, manifest.file_id
                )));
            }
            expected_offset = expected_offset.saturating_add(span.length as u64);
        }
        if expected_offset != manifest.total_size {
            return Err(GDriveError::Protocol(format!(
                "manifest size mismatch for {}: chunks sum to {}, total_size={}",
                manifest.file_id, expected_offset, manifest.total_size
            )));
        }
        self.manifests.insert(manifest.file_id.clone(), manifest);
        self.recompute_ref_counts();
        Ok(())
    }

    /// Lists all stored [`CdcChunkManifest`] entries in deterministic `file_id` order.
    pub fn list_manifests(&self) -> Vec<CdcChunkManifest> {
        self.manifests.values().cloned().collect()
    }

    /// Returns the sorted set of all valid chunk SHA-256 digests currently present on disk.
    pub fn list_chunk_digests(&self) -> BTreeSet<String> {
        self.chunks
            .keys()
            .filter(|digest| is_valid_sha256_hex(digest) && self.chunk_path(digest).exists())
            .cloned()
            .collect()
    }

    fn recompute_ref_counts(&mut self) {
        for entry in self.chunks.values_mut() {
            entry.ref_count = 0;
        }
        for manifest in self.manifests.values() {
            for span in &manifest.chunks {
                if let Some(entry) = self.chunks.get_mut(&span.sha256_hex) {
                    entry.ref_count = entry.ref_count.saturating_add(1);
                }
            }
        }
    }
}

/// Returns `true` iff `s` is a canonical lowercase 64-character hexadecimal SHA-256 digest.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

static CDC_TMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Writes an immutable content-addressed chunk via sibling temp file + atomic `rename`
/// (avoiding per-chunk fsync storms; durability barrier is enforced on `save_index()`).
fn write_chunk_atomically(dest_path: &Path, bytes: &[u8]) -> Result<(), GDriveError> {
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let seq = CDC_TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = dest_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("chunk");
    let tmp_path = dest_path.with_file_name(format!(".{file_name}.tmp.{pid}.{seq}"));
    if let Err(err) = fs::write(&tmp_path, bytes).and_then(|()| fs::rename(&tmp_path, dest_path)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(GDriveError::Io(err));
    }
    Ok(())
}

use crate::unicode_tables::{CANONICAL_COMPS, CANONICAL_DECOMPS, CANONICAL_SINGLETONS, CCC_TABLE};
use serde::{Deserialize, Serialize};

const HANGUL_S_BASE: u32 = 0xAC00;
const HANGUL_L_BASE: u32 = 0x1100;
const HANGUL_V_BASE: u32 = 0x1161;
const HANGUL_T_BASE: u32 = 0x11A7;
const HANGUL_L_COUNT: u32 = 19;
const HANGUL_V_COUNT: u32 = 21;
const HANGUL_T_COUNT: u32 = 28;
const HANGUL_N_COUNT: u32 = HANGUL_V_COUNT * HANGUL_T_COUNT; // 588
const HANGUL_S_COUNT: u32 = HANGUL_L_COUNT * HANGUL_N_COUNT; // 11172

/// Detected Unicode canonical normalization form of a filename or path.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum UnicodeNormalizationForm {
    Ascii,
    Nfc,
    Nfd,
    Mixed,
}

/// Audit record emitted whenever [`crate::DriveTree::materialize`] disambiguates two distinct
/// Drive `fileId`s whose filenames collide canonically across Unicode NFC vs NFD (e.g., macOS
/// APFS/HFS+ NFD `"cafe\u{0301}.txt"` vs Linux/Windows NFC `"caf\u{00e9}.txt"`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnicodeCollisionRecord {
    pub canonical_nfc_name: String,
    pub winner_file_id: String,
    pub winner_remote_name: String,
    pub disambiguated_file_id: String,
    pub disambiguated_remote_name: String,
    pub disambiguated_local_name: String,
}

/// Returns the Unicode Canonical Combining Class (`0..=254`) for `ch`.
#[inline]
pub fn canonical_combining_class(ch: char) -> u8 {
    let cp = ch as u32;
    if cp < 0x0300 {
        return 0;
    }
    match CCC_TABLE.binary_search_by_key(&cp, |&(k, _)| k) {
        Ok(idx) => CCC_TABLE.get(idx).map(|&(_, ccc)| ccc).unwrap_or(0),
        Err(_) => 0,
    }
}

fn decompose_char_recursive(ch: char, out: &mut Vec<char>) {
    let cp = ch as u32;
    if cp < 0x00C0 {
        out.push(ch);
        return;
    }

    // Algorithmic Hangul syllable decomposition (Unicode §3.12).
    if (HANGUL_S_BASE..HANGUL_S_BASE + HANGUL_S_COUNT).contains(&cp) {
        let s_index = cp - HANGUL_S_BASE;
        let l = HANGUL_L_BASE + s_index / HANGUL_N_COUNT;
        let v = HANGUL_V_BASE + (s_index % HANGUL_N_COUNT) / HANGUL_T_COUNT;
        let t = HANGUL_T_BASE + (s_index % HANGUL_T_COUNT);
        if let Some(lc) = char::from_u32(l) {
            out.push(lc);
        }
        if let Some(vc) = char::from_u32(v) {
            out.push(vc);
        }
        if !s_index.is_multiple_of(HANGUL_T_COUNT) {
            if let Some(tc) = char::from_u32(t) {
                out.push(tc);
            }
        }
        return;
    }

    // Singleton canonical decompositions (e.g. U+212B ANGSTROM SIGN -> U+00C5 -> A + U+030A).
    if let Ok(idx) = CANONICAL_SINGLETONS.binary_search_by_key(&cp, |&(src, _)| src) {
        if let Some(&(_, dst)) = CANONICAL_SINGLETONS.get(idx) {
            if let Some(dst_ch) = char::from_u32(dst) {
                decompose_char_recursive(dst_ch, out);
                return;
            }
        }
    }

    // 2-element canonical decompositions (recursively decomposed until base starter + marks).
    if let Ok(idx) = CANONICAL_DECOMPS.binary_search_by_key(&cp, |&(src, _, _)| src) {
        if let Some(&(_, first, second)) = CANONICAL_DECOMPS.get(idx) {
            if let Some(fc) = char::from_u32(first) {
                decompose_char_recursive(fc, out);
            }
            if let Some(sc) = char::from_u32(second) {
                decompose_char_recursive(sc, out);
            }
            return;
        }
    }

    out.push(ch);
}

fn canonical_order_in_place(chars: &mut [char]) {
    let mut i = 0usize;
    while i < chars.len() {
        let ccc_i = chars
            .get(i)
            .map(|&c| canonical_combining_class(c))
            .unwrap_or(0);
        if ccc_i == 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < chars.len()
            && chars
                .get(i)
                .map(|&c| canonical_combining_class(c) != 0)
                .unwrap_or(false)
        {
            i += 1;
        }
        if let Some(run) = chars.get_mut(start..i) {
            // Rust's `slice::sort_by_key` is a stable sort, preserving exact order for equal CCCs.
            run.sort_by_key(|&c| canonical_combining_class(c));
        }
    }
}

fn compose_pair(first: char, second: char) -> Option<char> {
    let a = first as u32;
    let b = second as u32;

    // 1. Algorithmic Hangul L + V -> LV.
    if (HANGUL_L_BASE..HANGUL_L_BASE + HANGUL_L_COUNT).contains(&a)
        && (HANGUL_V_BASE..HANGUL_V_BASE + HANGUL_V_COUNT).contains(&b)
    {
        let l_idx = a - HANGUL_L_BASE;
        let v_idx = b - HANGUL_V_BASE;
        let s = HANGUL_S_BASE + (l_idx * HANGUL_V_COUNT + v_idx) * HANGUL_T_COUNT;
        return char::from_u32(s);
    }

    // 2. Algorithmic Hangul LV + T -> LVT.
    if (HANGUL_S_BASE..HANGUL_S_BASE + HANGUL_S_COUNT).contains(&a)
        && (a - HANGUL_S_BASE).is_multiple_of(HANGUL_T_COUNT)
        && (HANGUL_T_BASE + 1..HANGUL_T_BASE + HANGUL_T_COUNT).contains(&b)
    {
        let t_idx = b - HANGUL_T_BASE;
        return char::from_u32(a + t_idx);
    }

    // 3. BMP primary composite lookup.
    if let Ok(idx) = CANONICAL_COMPS.binary_search_by_key(&(a, b), |&(x, y, _)| (x, y)) {
        if let Some(&(_, _, composed)) = CANONICAL_COMPS.get(idx) {
            return char::from_u32(composed);
        }
    }

    None
}

/// Converts `input` to Unicode Canonical Decomposition (NFD, UAX #15).
pub fn to_nfd(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let mut buf: Vec<char> = Vec::with_capacity(input.len());
    for ch in input.chars() {
        decompose_char_recursive(ch, &mut buf);
    }
    canonical_order_in_place(&mut buf);
    buf.into_iter().collect()
}

/// Converts `input` to Unicode Canonical Composition (NFC, UAX #15).
pub fn to_nfc(input: &str) -> String {
    if input.is_ascii() {
        return input.to_string();
    }
    let mut decomposed: Vec<char> = Vec::with_capacity(input.len());
    for ch in input.chars() {
        decompose_char_recursive(ch, &mut decomposed);
    }
    canonical_order_in_place(&mut decomposed);

    let mut out: Vec<char> = Vec::with_capacity(decomposed.len());
    let mut starter_idx: Option<usize> = None;
    let mut last_ccc: u8 = 0;

    for ch in decomposed {
        let ccc = canonical_combining_class(ch);
        let mut combined = false;
        if let Some(sidx) = starter_idx {
            if last_ccc == 0 || last_ccc < ccc {
                if let Some(&starter_ch) = out.get(sidx) {
                    if let Some(composed) = compose_pair(starter_ch, ch) {
                        if let Some(slot) = out.get_mut(sidx) {
                            *slot = composed;
                        }
                        combined = true;
                    }
                }
            }
        }
        if !combined {
            if ccc == 0 {
                starter_idx = Some(out.len());
                last_ccc = 0;
            } else {
                last_ccc = ccc;
            }
            out.push(ch);
        }
    }

    out.into_iter().collect()
}

/// Returns `true` iff `a` and `b` are canonically equivalent under Unicode NFC/NFD
/// (e.g., `"caf\u{00e9}.txt"` == `"cafe\u{0301}.txt"`).
#[inline]
pub fn unicode_canonical_eq(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    if a.is_ascii() && b.is_ascii() {
        return false;
    }
    to_nfc(a) == to_nfc(b)
}

/// Returns `true` iff `s` is already in canonical NFC form.
#[inline]
pub fn is_nfc(s: &str) -> bool {
    s.is_ascii() || to_nfc(s) == s
}

/// Returns `true` iff `s` is already in canonical NFD form.
#[inline]
pub fn is_nfd(s: &str) -> bool {
    s.is_ascii() || to_nfd(s) == s
}

/// Detects whether `s` is pure ASCII, NFC, NFD, or mixed-form Unicode.
pub fn detect_normalization_form(s: &str) -> UnicodeNormalizationForm {
    if s.is_ascii() {
        return UnicodeNormalizationForm::Ascii;
    }
    let nfc = to_nfc(s);
    if nfc == s {
        return UnicodeNormalizationForm::Nfc;
    }
    let nfd = to_nfd(s);
    if nfd == s {
        return UnicodeNormalizationForm::Nfd;
    }
    UnicodeNormalizationForm::Mixed
}

/// Computes the deterministic cross-platform collision key for a filename or path.
///
/// - When `unicode_normalization_guard` is `true`, canonically equivalent NFC & NFD strings
///   produce the exact same key (preventing macOS APFS/HFS+ silent overwrites).
/// - When `case_insensitive` is `true`, case-equivalent names also produce the same key
///   (matching macOS APFS/HFS+ and Windows NTFS behavior).
pub fn canonical_collision_key(
    value: &str,
    case_insensitive: bool,
    unicode_normalization_guard: bool,
) -> String {
    if value.is_ascii() {
        return if case_insensitive {
            value.to_ascii_lowercase()
        } else {
            value.to_string()
        };
    }

    if unicode_normalization_guard {
        let nfc = to_nfc(value);
        if case_insensitive {
            nfc.to_lowercase()
        } else {
            nfc
        }
    } else if case_insensitive {
        value.to_lowercase()
    } else {
        value.to_string()
    }
}

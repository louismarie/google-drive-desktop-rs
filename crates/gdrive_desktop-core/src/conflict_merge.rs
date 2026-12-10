use crate::checksum::{md5_hex, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Upper bound on DP cells (`m * n`) for pure-Rust LCS alignment so adversarial huge files
/// safely fall back to [`MergeOutcome::Unsupported`] instead of exhausting RAM.
const MAX_LCS_DP_CELLS: usize = 4_000_000;

/// Supported semantic file formats for three-way structured conflict auto-merging.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MergeFormat {
    Auto,
    Json,
    Csv,
    Markdown,
    PlainText,
}

impl MergeFormat {
    /// Detects the appropriate semantic merge format from filename extension and MIME type.
    pub fn detect(file_name: &str, mime_type: &str) -> Option<Self> {
        let lower_name = file_name.to_ascii_lowercase();
        let lower_mime = mime_type.to_ascii_lowercase();

        if lower_name.ends_with(".json") || lower_mime == "application/json" {
            return Some(Self::Json);
        }
        if lower_name.ends_with(".csv") || lower_mime == "text/csv" {
            return Some(Self::Csv);
        }
        if lower_name.ends_with(".md")
            || lower_name.ends_with(".markdown")
            || lower_mime == "text/markdown"
        {
            return Some(Self::Markdown);
        }
        if lower_name.ends_with(".txt")
            || lower_name.ends_with(".toml")
            || lower_name.ends_with(".yaml")
            || lower_name.ends_with(".yml")
            || lower_name.ends_with(".ini")
            || lower_name.ends_with(".cfg")
            || lower_name.ends_with(".rs")
            || lower_name.ends_with(".py")
            || lower_name.ends_with(".ts")
            || lower_name.ends_with(".js")
            || lower_mime.starts_with("text/")
        {
            return Some(Self::PlainText);
        }
        None
    }
}

/// Fallback behavior when overlapping lines collide during Markdown / plain-text 3-way merge.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ConflictFallbackPolicy {
    /// Do not write conflict markers; report `MergeOutcome::Conflict` so the sync engine
    /// preserves a `.conflict` duplicate file with zero data loss.
    #[default]
    ConflictCopy,
    /// Emit standard `<<<<<<< LOCAL / ======= / >>>>>>> REMOTE` inline conflict markers in
    /// `merged_bytes` while reporting `MergeOutcome::ConflictWithMarkers` and exact conflict metadata.
    InlineMarkers,
}

/// Configuration controlling CSV 3-way semantic table merging.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CsvMergeConfig {
    /// Header name of the primary-key column (defaults to column `0` when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_key_column: Option<String>,
    /// Single-byte field delimiter (defaults to `,`).
    #[serde(default = "default_csv_delimiter")]
    pub delimiter: u8,
}

fn default_csv_delimiter() -> u8 {
    b','
}

impl Default for CsvMergeConfig {
    fn default() -> Self {
        Self {
            primary_key_column: None,
            delimiter: b',',
        }
    }
}

/// Configuration controlling 3-way semantic structured conflict auto-merging.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemanticMergeConfig {
    /// Explicit format override (`MergeFormat::Auto` inspects filename/MIME).
    #[serde(default = "default_merge_format")]
    pub format: MergeFormat,
    /// Fallback policy when Markdown/PlainText hunks overlap.
    #[serde(default)]
    pub text_fallback: ConflictFallbackPolicy,
    /// CSV primary-key and delimiter settings.
    #[serde(default)]
    pub csv: CsvMergeConfig,
}

fn default_merge_format() -> MergeFormat {
    MergeFormat::Auto
}

impl Default for SemanticMergeConfig {
    fn default() -> Self {
        Self {
            format: MergeFormat::Auto,
            text_fallback: ConflictFallbackPolicy::ConflictCopy,
            csv: CsvMergeConfig::default(),
        }
    }
}

/// Final classification of a 3-way semantic merge attempt.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MergeOutcome {
    /// Local and remote edits were disjoint or convergent and merged cleanly.
    CleanMerge,
    /// Overlapping text/Markdown hunks produced inline `<<<<<<< / ======= / >>>>>>>` markers.
    ConflictWithMarkers,
    /// True semantic divergence prevented clean auto-merge; fall back to `.conflict` copy.
    Conflict,
    /// Binary, non-UTF-8, malformed syntax, or oversized input; fall back safely to `.conflict` copy.
    Unsupported,
}

/// Deterministic structured record describing a single unresolvable 3-way divergence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemanticConflict {
    pub location: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_value: Option<String>,
}

/// Complete deterministic output of a 3-way semantic conflict merge attempt.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SemanticMergeResult {
    pub format: MergeFormat,
    pub outcome: MergeOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_bytes: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<SemanticConflict>,
    pub changes_from_local: usize,
    pub changes_from_remote: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_sha256: Option<String>,
}

impl SemanticMergeResult {
    fn unsupported(format: MergeFormat) -> Self {
        Self {
            format,
            outcome: MergeOutcome::Unsupported,
            merged_bytes: None,
            conflicts: Vec::new(),
            changes_from_local: 0,
            changes_from_remote: 0,
            merged_md5: None,
            merged_sha256: None,
        }
    }

    fn clean(
        format: MergeFormat,
        bytes: Vec<u8>,
        changes_from_local: usize,
        changes_from_remote: usize,
    ) -> Self {
        let md5 = md5_hex(&bytes);
        let sha256 = sha256_hex(&bytes);
        Self {
            format,
            outcome: MergeOutcome::CleanMerge,
            merged_bytes: Some(bytes),
            conflicts: Vec::new(),
            changes_from_local,
            changes_from_remote,
            merged_md5: Some(md5),
            merged_sha256: Some(sha256),
        }
    }

    fn conflict(
        format: MergeFormat,
        mut conflicts: Vec<SemanticConflict>,
        changes_from_local: usize,
        changes_from_remote: usize,
    ) -> Self {
        conflicts.sort();
        Self {
            format,
            outcome: MergeOutcome::Conflict,
            merged_bytes: None,
            conflicts,
            changes_from_local,
            changes_from_remote,
            merged_md5: None,
            merged_sha256: None,
        }
    }
}

/// Automatically detects format (or honors `config.format`) and runs a pure-Rust 3-way semantic
/// merge across `(base, local, remote)` byte payloads.
pub fn semantic_merge_3way(
    file_name: &str,
    mime_type: &str,
    base: &[u8],
    local: &[u8],
    remote: &[u8],
    config: &SemanticMergeConfig,
) -> SemanticMergeResult {
    let format = match config.format {
        MergeFormat::Auto => match MergeFormat::detect(file_name, mime_type) {
            Some(fmt) => fmt,
            None => return SemanticMergeResult::unsupported(MergeFormat::Auto),
        },
        explicit => explicit,
    };

    match format {
        MergeFormat::Auto => SemanticMergeResult::unsupported(MergeFormat::Auto),
        MergeFormat::Json => merge_json_3way(base, local, remote),
        MergeFormat::Csv => merge_csv_3way(base, local, remote, &config.csv),
        MergeFormat::Markdown => merge_text_3way_with_format(
            MergeFormat::Markdown,
            base,
            local,
            remote,
            config.text_fallback,
        ),
        MergeFormat::PlainText => merge_text_3way_with_format(
            MergeFormat::PlainText,
            base,
            local,
            remote,
            config.text_fallback,
        ),
    }
}

// ============================================================================
// 1. JSON 3-Way Semantic Recursive Merger
// ============================================================================

/// Performs a recursive 3-way semantic merge on JSON documents at key/path granularity.
///
/// - Disjoint object key edits, inserts, and deletes merge cleanly with deterministic sorted keys.
/// - Arrays of `"id"`-keyed objects merge per item ID; equal-length arrays merge per index;
///   general arrays merge via pure-Rust sequence LCS when non-overlapping.
/// - Diverging leaf values, type mismatches, or edit-vs-delete collisions emit deterministic
///   RFC 6901 JSON Pointer [`SemanticConflict`] entries.
pub fn merge_json_3way(base: &[u8], local: &[u8], remote: &[u8]) -> SemanticMergeResult {
    let Ok(base_val) = serde_json::from_slice::<serde_json::Value>(base) else {
        return SemanticMergeResult::unsupported(MergeFormat::Json);
    };
    let Ok(local_val) = serde_json::from_slice::<serde_json::Value>(local) else {
        return SemanticMergeResult::unsupported(MergeFormat::Json);
    };
    let Ok(remote_val) = serde_json::from_slice::<serde_json::Value>(remote) else {
        return SemanticMergeResult::unsupported(MergeFormat::Json);
    };

    let mut conflicts = Vec::new();
    let mut local_edits = 0usize;
    let mut remote_edits = 0usize;

    let merged = merge_json_value(
        "",
        &base_val,
        &local_val,
        &remote_val,
        &mut conflicts,
        &mut local_edits,
        &mut remote_edits,
    );

    if !conflicts.is_empty() {
        return SemanticMergeResult::conflict(
            MergeFormat::Json,
            conflicts,
            local_edits,
            remote_edits,
        );
    }

    match serde_json::to_vec_pretty(&merged) {
        Ok(mut out) => {
            out.push(b'\n');
            SemanticMergeResult::clean(MergeFormat::Json, out, local_edits, remote_edits)
        }
        Err(_) => SemanticMergeResult::unsupported(MergeFormat::Json),
    }
}

fn escape_json_pointer(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

fn json_pointer_display(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    }
}

fn json_value_compact(v: &serde_json::Value) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "<json>".to_string())
}

fn json_type_tag(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

fn merge_json_value(
    path: &str,
    base: &serde_json::Value,
    local: &serde_json::Value,
    remote: &serde_json::Value,
    conflicts: &mut Vec<SemanticConflict>,
    local_edits: &mut usize,
    remote_edits: &mut usize,
) -> serde_json::Value {
    if local == remote {
        if local != base {
            *local_edits += 1;
            *remote_edits += 1;
        }
        return local.clone();
    }
    if local == base {
        *remote_edits += 1;
        return remote.clone();
    }
    if remote == base {
        *local_edits += 1;
        return local.clone();
    }

    match (base, local, remote) {
        (
            serde_json::Value::Object(b_map),
            serde_json::Value::Object(l_map),
            serde_json::Value::Object(r_map),
        ) => {
            let mut all_keys: BTreeSet<&str> = BTreeSet::new();
            for k in b_map.keys() {
                all_keys.insert(k.as_str());
            }
            for k in l_map.keys() {
                all_keys.insert(k.as_str());
            }
            for k in r_map.keys() {
                all_keys.insert(k.as_str());
            }

            let mut out = serde_json::Map::new();
            for key in all_keys {
                let child_path = format!("{path}/{}", escape_json_pointer(key));
                match (b_map.get(key), l_map.get(key), r_map.get(key)) {
                    (Some(bv), Some(lv), Some(rv)) => {
                        let merged_child = merge_json_value(
                            &child_path,
                            bv,
                            lv,
                            rv,
                            conflicts,
                            local_edits,
                            remote_edits,
                        );
                        out.insert(key.to_string(), merged_child);
                    }
                    (None, Some(lv), None) => {
                        *local_edits += 1;
                        out.insert(key.to_string(), lv.clone());
                    }
                    (None, None, Some(rv)) => {
                        *remote_edits += 1;
                        out.insert(key.to_string(), rv.clone());
                    }
                    (None, Some(lv), Some(rv)) => {
                        if lv == rv {
                            *local_edits += 1;
                            *remote_edits += 1;
                            out.insert(key.to_string(), lv.clone());
                        } else if lv.is_object() && rv.is_object() {
                            let empty_base = serde_json::Value::Object(serde_json::Map::new());
                            let merged_child = merge_json_value(
                                &child_path,
                                &empty_base,
                                lv,
                                rv,
                                conflicts,
                                local_edits,
                                remote_edits,
                            );
                            out.insert(key.to_string(), merged_child);
                        } else {
                            conflicts.push(SemanticConflict {
                                location: json_pointer_display(&child_path),
                                kind: "json_insert_conflict".to_string(),
                                base_value: None,
                                local_value: Some(json_value_compact(lv)),
                                remote_value: Some(json_value_compact(rv)),
                            });
                            out.insert(key.to_string(), lv.clone());
                        }
                    }
                    (Some(bv), None, Some(rv)) => {
                        if rv == bv {
                            *local_edits += 1;
                            // Clean local deletion of an untouched remote key.
                        } else {
                            conflicts.push(SemanticConflict {
                                location: json_pointer_display(&child_path),
                                kind: "json_edit_delete_conflict".to_string(),
                                base_value: Some(json_value_compact(bv)),
                                local_value: None,
                                remote_value: Some(json_value_compact(rv)),
                            });
                            out.insert(key.to_string(), rv.clone());
                        }
                    }
                    (Some(bv), Some(lv), None) => {
                        if lv == bv {
                            *remote_edits += 1;
                            // Clean remote deletion of an untouched local key.
                        } else {
                            conflicts.push(SemanticConflict {
                                location: json_pointer_display(&child_path),
                                kind: "json_edit_delete_conflict".to_string(),
                                base_value: Some(json_value_compact(bv)),
                                local_value: Some(json_value_compact(lv)),
                                remote_value: None,
                            });
                            out.insert(key.to_string(), lv.clone());
                        }
                    }
                    (Some(_), None, None) => {
                        // Convergent deletion on both sides.
                        *local_edits += 1;
                        *remote_edits += 1;
                    }
                    (None, None, None) => {}
                }
            }
            serde_json::Value::Object(out)
        }
        (
            serde_json::Value::Array(b_arr),
            serde_json::Value::Array(l_arr),
            serde_json::Value::Array(r_arr),
        ) => merge_json_array(
            path,
            b_arr,
            l_arr,
            r_arr,
            conflicts,
            local_edits,
            remote_edits,
        ),
        _ => {
            let kind = if json_type_tag(local) == json_type_tag(remote) {
                "json_value_conflict"
            } else {
                "json_type_conflict"
            };
            conflicts.push(SemanticConflict {
                location: json_pointer_display(path),
                kind: kind.to_string(),
                base_value: Some(json_value_compact(base)),
                local_value: Some(json_value_compact(local)),
                remote_value: Some(json_value_compact(remote)),
            });
            local.clone()
        }
    }
}

fn extract_id_keyed_array(
    arr: &[serde_json::Value],
) -> Option<(Vec<String>, BTreeMap<String, &serde_json::Value>)> {
    let mut order = Vec::with_capacity(arr.len());
    let mut by_id = BTreeMap::new();
    for item in arr {
        let obj = item.as_object()?;
        let id_val = obj.get("id")?;
        let id_key = match id_val {
            serde_json::Value::String(s) if !s.is_empty() => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            _ => return None,
        };
        if by_id.contains_key(&id_key) {
            return None;
        }
        order.push(id_key.clone());
        by_id.insert(id_key, item);
    }
    Some((order, by_id))
}

fn merge_json_array(
    path: &str,
    base: &[serde_json::Value],
    local: &[serde_json::Value],
    remote: &[serde_json::Value],
    conflicts: &mut Vec<SemanticConflict>,
    local_edits: &mut usize,
    remote_edits: &mut usize,
) -> serde_json::Value {
    // Strategy 1: ID-keyed object array merge (objects with unique `"id"` field).
    if (!base.is_empty() || !local.is_empty() || !remote.is_empty())
        && extract_id_keyed_array(base).is_some()
        && extract_id_keyed_array(local).is_some()
        && extract_id_keyed_array(remote).is_some()
    {
        if let (Some((b_order, b_map)), Some((_, l_map)), Some((_, r_map))) = (
            extract_id_keyed_array(base),
            extract_id_keyed_array(local),
            extract_id_keyed_array(remote),
        ) {
            let mut out = Vec::new();
            let base_id_set: BTreeSet<&str> = b_order.iter().map(String::as_str).collect();

            for id in &b_order {
                let item_path = format!("{path}[id={id}]");
                match (
                    b_map.get(id.as_str()),
                    l_map.get(id.as_str()),
                    r_map.get(id.as_str()),
                ) {
                    (Some(bv), Some(lv), Some(rv)) => {
                        out.push(merge_json_value(
                            &item_path,
                            bv,
                            lv,
                            rv,
                            conflicts,
                            local_edits,
                            remote_edits,
                        ));
                    }
                    (Some(bv), None, Some(rv)) => {
                        if rv == bv {
                            *local_edits += 1;
                        } else {
                            conflicts.push(SemanticConflict {
                                location: item_path,
                                kind: "json_edit_delete_conflict".to_string(),
                                base_value: Some(json_value_compact(bv)),
                                local_value: None,
                                remote_value: Some(json_value_compact(rv)),
                            });
                            out.push((*rv).clone());
                        }
                    }
                    (Some(bv), Some(lv), None) => {
                        if lv == bv {
                            *remote_edits += 1;
                        } else {
                            conflicts.push(SemanticConflict {
                                location: item_path,
                                kind: "json_edit_delete_conflict".to_string(),
                                base_value: Some(json_value_compact(bv)),
                                local_value: Some(json_value_compact(lv)),
                                remote_value: None,
                            });
                            out.push((*lv).clone());
                        }
                    }
                    (Some(_), None, None) => {
                        *local_edits += 1;
                        *remote_edits += 1;
                    }
                    _ => {}
                }
            }

            let mut new_ids: BTreeSet<&str> = BTreeSet::new();
            for k in l_map.keys() {
                if !base_id_set.contains(k.as_str()) {
                    new_ids.insert(k.as_str());
                }
            }
            for k in r_map.keys() {
                if !base_id_set.contains(k.as_str()) {
                    new_ids.insert(k.as_str());
                }
            }

            for id in new_ids {
                let item_path = format!("{path}[id={id}]");
                match (l_map.get(id), r_map.get(id)) {
                    (Some(lv), None) => {
                        *local_edits += 1;
                        out.push((*lv).clone());
                    }
                    (None, Some(rv)) => {
                        *remote_edits += 1;
                        out.push((*rv).clone());
                    }
                    (Some(lv), Some(rv)) => {
                        if lv == rv {
                            *local_edits += 1;
                            *remote_edits += 1;
                            out.push((*lv).clone());
                        } else {
                            let empty_base = serde_json::Value::Object(serde_json::Map::new());
                            out.push(merge_json_value(
                                &item_path,
                                &empty_base,
                                lv,
                                rv,
                                conflicts,
                                local_edits,
                                remote_edits,
                            ));
                        }
                    }
                    (None, None) => {}
                }
            }

            return serde_json::Value::Array(out);
        }
    }

    // Strategy 2: Equal-length array -> element-wise recursive 3-way merge.
    if base.len() == local.len() && base.len() == remote.len() {
        let mut out = Vec::with_capacity(base.len());
        for idx in 0..base.len() {
            if let (Some(bv), Some(lv), Some(rv)) = (base.get(idx), local.get(idx), remote.get(idx))
            {
                let child_path = format!("{path}/{idx}");
                out.push(merge_json_value(
                    &child_path,
                    bv,
                    lv,
                    rv,
                    conflicts,
                    local_edits,
                    remote_edits,
                ));
            }
        }
        return serde_json::Value::Array(out);
    }

    // Strategy 3: General length-changing array -> sequence LCS 3-way merge on canonical JSON.
    let b_seq: Vec<String> = base.iter().map(json_value_compact).collect();
    let l_seq: Vec<String> = local.iter().map(json_value_compact).collect();
    let r_seq: Vec<String> = remote.iter().map(json_value_compact).collect();

    if let Ok(seq_result) = merge_sequences_lcs(&b_seq, &l_seq, &r_seq) {
        if seq_result.conflict_count == 0 {
            let mut merged_vals = Vec::new();
            let mut all_ok = true;
            for seg in &seq_result.segments {
                match seg {
                    MergedSegment::Clean { items, source } => {
                        match source {
                            SegmentSource::Local => *local_edits += 1,
                            SegmentSource::Remote => *remote_edits += 1,
                            SegmentSource::Both => {
                                *local_edits += 1;
                                *remote_edits += 1;
                            }
                            SegmentSource::Base => {}
                        }
                        for raw in items {
                            match serde_json::from_str::<serde_json::Value>(raw) {
                                Ok(v) => merged_vals.push(v),
                                Err(_) => {
                                    all_ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    MergedSegment::Conflict { .. } => {
                        all_ok = false;
                    }
                }
            }
            if all_ok {
                return serde_json::Value::Array(merged_vals);
            }
        }
    }

    conflicts.push(SemanticConflict {
        location: json_pointer_display(path),
        kind: "json_array_conflict".to_string(),
        base_value: Some(json_value_compact(&serde_json::Value::Array(base.to_vec()))),
        local_value: Some(json_value_compact(&serde_json::Value::Array(
            local.to_vec(),
        ))),
        remote_value: Some(json_value_compact(&serde_json::Value::Array(
            remote.to_vec(),
        ))),
    });
    serde_json::Value::Array(local.to_vec())
}

// ============================================================================
// 2. CSV 3-Way Primary-Key Semantic Table Merger (RFC 4180)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCsv {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
    line_ending: &'static str,
    trailing_newline: bool,
}

fn parse_csv_rfc4180(input: &str, delimiter: u8) -> Result<ParsedCsv, String> {
    if !delimiter.is_ascii() || matches!(delimiter, b'"' | b'\r' | b'\n') {
        return Err("invalid CSV delimiter".to_string());
    }
    let delim_char = char::from(delimiter);
    let line_ending = if input.contains("\r\n") { "\r\n" } else { "\n" };
    let trailing_newline = input.ends_with('\n');

    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Vec<String> = Vec::new();
    let mut current_field = String::new();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut just_closed_quote = false;

    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    let _ = chars.next();
                    current_field.push('"');
                } else {
                    in_quotes = false;
                    just_closed_quote = true;
                }
            } else {
                current_field.push(ch);
            }
            continue;
        }

        if just_closed_quote {
            if ch == delim_char {
                current_row.push(std::mem::take(&mut current_field));
                field_started = true;
                just_closed_quote = false;
            } else if ch == '\r' {
                if chars.peek() == Some(&'\n') {
                    let _ = chars.next();
                }
                current_row.push(std::mem::take(&mut current_field));
                rows.push(std::mem::take(&mut current_row));
                field_started = false;
                just_closed_quote = false;
            } else if ch == '\n' {
                current_row.push(std::mem::take(&mut current_field));
                rows.push(std::mem::take(&mut current_row));
                field_started = false;
                just_closed_quote = false;
            } else {
                return Err(format!(
                    "unexpected character {ch:?} after closing CSV quote"
                ));
            }
            continue;
        }

        if ch == '"' {
            if current_field.is_empty() {
                in_quotes = true;
                field_started = true;
            } else {
                return Err("unescaped quote inside unquoted CSV field".to_string());
            }
        } else if ch == delim_char {
            current_row.push(std::mem::take(&mut current_field));
            field_started = true;
        } else if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            current_row.push(std::mem::take(&mut current_field));
            rows.push(std::mem::take(&mut current_row));
            field_started = false;
        } else if ch == '\n' {
            current_row.push(std::mem::take(&mut current_field));
            rows.push(std::mem::take(&mut current_row));
            field_started = false;
        } else {
            current_field.push(ch);
            field_started = true;
        }
    }

    if in_quotes {
        return Err("unterminated quoted CSV field".to_string());
    }
    if field_started || !current_row.is_empty() || !current_field.is_empty() {
        current_row.push(current_field);
        rows.push(current_row);
    }

    let Some(headers) = rows.first().cloned() else {
        return Err("CSV has no header row".to_string());
    };
    if headers.is_empty() {
        return Err("CSV header row is empty".to_string());
    }

    // Reject duplicate header names to prevent ambiguous column mapping.
    let mut header_set = BTreeSet::new();
    for h in &headers {
        if !header_set.insert(h.as_str()) {
            return Err(format!("duplicate CSV header column {h:?}"));
        }
    }

    let data_rows: Vec<Vec<String>> = rows.into_iter().skip(1).collect();
    for (idx, row) in data_rows.iter().enumerate() {
        if row.len() != headers.len() {
            return Err(format!(
                "CSV row {} has {} columns, expected {}",
                idx + 2,
                row.len(),
                headers.len()
            ));
        }
    }

    Ok(ParsedCsv {
        headers,
        rows: data_rows,
        line_ending,
        trailing_newline,
    })
}

fn format_csv_field_rfc4180(field: &str, delimiter: u8) -> String {
    let delim_char = char::from(delimiter);
    let needs_quotes = field.contains(delim_char)
        || field.contains('"')
        || field.contains('\r')
        || field.contains('\n');
    if needs_quotes {
        let escaped = field.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        field.to_string()
    }
}

fn render_csv_rfc4180(
    headers: &[String],
    rows: &[Vec<String>],
    delimiter: u8,
    line_ending: &str,
    trailing_newline: bool,
) -> String {
    let delim_str = char::from(delimiter).to_string();
    let mut lines = Vec::with_capacity(rows.len() + 1);

    let header_line = headers
        .iter()
        .map(|h| format_csv_field_rfc4180(h, delimiter))
        .collect::<Vec<_>>()
        .join(&delim_str);
    lines.push(header_line);

    for row in rows {
        let line = row
            .iter()
            .map(|cell| format_csv_field_rfc4180(cell, delimiter))
            .collect::<Vec<_>>()
            .join(&delim_str);
        lines.push(line);
    }

    let mut out = lines.join(line_ending);
    if trailing_newline {
        out.push_str(line_ending);
    }
    out
}

type IndexedCsvRows = (Vec<String>, BTreeMap<String, BTreeMap<String, String>>);

fn index_csv_rows(
    csv: &ParsedCsv,
    pk_col_name: &str,
    side_label: &str,
    conflicts: &mut Vec<SemanticConflict>,
) -> Option<IndexedCsvRows> {
    let pk_idx = csv.headers.iter().position(|h| h == pk_col_name)?;
    let mut order = Vec::with_capacity(csv.rows.len());
    let mut by_pk: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();

    for row in &csv.rows {
        let pk_val = row.get(pk_idx).cloned().unwrap_or_default();
        if by_pk.contains_key(&pk_val) {
            conflicts.push(SemanticConflict {
                location: format!("row[{pk_col_name}={pk_val}]"),
                kind: "csv_duplicate_primary_key".to_string(),
                base_value: None,
                local_value: if side_label == "local" {
                    Some(format!("duplicate primary key {pk_val:?}"))
                } else {
                    None
                },
                remote_value: if side_label == "remote" {
                    Some(format!("duplicate primary key {pk_val:?}"))
                } else {
                    None
                },
            });
            continue;
        }
        let mut record = BTreeMap::new();
        for (col_idx, col_name) in csv.headers.iter().enumerate() {
            let cell = row.get(col_idx).cloned().unwrap_or_default();
            record.insert(col_name.clone(), cell);
        }
        order.push(pk_val.clone());
        by_pk.insert(pk_val, record);
    }

    Some((order, by_pk))
}

/// Performs a 3-way semantic table merge on RFC 4180 CSV files keyed by primary-key column.
///
/// - Disjoint row updates, disjoint cell updates on the same row, row inserts, and row deletes
///   merge cleanly while preserving header, column alignment, line endings, and RFC 4180 quoting.
/// - Same-cell divergence, edit-vs-delete row collisions, schema incompatibilities, and duplicate
///   primary keys emit deterministic [`SemanticConflict`] reports.
pub fn merge_csv_3way(
    base: &[u8],
    local: &[u8],
    remote: &[u8],
    config: &CsvMergeConfig,
) -> SemanticMergeResult {
    let (Ok(base_str), Ok(local_str), Ok(remote_str)) = (
        std::str::from_utf8(base),
        std::str::from_utf8(local),
        std::str::from_utf8(remote),
    ) else {
        return SemanticMergeResult::unsupported(MergeFormat::Csv);
    };

    let (Ok(b_csv), Ok(l_csv), Ok(r_csv)) = (
        parse_csv_rfc4180(base_str, config.delimiter),
        parse_csv_rfc4180(local_str, config.delimiter),
        parse_csv_rfc4180(remote_str, config.delimiter),
    ) else {
        return SemanticMergeResult::unsupported(MergeFormat::Csv);
    };

    let Some(pk_col_name) = config
        .primary_key_column
        .as_deref()
        .or_else(|| b_csv.headers.first().map(String::as_str))
    else {
        return SemanticMergeResult::unsupported(MergeFormat::Csv);
    };

    let mut conflicts = Vec::new();
    let mut local_edits = 0usize;
    let mut remote_edits = 0usize;

    // Verify PK exists in all three headers.
    if !b_csv.headers.iter().any(|h| h == pk_col_name)
        || !l_csv.headers.iter().any(|h| h == pk_col_name)
        || !r_csv.headers.iter().any(|h| h == pk_col_name)
    {
        conflicts.push(SemanticConflict {
            location: format!("header[{pk_col_name}]"),
            kind: "csv_header_conflict".to_string(),
            base_value: Some(b_csv.headers.join(",")),
            local_value: Some(l_csv.headers.join(",")),
            remote_value: Some(r_csv.headers.join(",")),
        });
        return SemanticMergeResult::conflict(MergeFormat::Csv, conflicts, 0, 0);
    }

    // Merge headers deterministically (surviving base headers in order + sorted new headers).
    let b_hset: BTreeSet<&str> = b_csv.headers.iter().map(String::as_str).collect();
    let l_hset: BTreeSet<&str> = l_csv.headers.iter().map(String::as_str).collect();
    let r_hset: BTreeSet<&str> = r_csv.headers.iter().map(String::as_str).collect();

    let mut merged_headers = Vec::new();
    for h in &b_csv.headers {
        let in_l = l_hset.contains(h.as_str());
        let in_r = r_hset.contains(h.as_str());
        match (in_l, in_r) {
            (true, true) => merged_headers.push(h.clone()),
            (false, false) => {
                local_edits += 1;
                remote_edits += 1;
            }
            (false, true) => {
                // Local dropped column `h`; allow unless remote modified cells in `h`.
                local_edits += 1;
            }
            (true, false) => {
                remote_edits += 1;
            }
        }
    }
    let mut added_headers: BTreeSet<&str> = BTreeSet::new();
    for h in &l_csv.headers {
        if !b_hset.contains(h.as_str()) {
            added_headers.insert(h.as_str());
            local_edits += 1;
        }
    }
    for h in &r_csv.headers {
        if !b_hset.contains(h.as_str()) {
            added_headers.insert(h.as_str());
            remote_edits += 1;
        }
    }
    for h in added_headers {
        merged_headers.push(h.to_string());
    }

    let Some((b_order, b_map)) = index_csv_rows(&b_csv, pk_col_name, "base", &mut conflicts) else {
        return SemanticMergeResult::unsupported(MergeFormat::Csv);
    };
    let Some((_, l_map)) = index_csv_rows(&l_csv, pk_col_name, "local", &mut conflicts) else {
        return SemanticMergeResult::unsupported(MergeFormat::Csv);
    };
    let Some((_, r_map)) = index_csv_rows(&r_csv, pk_col_name, "remote", &mut conflicts) else {
        return SemanticMergeResult::unsupported(MergeFormat::Csv);
    };

    if !conflicts.is_empty() {
        return SemanticMergeResult::conflict(
            MergeFormat::Csv,
            conflicts,
            local_edits,
            remote_edits,
        );
    }

    // Check dropped-column vs modified-cell conflicts across base rows.
    for h in &b_csv.headers {
        let in_l = l_hset.contains(h.as_str());
        let in_r = r_hset.contains(h.as_str());
        if in_l != in_r {
            let other_map = if in_r { &r_map } else { &l_map };
            let other_modified = b_order.iter().any(|pk| {
                let bv = b_map
                    .get(pk)
                    .and_then(|r| r.get(h))
                    .map(String::as_str)
                    .unwrap_or("");
                other_map
                    .get(pk)
                    .is_some_and(|r| r.get(h).map(String::as_str).unwrap_or("") != bv)
            });
            if other_modified {
                conflicts.push(SemanticConflict {
                    location: format!("header[{h}]"),
                    kind: "csv_header_conflict".to_string(),
                    base_value: Some(h.clone()),
                    local_value: if in_l { Some(h.clone()) } else { None },
                    remote_value: if in_r { Some(h.clone()) } else { None },
                });
            }
        }
    }

    let mut merged_rows: Vec<Vec<String>> = Vec::new();
    let base_pk_set: BTreeSet<&str> = b_order.iter().map(String::as_str).collect();

    // 1. Merge surviving / deleted base rows in original base order.
    for pk in &b_order {
        let Some(b_row) = b_map.get(pk) else {
            continue;
        };
        match (l_map.get(pk), r_map.get(pk)) {
            (Some(l_row), Some(r_row)) => {
                let mut out_row = Vec::with_capacity(merged_headers.len());
                for col in &merged_headers {
                    let b_cell = b_row.get(col).map(String::as_str).unwrap_or("");
                    let l_cell = l_row.get(col).map(String::as_str).unwrap_or("");
                    let r_cell = r_row.get(col).map(String::as_str).unwrap_or("");

                    if l_cell == r_cell {
                        if l_cell != b_cell {
                            local_edits += 1;
                            remote_edits += 1;
                        }
                        out_row.push(l_cell.to_string());
                    } else if l_cell == b_cell {
                        remote_edits += 1;
                        out_row.push(r_cell.to_string());
                    } else if r_cell == b_cell {
                        local_edits += 1;
                        out_row.push(l_cell.to_string());
                    } else {
                        conflicts.push(SemanticConflict {
                            location: format!("row[{pk_col_name}={pk}].{col}"),
                            kind: "csv_cell_conflict".to_string(),
                            base_value: Some(b_cell.to_string()),
                            local_value: Some(l_cell.to_string()),
                            remote_value: Some(r_cell.to_string()),
                        });
                        out_row.push(l_cell.to_string());
                    }
                }
                merged_rows.push(out_row);
            }
            (None, Some(r_row)) => {
                let remote_unchanged = merged_headers.iter().all(|col| {
                    let b_cell = b_row.get(col).map(String::as_str).unwrap_or("");
                    let r_cell = r_row.get(col).map(String::as_str).unwrap_or("");
                    r_cell == b_cell
                });
                if remote_unchanged {
                    local_edits += 1;
                } else {
                    conflicts.push(SemanticConflict {
                        location: format!("row[{pk_col_name}={pk}]"),
                        kind: "csv_row_edit_delete_conflict".to_string(),
                        base_value: Some(format!("{b_row:?}")),
                        local_value: None,
                        remote_value: Some(format!("{r_row:?}")),
                    });
                }
            }
            (Some(l_row), None) => {
                let local_unchanged = merged_headers.iter().all(|col| {
                    let b_cell = b_row.get(col).map(String::as_str).unwrap_or("");
                    let l_cell = l_row.get(col).map(String::as_str).unwrap_or("");
                    l_cell == b_cell
                });
                if local_unchanged {
                    remote_edits += 1;
                } else {
                    conflicts.push(SemanticConflict {
                        location: format!("row[{pk_col_name}={pk}]"),
                        kind: "csv_row_edit_delete_conflict".to_string(),
                        base_value: Some(format!("{b_row:?}")),
                        local_value: Some(format!("{l_row:?}")),
                        remote_value: None,
                    });
                }
            }
            (None, None) => {
                local_edits += 1;
                remote_edits += 1;
            }
        }
    }

    // 2. Append newly inserted rows in deterministic PK-sorted order.
    let mut new_pks: BTreeSet<&str> = BTreeSet::new();
    for pk in l_map.keys() {
        if !base_pk_set.contains(pk.as_str()) {
            new_pks.insert(pk.as_str());
        }
    }
    for pk in r_map.keys() {
        if !base_pk_set.contains(pk.as_str()) {
            new_pks.insert(pk.as_str());
        }
    }

    for pk in new_pks {
        match (l_map.get(pk), r_map.get(pk)) {
            (Some(l_row), None) => {
                local_edits += 1;
                merged_rows.push(
                    merged_headers
                        .iter()
                        .map(|c| l_row.get(c).cloned().unwrap_or_default())
                        .collect(),
                );
            }
            (None, Some(r_row)) => {
                remote_edits += 1;
                merged_rows.push(
                    merged_headers
                        .iter()
                        .map(|c| r_row.get(c).cloned().unwrap_or_default())
                        .collect(),
                );
            }
            (Some(l_row), Some(r_row)) => {
                let mut out_row = Vec::with_capacity(merged_headers.len());
                for col in &merged_headers {
                    let l_cell = l_row.get(col).map(String::as_str).unwrap_or("");
                    let r_cell = r_row.get(col).map(String::as_str).unwrap_or("");
                    if l_cell == r_cell {
                        out_row.push(l_cell.to_string());
                    } else {
                        conflicts.push(SemanticConflict {
                            location: format!("row[{pk_col_name}={pk}].{col}"),
                            kind: "csv_insert_conflict".to_string(),
                            base_value: None,
                            local_value: Some(l_cell.to_string()),
                            remote_value: Some(r_cell.to_string()),
                        });
                        out_row.push(l_cell.to_string());
                    }
                }
                local_edits += 1;
                remote_edits += 1;
                merged_rows.push(out_row);
            }
            (None, None) => {}
        }
    }

    if !conflicts.is_empty() {
        return SemanticMergeResult::conflict(
            MergeFormat::Csv,
            conflicts,
            local_edits,
            remote_edits,
        );
    }

    let rendered = render_csv_rfc4180(
        &merged_headers,
        &merged_rows,
        config.delimiter,
        b_csv.line_ending,
        b_csv.trailing_newline,
    );
    SemanticMergeResult::clean(
        MergeFormat::Csv,
        rendered.into_bytes(),
        local_edits,
        remote_edits,
    )
}

// ============================================================================
// 3. Markdown / Plain-Text Pure-Rust Line-Level LCS 3-Way Merger
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiffHunk<T> {
    base_start: usize,
    base_end: usize,
    replacement: Vec<T>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SegmentSource {
    Base,
    Local,
    Remote,
    Both,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MergedSegment<T> {
    Clean {
        items: Vec<T>,
        source: SegmentSource,
    },
    Conflict {
        base_start: usize,
        base_end: usize,
        base_items: Vec<T>,
        local_items: Vec<T>,
        remote_items: Vec<T>,
    },
}

#[derive(Debug, Clone)]
struct SequenceMergeResult<T> {
    segments: Vec<MergedSegment<T>>,
    conflict_count: usize,
}

fn lcs_diff_hunks<T: Eq + Clone>(base: &[T], side: &[T]) -> Result<Vec<DiffHunk<T>>, ()> {
    // 1. Trim identical prefix and suffix in O(N).
    let mut prefix = 0usize;
    let min_len = base.len().min(side.len());
    while prefix < min_len {
        if base.get(prefix) == side.get(prefix) {
            prefix += 1;
        } else {
            break;
        }
    }

    let mut suffix = 0usize;
    let rem_base = base.len().saturating_sub(prefix);
    let rem_side = side.len().saturating_sub(prefix);
    let max_suffix = rem_base.min(rem_side);
    while suffix < max_suffix {
        let b_idx = base.len().saturating_sub(1 + suffix);
        let s_idx = side.len().saturating_sub(1 + suffix);
        if base.get(b_idx) == side.get(s_idx) {
            suffix += 1;
        } else {
            break;
        }
    }

    let b_mid_end = base.len().saturating_sub(suffix);
    let s_mid_end = side.len().saturating_sub(suffix);
    let b_mid = base.get(prefix..b_mid_end).unwrap_or(&[]);
    let s_mid = side.get(prefix..s_mid_end).unwrap_or(&[]);

    if b_mid.is_empty() && s_mid.is_empty() {
        return Ok(Vec::new());
    }
    if b_mid.is_empty() {
        return Ok(vec![DiffHunk {
            base_start: prefix,
            base_end: prefix,
            replacement: s_mid.to_vec(),
        }]);
    }
    if s_mid.is_empty() {
        return Ok(vec![DiffHunk {
            base_start: prefix,
            base_end: b_mid_end,
            replacement: Vec::new(),
        }]);
    }

    let m = b_mid.len();
    let n = s_mid.len();
    if m.saturating_mul(n) > MAX_LCS_DP_CELLS {
        return Err(());
    }

    // 2. Suffix LCS dynamic programming table (rows = m+1, cols = n+1).
    let cols = n + 1;
    let mut dp = vec![0u32; (m + 1).saturating_mul(cols)];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let val = if b_mid.get(i) == s_mid.get(j) {
                dp.get((i + 1) * cols + (j + 1))
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1)
            } else {
                let down = dp.get((i + 1) * cols + j).copied().unwrap_or(0);
                let right = dp.get(i * cols + (j + 1)).copied().unwrap_or(0);
                down.max(right)
            };
            if let Some(cell) = dp.get_mut(i * cols + j) {
                *cell = val;
            }
        }
    }

    // 3. Forward backtrack to extract matched pairs `(bi, si)`.
    let mut matches: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < m && j < n {
        if b_mid.get(i) == s_mid.get(j) {
            matches.push((i, j));
            i += 1;
            j += 1;
        } else {
            let down = dp.get((i + 1) * cols + j).copied().unwrap_or(0);
            let right = dp.get(i * cols + (j + 1)).copied().unwrap_or(0);
            if down >= right {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    // Sentinel end match.
    matches.push((m, n));

    let mut hunks = Vec::new();
    let mut prev_b = 0usize;
    let mut prev_s = 0usize;
    for (mb, ms) in matches {
        if prev_b < mb || prev_s < ms {
            hunks.push(DiffHunk {
                base_start: prefix + prev_b,
                base_end: prefix + mb,
                replacement: s_mid.get(prev_s..ms).unwrap_or(&[]).to_vec(),
            });
        }
        prev_b = mb + 1;
        prev_s = ms + 1;
    }

    Ok(hunks)
}

fn hunks_overlap<T>(a: &DiffHunk<T>, b: &DiffHunk<T>) -> bool {
    a.base_start <= b.base_end && b.base_start <= a.base_end
}

fn reconstruct_region<T: Clone>(
    base: &[T],
    region_start: usize,
    region_end: usize,
    hunks: &[&DiffHunk<T>],
) -> Vec<T> {
    let mut out = Vec::new();
    let mut cursor = region_start;
    for h in hunks {
        if h.base_start > cursor {
            if let Some(slice) = base.get(cursor..h.base_start) {
                out.extend_from_slice(slice);
            }
        }
        out.extend_from_slice(&h.replacement);
        cursor = h.base_end;
    }
    if cursor < region_end {
        if let Some(slice) = base.get(cursor..region_end) {
            out.extend_from_slice(slice);
        }
    }
    out
}

fn merge_sequences_lcs<T: Eq + Clone>(
    base: &[T],
    local: &[T],
    remote: &[T],
) -> Result<SequenceMergeResult<T>, ()> {
    if local == remote {
        let source = if local == base {
            SegmentSource::Base
        } else {
            SegmentSource::Both
        };
        return Ok(SequenceMergeResult {
            segments: vec![MergedSegment::Clean {
                items: local.to_vec(),
                source,
            }],
            conflict_count: 0,
        });
    }
    if local == base {
        return Ok(SequenceMergeResult {
            segments: vec![MergedSegment::Clean {
                items: remote.to_vec(),
                source: SegmentSource::Remote,
            }],
            conflict_count: 0,
        });
    }
    if remote == base {
        return Ok(SequenceMergeResult {
            segments: vec![MergedSegment::Clean {
                items: local.to_vec(),
                source: SegmentSource::Local,
            }],
            conflict_count: 0,
        });
    }

    let local_hunks = lcs_diff_hunks(base, local)?;
    let remote_hunks = lcs_diff_hunks(base, remote)?;

    let mut segments = Vec::new();
    let mut conflict_count = 0usize;
    let mut li = 0usize;
    let mut ri = 0usize;
    let mut base_cursor = 0usize;

    while li < local_hunks.len() || ri < remote_hunks.len() {
        let l_opt = local_hunks.get(li);
        let r_opt = remote_hunks.get(ri);

        match (l_opt, r_opt) {
            (Some(lh), None) => {
                if lh.base_start > base_cursor {
                    segments.push(MergedSegment::Clean {
                        items: base.get(base_cursor..lh.base_start).unwrap_or(&[]).to_vec(),
                        source: SegmentSource::Base,
                    });
                }
                segments.push(MergedSegment::Clean {
                    items: lh.replacement.clone(),
                    source: SegmentSource::Local,
                });
                base_cursor = lh.base_end;
                li += 1;
            }
            (None, Some(rh)) => {
                if rh.base_start > base_cursor {
                    segments.push(MergedSegment::Clean {
                        items: base.get(base_cursor..rh.base_start).unwrap_or(&[]).to_vec(),
                        source: SegmentSource::Base,
                    });
                }
                segments.push(MergedSegment::Clean {
                    items: rh.replacement.clone(),
                    source: SegmentSource::Remote,
                });
                base_cursor = rh.base_end;
                ri += 1;
            }
            (Some(lh), Some(rh)) => {
                if !hunks_overlap(lh, rh) {
                    if lh.base_end < rh.base_start {
                        if lh.base_start > base_cursor {
                            segments.push(MergedSegment::Clean {
                                items: base.get(base_cursor..lh.base_start).unwrap_or(&[]).to_vec(),
                                source: SegmentSource::Base,
                            });
                        }
                        segments.push(MergedSegment::Clean {
                            items: lh.replacement.clone(),
                            source: SegmentSource::Local,
                        });
                        base_cursor = lh.base_end;
                        li += 1;
                    } else {
                        if rh.base_start > base_cursor {
                            segments.push(MergedSegment::Clean {
                                items: base.get(base_cursor..rh.base_start).unwrap_or(&[]).to_vec(),
                                source: SegmentSource::Base,
                            });
                        }
                        segments.push(MergedSegment::Clean {
                            items: rh.replacement.clone(),
                            source: SegmentSource::Remote,
                        });
                        base_cursor = rh.base_end;
                        ri += 1;
                    }
                } else {
                    // Transitive overlap cluster covering both local and remote hunks.
                    let mut r_start = lh.base_start.min(rh.base_start);
                    let mut r_end = lh.base_end.max(rh.base_end);
                    let mut cluster_local: Vec<&DiffHunk<T>> = vec![lh];
                    let mut cluster_remote: Vec<&DiffHunk<T>> = vec![rh];
                    li += 1;
                    ri += 1;

                    loop {
                        let mut grew = false;
                        if let Some(next_l) = local_hunks.get(li) {
                            if next_l.base_start <= r_end {
                                r_start = r_start.min(next_l.base_start);
                                r_end = r_end.max(next_l.base_end);
                                cluster_local.push(next_l);
                                li += 1;
                                grew = true;
                            }
                        }
                        if let Some(next_r) = remote_hunks.get(ri) {
                            if next_r.base_start <= r_end {
                                r_start = r_start.min(next_r.base_start);
                                r_end = r_end.max(next_r.base_end);
                                cluster_remote.push(next_r);
                                ri += 1;
                                grew = true;
                            }
                        }
                        if !grew {
                            break;
                        }
                    }

                    if r_start > base_cursor {
                        segments.push(MergedSegment::Clean {
                            items: base.get(base_cursor..r_start).unwrap_or(&[]).to_vec(),
                            source: SegmentSource::Base,
                        });
                    }

                    let local_items = reconstruct_region(base, r_start, r_end, &cluster_local);
                    let remote_items = reconstruct_region(base, r_start, r_end, &cluster_remote);

                    if local_items == remote_items {
                        segments.push(MergedSegment::Clean {
                            items: local_items,
                            source: SegmentSource::Both,
                        });
                    } else {
                        conflict_count += 1;
                        segments.push(MergedSegment::Conflict {
                            base_start: r_start,
                            base_end: r_end,
                            base_items: base.get(r_start..r_end).unwrap_or(&[]).to_vec(),
                            local_items,
                            remote_items,
                        });
                    }
                    base_cursor = r_end;
                }
            }
            (None, None) => break,
        }
    }

    if base_cursor < base.len() {
        segments.push(MergedSegment::Clean {
            items: base.get(base_cursor..).unwrap_or(&[]).to_vec(),
            source: SegmentSource::Base,
        });
    }

    Ok(SequenceMergeResult {
        segments,
        conflict_count,
    })
}

fn split_lines_normalized(s: &str) -> Vec<String> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<String> = s
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .collect();
    if s.ends_with('\n') && lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    lines
}

/// Performs a pure-Rust line-level LCS 3-way merge on Markdown or plain-text content.
///
/// - Cleanly merges non-overlapping line hunks and identical convergent edits.
/// - When overlapping hunks collide, either emits standard `<<<<<<< LOCAL / ======= / >>>>>>> REMOTE`
///   markers (`ConflictFallbackPolicy::InlineMarkers`) or returns `MergeOutcome::Conflict`
///   (`ConflictFallbackPolicy::ConflictCopy`) with exact line-range conflict records.
pub fn merge_text_3way(
    base: &[u8],
    local: &[u8],
    remote: &[u8],
    fallback: ConflictFallbackPolicy,
) -> SemanticMergeResult {
    merge_text_3way_with_format(MergeFormat::Markdown, base, local, remote, fallback)
}

fn merge_text_3way_with_format(
    format: MergeFormat,
    base: &[u8],
    local: &[u8],
    remote: &[u8],
    fallback: ConflictFallbackPolicy,
) -> SemanticMergeResult {
    let (Ok(base_str), Ok(local_str), Ok(remote_str)) = (
        std::str::from_utf8(base),
        std::str::from_utf8(local),
        std::str::from_utf8(remote),
    ) else {
        return SemanticMergeResult::unsupported(format);
    };

    // Guard against binary files containing NUL bytes masquerading as text.
    if base_str.contains('\0') || local_str.contains('\0') || remote_str.contains('\0') {
        return SemanticMergeResult::unsupported(format);
    }

    // Exact byte-preserving fast paths (preserves trailing newline / CRLF verbatim).
    if local == remote {
        let changed = usize::from(local != base);
        return SemanticMergeResult::clean(format, local.to_vec(), changed, changed);
    }
    if local == base {
        return SemanticMergeResult::clean(format, remote.to_vec(), 0, 1);
    }
    if remote == base {
        return SemanticMergeResult::clean(format, local.to_vec(), 1, 0);
    }

    let line_ending = if base_str.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let trailing_newline =
        base_str.ends_with('\n') || local_str.ends_with('\n') || remote_str.ends_with('\n');

    let b_lines = split_lines_normalized(base_str);
    let l_lines = split_lines_normalized(local_str);
    let r_lines = split_lines_normalized(remote_str);

    let Ok(seq_result) = merge_sequences_lcs(&b_lines, &l_lines, &r_lines) else {
        return SemanticMergeResult::unsupported(format);
    };

    let mut local_edits = 0usize;
    let mut remote_edits = 0usize;
    let mut conflicts = Vec::new();
    let mut out_lines: Vec<String> = Vec::new();

    for seg in seq_result.segments {
        match seg {
            MergedSegment::Clean { items, source } => {
                match source {
                    SegmentSource::Local => local_edits += 1,
                    SegmentSource::Remote => remote_edits += 1,
                    SegmentSource::Both => {
                        local_edits += 1;
                        remote_edits += 1;
                    }
                    SegmentSource::Base => {}
                }
                out_lines.extend(items);
            }
            MergedSegment::Conflict {
                base_start,
                base_end,
                base_items,
                local_items,
                remote_items,
            } => {
                let start_1 = base_start + 1;
                let end_1 = base_end.max(start_1);
                conflicts.push(SemanticConflict {
                    location: format!("lines {start_1}..{end_1}"),
                    kind: "text_hunk_overlap".to_string(),
                    base_value: Some(base_items.join("\n")),
                    local_value: Some(local_items.join("\n")),
                    remote_value: Some(remote_items.join("\n")),
                });

                if fallback == ConflictFallbackPolicy::InlineMarkers {
                    out_lines.push("<<<<<<< LOCAL".to_string());
                    out_lines.extend(local_items);
                    out_lines.push("=======".to_string());
                    out_lines.extend(remote_items);
                    out_lines.push(">>>>>>> REMOTE".to_string());
                }
            }
        }
    }

    if conflicts.is_empty() {
        let mut rendered = out_lines.join(line_ending);
        if trailing_newline && !out_lines.is_empty() {
            rendered.push_str(line_ending);
        }
        return SemanticMergeResult::clean(
            format,
            rendered.into_bytes(),
            local_edits,
            remote_edits,
        );
    }

    match fallback {
        ConflictFallbackPolicy::ConflictCopy => {
            SemanticMergeResult::conflict(format, conflicts, local_edits, remote_edits)
        }
        ConflictFallbackPolicy::InlineMarkers => {
            let mut rendered = out_lines.join(line_ending);
            if trailing_newline && !out_lines.is_empty() {
                rendered.push_str(line_ending);
            }
            let bytes = rendered.into_bytes();
            let md5 = md5_hex(&bytes);
            let sha256 = sha256_hex(&bytes);
            conflicts.sort();
            SemanticMergeResult {
                format,
                outcome: MergeOutcome::ConflictWithMarkers,
                merged_bytes: Some(bytes),
                conflicts,
                changes_from_local: local_edits,
                changes_from_remote: remote_edits,
                merged_md5: Some(md5),
                merged_sha256: Some(sha256),
            }
        }
    }
}

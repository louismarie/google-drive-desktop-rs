use crate::error::GDriveError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Canonical filename for per-root / per-directory sync ignore rules.
pub const GDRIVEIGNORE_FILENAME: &str = ".gdriveignore";

/// Structured reason explaining why a path was ignored or allowed by [`IgnoreMatcher`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IgnoreReason {
    NotIgnored,
    PatternMatched { rule_line: usize, pattern: String },
    Negated { rule_line: usize, pattern: String },
    ParentDirIgnored { dir: String },
    ExceedsMaxSize { file_size: u64, max_size_bytes: u64 },
}

/// Evaluation outcome for a single candidate local path.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnoreDecision {
    pub ignored: bool,
    pub reason: IgnoreReason,
}

/// A compiled single rule from `.gdriveignore`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnoreRule {
    /// Directory prefix where this `.gdriveignore` file lives (`""` for root).
    pub base_prefix: String,
    /// 1-based line number in its source `.gdriveignore` file.
    pub line_number: usize,
    /// Original raw rule line (trimmed of trailing unescaped spaces).
    pub raw_pattern: String,
    /// Normalized pattern segments (no leading/trailing `/`).
    pub pattern: String,
    /// Whether this rule negates (`!pattern`) a prior ignore match.
    pub negated: bool,
    /// Whether this rule matches directories only (`pattern/`).
    pub dir_only: bool,
    /// Whether this rule is anchored relative to `base_prefix` (`/pattern` or contains `/`).
    pub anchored: bool,
}

/// Pure-Rust gitignore-compatible rule engine with `max-size` policy and nested `.gdriveignore`
/// scoping, guaranteed polynomial-time matching with zero ReDoS backtracking.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct IgnoreMatcher {
    rules: Vec<IgnoreRule>,
    max_size_bytes: Option<u64>,
    source_files: Vec<String>,
}

impl IgnoreMatcher {
    /// Creates an empty matcher that ignores nothing.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Parses a root-scoped `.gdriveignore` document.
    pub fn parse(content: &str) -> Result<Self, GDriveError> {
        let mut matcher = Self::empty();
        matcher.add_rules_from_str("", content)?;
        Ok(matcher)
    }

    /// Loads `<root>/.gdriveignore` plus any nested `.gdriveignore` files beneath `root`
    /// deterministically in parent-before-child lexicographic order, never following symlinks.
    pub fn load_from_root(root: &Path) -> Result<Self, GDriveError> {
        let mut matcher = Self::empty();
        if !root.is_dir() {
            return Ok(matcher);
        }

        let mut ignore_files: BTreeSet<String> = BTreeSet::new();
        collect_ignore_files_no_symlinks(root, root, &mut ignore_files)?;

        // Process shallower `.gdriveignore` files before deeper ones (deterministic parent -> child).
        let mut ordered: Vec<(usize, String)> = ignore_files
            .into_iter()
            .map(|rel| {
                let depth = rel.matches('/').count();
                (depth, rel)
            })
            .collect();
        ordered.sort();

        for (_, rel) in ordered {
            let full = root.join(&rel);
            let content = fs::read_to_string(&full)?;
            let base_prefix = match rel.rsplit_once('/') {
                Some((dir, _)) => dir.to_string(),
                None => String::new(),
            };
            matcher.add_rules_from_str(&base_prefix, &content)?;
            matcher.source_files.push(rel);
        }

        Ok(matcher)
    }

    /// Merges additional rules scoped under `base_prefix` (`""` for root) from text.
    pub fn add_rules_from_str(
        &mut self,
        base_prefix: &str,
        content: &str,
    ) -> Result<(), GDriveError> {
        let normalized_prefix = normalize_rel_posix(base_prefix);
        for (idx, raw_line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let line = trim_unescaped_trailing_spaces(trimmed_cr);
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                continue;
            }

            if let Some(size_spec) = extract_max_size_directive(&line) {
                let bytes = parse_size_limit(size_spec)?;
                self.max_size_bytes = Some(bytes);
                continue;
            }

            let (negated, rest) = if let Some(after_bang) = line.strip_prefix('!') {
                (true, after_bang)
            } else {
                (false, line.as_str())
            };

            let unescaped = unescape_leading_special(rest);
            if unescaped.is_empty() {
                continue;
            }

            let mut pat = unescaped;
            let dir_only = pat.ends_with('/');
            while pat.ends_with('/') {
                pat.pop();
            }
            if pat.is_empty() {
                continue;
            }

            let starts_with_slash = pat.starts_with('/');
            while pat.starts_with('/') {
                pat.remove(0);
            }
            if pat.is_empty() {
                continue;
            }

            // Per gitignore specification:
            // - A leading `/` anchors the pattern to `base_prefix`.
            // - Any `/` remaining inside the pattern also anchors it to `base_prefix`,
            //   EXCEPT a leading `**/` which matches at any depth.
            let anchored = starts_with_slash || (pat.contains('/') && !pat.starts_with("**/"));

            self.rules.push(IgnoreRule {
                base_prefix: normalized_prefix.clone(),
                line_number: line_no,
                raw_pattern: line,
                pattern: pat,
                negated,
                dir_only,
                anchored,
            });
        }
        Ok(())
    }

    /// Sets (or overrides) the global maximum file size ceiling in bytes.
    pub fn with_max_size_bytes(mut self, max_size_bytes: u64) -> Self {
        self.max_size_bytes = Some(max_size_bytes);
        self
    }

    /// Updates the global maximum file size ceiling in bytes.
    pub fn set_max_size_bytes(&mut self, max_size_bytes: Option<u64>) {
        self.max_size_bytes = max_size_bytes;
    }

    /// Returns the configured maximum file size ceiling in bytes, if any.
    pub fn max_size_bytes(&self) -> Option<u64> {
        self.max_size_bytes
    }

    /// Returns the compiled rules in evaluation order.
    pub fn rules(&self) -> &[IgnoreRule] {
        &self.rules
    }

    /// Returns the relative paths of `.gdriveignore` files loaded from disk.
    pub fn source_files(&self) -> &[String] {
        &self.source_files
    }

    /// Returns `true` when no glob rules and no `max-size` policy are active.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.max_size_bytes.is_none()
    }

    /// Evaluates whether `rel_posix` (a relative POSIX path such as `"My Drive/build/a.o"`)
    /// should be ignored, returning the full [`IgnoreDecision`] including reason.
    pub fn evaluate(
        &self,
        rel_posix: &str,
        is_dir: bool,
        file_size: Option<u64>,
    ) -> IgnoreDecision {
        let norm = normalize_rel_posix(rel_posix);
        if norm.is_empty() {
            return IgnoreDecision {
                ignored: false,
                reason: IgnoreReason::NotIgnored,
            };
        }

        // 1. Ancestor directory pruning check (standard gitignore rule: if an ancestor directory
        //    is ignored and not unignored, all entries inside it are ignored).
        let segments: Vec<&str> = norm.split('/').collect();
        if segments.len() > 1 {
            let mut ancestor = String::new();
            for seg in segments.iter().take(segments.len().saturating_sub(1)) {
                if !ancestor.is_empty() {
                    ancestor.push('/');
                }
                ancestor.push_str(seg);
                let dir_dec = self.evaluate_single_entry(&ancestor, true);
                if dir_dec.ignored {
                    return IgnoreDecision {
                        ignored: true,
                        reason: IgnoreReason::ParentDirIgnored { dir: ancestor },
                    };
                }
            }
        }

        // 2. Direct glob/negation rule evaluation on `norm` (last matching rule wins).
        let glob_decision = self.evaluate_single_entry(&norm, is_dir);
        if glob_decision.ignored {
            return glob_decision;
        }

        // 3. `max-size` policy enforcement on regular files (`file_size > max_size_bytes`).
        if !is_dir {
            if let (Some(max_sz), Some(actual_sz)) = (self.max_size_bytes, file_size) {
                if actual_sz > max_sz {
                    return IgnoreDecision {
                        ignored: true,
                        reason: IgnoreReason::ExceedsMaxSize {
                            file_size: actual_sz,
                            max_size_bytes: max_sz,
                        },
                    };
                }
            }
        }

        glob_decision
    }

    /// Convenience boolean wrapper around [`IgnoreMatcher::evaluate`].
    pub fn is_ignored(&self, rel_posix: &str, is_dir: bool, file_size: Option<u64>) -> bool {
        self.evaluate(rel_posix, is_dir, file_size).ignored
    }

    fn evaluate_single_entry(&self, norm_path: &str, is_dir: bool) -> IgnoreDecision {
        let mut decision = IgnoreDecision {
            ignored: false,
            reason: IgnoreReason::NotIgnored,
        };

        for rule in &self.rules {
            if rule.dir_only && !is_dir {
                continue;
            }
            let Some(scoped_path) = strip_rule_scope(norm_path, &rule.base_prefix) else {
                continue;
            };
            if rule_matches_path(rule, scoped_path) {
                if rule.negated {
                    decision = IgnoreDecision {
                        ignored: false,
                        reason: IgnoreReason::Negated {
                            rule_line: rule.line_number,
                            pattern: rule.raw_pattern.clone(),
                        },
                    };
                } else {
                    decision = IgnoreDecision {
                        ignored: true,
                        reason: IgnoreReason::PatternMatched {
                            rule_line: rule.line_number,
                            pattern: rule.raw_pattern.clone(),
                        },
                    };
                }
            }
        }

        decision
    }
}

/// Parses a human-readable size policy value (e.g. `1048576`, `500B`, `10KB`, `10KiB`, `50MB`,
/// `50MiB`, `2GB`, `2GiB`, `1TB`, `1TiB`) into exact bytes.
pub fn parse_size_limit(raw: &str) -> Result<u64, GDriveError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(GDriveError::InvalidConfig(
            "empty max-size value in .gdriveignore".to_string(),
        ));
    }

    let split_at = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '_')
        .unwrap_or(trimmed.len());
    let num_part = trimmed.get(..split_at).unwrap_or("").replace('_', "");
    let unit_part = trimmed.get(split_at..).unwrap_or("").trim();

    if num_part.is_empty() {
        return Err(GDriveError::InvalidConfig(format!(
            "invalid max-size value {raw:?}: missing numeric prefix"
        )));
    }

    let value: u64 = num_part
        .parse()
        .map_err(|_| GDriveError::InvalidConfig(format!("invalid max-size number in {raw:?}")))?;

    let multiplier: u64 = match unit_part.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "kb" => 1_000,
        "k" | "kib" => 1_024,
        "mb" => 1_000_000,
        "m" | "mib" => 1_024 * 1_024,
        "gb" => 1_000_000_000,
        "g" | "gib" => 1_024 * 1_024 * 1_024,
        "tb" => 1_000_000_000_000,
        "t" | "tib" => 1_024u64 * 1_024 * 1_024 * 1_024,
        other => {
            return Err(GDriveError::InvalidConfig(format!(
                "unsupported max-size unit {other:?} in {raw:?}"
            )));
        }
    };

    value.checked_mul(multiplier).ok_or_else(|| {
        GDriveError::InvalidConfig(format!("max-size value {raw:?} overflows u64 bytes"))
    })
}

fn extract_max_size_directive(line: &str) -> Option<&str> {
    let lower = line.to_ascii_lowercase();
    for prefix in [
        "@max-size:",
        "@max-size=",
        "@max-size ",
        "max-size:",
        "max-size=",
        "max-size ",
    ] {
        if lower.starts_with(prefix) {
            let val = line.get(prefix.len()..).unwrap_or("").trim();
            return Some(val);
        }
    }
    None
}

fn trim_unescaped_trailing_spaces(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut end = chars.len();
    while end > 0 {
        let ch = chars.get(end - 1).copied().unwrap_or('\0');
        if ch == ' ' || ch == '\t' {
            // Check if escaped by an odd number of preceding backslashes.
            let mut bs = 0usize;
            let mut k = end - 1;
            while k > 0 {
                if chars.get(k - 1).copied() == Some('\\') {
                    bs += 1;
                    k -= 1;
                } else {
                    break;
                }
            }
            if bs % 2 == 1 {
                break;
            }
            end -= 1;
        } else {
            break;
        }
    }
    let slice = chars.get(..end).unwrap_or(&[]);
    let mut out = String::with_capacity(slice.len());
    let mut i = 0usize;
    while i < slice.len() {
        if slice.get(i).copied() == Some('\\')
            && matches!(slice.get(i + 1).copied(), Some(' ') | Some('\t'))
        {
            if let Some(next_ch) = slice.get(i + 1).copied() {
                out.push(next_ch);
            }
            i += 2;
        } else if let Some(ch) = slice.get(i).copied() {
            out.push(ch);
            i += 1;
        } else {
            break;
        }
    }
    out
}

fn unescape_leading_special(s: &str) -> String {
    if let Some(rest) = s.strip_prefix("\\#") {
        format!("#{rest}")
    } else if let Some(rest) = s.strip_prefix("\\!") {
        format!("!{rest}")
    } else {
        s.to_string()
    }
}

fn normalize_rel_posix(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    replaced
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn strip_rule_scope<'a>(norm_path: &'a str, base_prefix: &str) -> Option<&'a str> {
    if base_prefix.is_empty() {
        return Some(norm_path);
    }
    let rest = norm_path.strip_prefix(base_prefix)?;
    rest.strip_prefix('/')
}

fn rule_matches_path(rule: &IgnoreRule, scoped_path: &str) -> bool {
    let path_segs: Vec<&str> = scoped_path.split('/').collect();
    let pat_segs: Vec<&str> = rule.pattern.split('/').collect();

    if rule.anchored {
        glob_match_segments(&pat_segs, &path_segs)
    } else if pat_segs.len() == 1 {
        // Unanchored single-segment pattern (e.g. `*.log`, `temp?`, `node_modules`)
        // matches the basename of the path at any depth.
        let pat = pat_segs.first().copied().unwrap_or("");
        let base_name = path_segs.last().copied().unwrap_or("");
        glob_match_segment(pat, base_name)
    } else {
        // Unanchored multi-segment pattern (e.g. `**/foo/*.rs`).
        glob_match_segments(&pat_segs, &path_segs)
    }
}

/// Polynomial-time DP segment matcher supporting `**` (zero or more path segments) plus
/// single-segment wildcards (`*`, `?`, `[...]`). Guaranteed immune to exponential ReDoS.
pub fn glob_match_segments(pat_segs: &[&str], path_segs: &[&str]) -> bool {
    let m = pat_segs.len();
    let n = path_segs.len();
    let cols = n + 1;
    let mut dp = vec![false; (m + 1).saturating_mul(cols)];
    if let Some(cell) = dp.get_mut(0) {
        *cell = true;
    }

    for i in 1..=m {
        let p_seg = pat_segs.get(i - 1).copied().unwrap_or("");
        if p_seg == "**" {
            // `**` matches 0 segments (`dp[i-1][j]`) OR 1+ segments (`dp[i][j-1]`).
            for j in 0..=n {
                let match_zero = dp.get((i - 1) * cols + j).copied().unwrap_or(false);
                let match_more = j > 0 && dp.get(i * cols + (j - 1)).copied().unwrap_or(false);
                if let Some(cell) = dp.get_mut(i * cols + j) {
                    *cell = match_zero || match_more;
                }
            }
        } else {
            for j in 1..=n {
                let prev = dp.get((i - 1) * cols + (j - 1)).copied().unwrap_or(false);
                if prev {
                    let s_seg = path_segs.get(j - 1).copied().unwrap_or("");
                    if glob_match_segment(p_seg, s_seg) {
                        if let Some(cell) = dp.get_mut(i * cols + j) {
                            *cell = true;
                        }
                    }
                }
            }
        }
    }

    dp.get(m * cols + n).copied().unwrap_or(false)
}

#[derive(Debug, Clone)]
enum GlobToken {
    Star,
    Question,
    Literal(char),
    CharClass {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

fn tokenize_segment_pattern(pat: &str) -> Vec<GlobToken> {
    let chars: Vec<char> = pat.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0usize;

    while i < chars.len() {
        let ch = chars.get(i).copied().unwrap_or('\0');
        match ch {
            '*' => {
                // Coalesce consecutive `*` into a single `Star` token for O(1) speedup.
                if !matches!(tokens.last(), Some(GlobToken::Star)) {
                    tokens.push(GlobToken::Star);
                }
                i += 1;
            }
            '?' => {
                tokens.push(GlobToken::Question);
                i += 1;
            }
            '\\' => {
                if let Some(next_ch) = chars.get(i + 1).copied() {
                    tokens.push(GlobToken::Literal(next_ch));
                    i += 2;
                } else {
                    tokens.push(GlobToken::Literal('\\'));
                    i += 1;
                }
            }
            '[' => {
                if let Some((token, next_i)) = parse_char_class(&chars, i) {
                    tokens.push(token);
                    i = next_i;
                } else {
                    tokens.push(GlobToken::Literal('['));
                    i += 1;
                }
            }
            lit => {
                tokens.push(GlobToken::Literal(lit));
                i += 1;
            }
        }
    }

    tokens
}

fn parse_char_class(chars: &[char], start: usize) -> Option<(GlobToken, usize)> {
    let mut i = start + 1;
    let mut negated = false;
    if matches!(chars.get(i).copied(), Some('!') | Some('^')) {
        negated = true;
        i += 1;
    }

    let mut ranges = Vec::new();
    let first_content = i;
    while i < chars.len() {
        let ch = chars.get(i).copied()?;
        if ch == ']' && i > first_content {
            return Some((GlobToken::CharClass { negated, ranges }, i + 1));
        }
        let c1 = if ch == '\\' {
            i += 1;
            chars.get(i).copied()?
        } else {
            ch
        };
        if chars.get(i + 1).copied() == Some('-')
            && chars.get(i + 2).copied().is_some_and(|c| c != ']')
        {
            let mut end_idx = i + 2;
            let mut c2 = chars.get(end_idx).copied()?;
            if c2 == '\\' {
                end_idx += 1;
                c2 = chars.get(end_idx).copied()?;
            }
            if c1 <= c2 {
                ranges.push((c1, c2));
            } else {
                ranges.push((c2, c1));
            }
            i = end_idx + 1;
        } else {
            ranges.push((c1, c1));
            i += 1;
        }
    }
    None
}

/// Linear-memory, O(|pat| * |text|) single-segment glob matcher (`*`, `?`, `[...]`)
/// guaranteed free of exponential backtracking even on adversarial patterns.
pub fn glob_match_segment(pat: &str, text: &str) -> bool {
    let tokens = tokenize_segment_pattern(pat);
    let text_chars: Vec<char> = text.chars().collect();
    let n = text_chars.len();

    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    if let Some(first) = prev.get_mut(0) {
        *first = true;
    }

    for tok in &tokens {
        curr.fill(false);
        match tok {
            GlobToken::Star => {
                let mut seen_true = false;
                for j in 0..=n {
                    if prev.get(j).copied().unwrap_or(false) {
                        seen_true = true;
                    }
                    if let Some(c) = curr.get_mut(j) {
                        *c = seen_true;
                    }
                }
            }
            GlobToken::Question => {
                for j in 1..=n {
                    if prev.get(j - 1).copied().unwrap_or(false) {
                        if let Some(c) = curr.get_mut(j) {
                            *c = true;
                        }
                    }
                }
            }
            GlobToken::Literal(expected) => {
                for j in 1..=n {
                    if prev.get(j - 1).copied().unwrap_or(false)
                        && text_chars.get(j - 1).copied() == Some(*expected)
                    {
                        if let Some(c) = curr.get_mut(j) {
                            *c = true;
                        }
                    }
                }
            }
            GlobToken::CharClass { negated, ranges } => {
                for j in 1..=n {
                    if prev.get(j - 1).copied().unwrap_or(false) {
                        if let Some(actual) = text_chars.get(j - 1).copied() {
                            let in_class =
                                ranges.iter().any(|&(lo, hi)| actual >= lo && actual <= hi);
                            let matched = if *negated { !in_class } else { in_class };
                            if matched {
                                if let Some(c) = curr.get_mut(j) {
                                    *c = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev.get(n).copied().unwrap_or(false)
}

fn collect_ignore_files_no_symlinks(
    root: &Path,
    dir: &Path,
    out: &mut BTreeSet<String>,
) -> Result<(), GDriveError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".gdrive-cas" | ".gdrive-trash" | ".gdrive-local-copies"
        ) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_ignore_files_no_symlinks(root, &path, out)?;
        } else if ft.is_file() && name_str == GDRIVEIGNORE_FILENAME {
            if let Ok(rel) = path.strip_prefix(root) {
                let posix = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                out.insert(posix);
            }
        }
    }
    Ok(())
}

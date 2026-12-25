use crate::error::PolicyError;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

/// Supported `rules.toml` schema version.
pub const RULES_SCHEMA_VERSION: u32 = 1;

/// Telemetry source that produced text for alert rule scanning.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum RuleSource {
    WindowTitle,
    Dns,
    Process,
    Uia,
}

/// Ordered alert severity level (`Low < Medium < High < Critical`).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

/// Top-level `rules.toml` document.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RulesDocument {
    pub schema_version: u32,
    pub normalization: NormalizationConfig,
    pub escalation: EscalationConfig,
    #[serde(default)]
    pub global_allowlist: GlobalAllowlist,
    #[serde(default)]
    pub rules: Vec<AlertRule>,
}

/// Text normalization flags for anti-evasion matching.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NormalizationConfig {
    #[serde(default = "default_true")]
    pub lowercase: bool,
    #[serde(default = "default_true")]
    pub strip_zero_width: bool,
    #[serde(default = "default_true")]
    pub collapse_obfuscated_punctuation: bool,
    #[serde(default = "default_true")]
    pub leetspeak_fold: bool,
}

fn default_true() -> bool {
    true
}

/// Sliding-window escalation & alert cooldown configuration.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct EscalationConfig {
    pub window_minutes: u64,
    pub escalate_to_high_threshold: u32,
    pub default_cooldown_secs: u64,
    #[serde(default)]
    pub late_night_mic_bonus_score: u32,
    pub severity_scores: SeverityScores,
}

/// Numeric weight assigned to each severity tier in the sliding escalation window.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeverityScores {
    #[serde(rename = "Low")]
    pub low: u32,
    #[serde(rename = "Medium")]
    pub medium: u32,
    #[serde(rename = "High")]
    pub high: u32,
    #[serde(rename = "Critical")]
    pub critical: u32,
}

impl SeverityScores {
    pub fn score_for(&self, severity: Severity) -> u32 {
        match severity {
            Severity::Low => self.low,
            Severity::Medium => self.medium,
            Severity::High => self.high,
            Severity::Critical => self.critical,
        }
    }
}

/// Global educational/benign context stopwords that suppress noisy false positives.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GlobalAllowlist {
    #[serde(default)]
    pub stopwords: Vec<String>,
}

/// Single alert detection rule from `rules.toml`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AlertRule {
    pub id: String,
    pub category: String,
    pub severity: Severity,
    pub sources: Vec<RuleSource>,
    #[serde(default)]
    pub keywords: Vec<String>,
    #[serde(default)]
    pub regexes: Vec<String>,
    #[serde(default)]
    pub whole_word: bool,
    #[serde(default)]
    pub cooldown_secs: Option<u64>,
    #[serde(default)]
    pub trigger_snapshot: bool,
    #[serde(default)]
    pub stopwords: Vec<String>,
    #[serde(default)]
    pub gloss: String,
}

impl RulesDocument {
    /// Parse a `rules.toml` string and validate schema version & rule invariants.
    pub fn from_toml_str(toml_str: &str) -> Result<Self, PolicyError> {
        let doc: Self = toml::from_str(toml_str)?;
        doc.validate()?;
        Ok(doc)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.schema_version != RULES_SCHEMA_VERSION {
            return Err(PolicyError::UnsupportedSchemaVersion {
                kind: "rules",
                found: self.schema_version,
                expected: RULES_SCHEMA_VERSION,
            });
        }
        if self.escalation.window_minutes == 0 {
            return Err(PolicyError::Validation {
                field: "escalation.window_minutes".to_string(),
                reason: "must be > 0".to_string(),
            });
        }
        let mut seen_ids = std::collections::HashSet::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            if rule.id.trim().is_empty() {
                return Err(PolicyError::Validation {
                    field: format!("rules[{}].id", idx),
                    reason: "must not be empty".to_string(),
                });
            }
            if !seen_ids.insert(rule.id.clone()) {
                return Err(PolicyError::Validation {
                    field: format!("rules[{}].id", idx),
                    reason: format!("duplicate rule id '{}'", rule.id),
                });
            }
            if rule.sources.is_empty() {
                return Err(PolicyError::Validation {
                    field: format!("rules[{}].sources", idx),
                    reason: "must list at least one source".to_string(),
                });
            }
            if rule.keywords.is_empty() && rule.regexes.is_empty() {
                return Err(PolicyError::Validation {
                    field: format!("rules[{}]", idx),
                    reason: "must specify at least one keyword or regex".to_string(),
                });
            }
            for pat in &rule.regexes {
                Regex::new(pat).map_err(|source| PolicyError::InvalidRegex {
                    rule_id: rule.id.clone(),
                    pattern: pat.clone(),
                    source,
                })?;
            }
        }
        Ok(())
    }
}

/// Dual-view normalized text:
/// - `normalized`: zero-width stripped + lowercased (preserves coded digits like `cd9`/`p999` and emojis like `🔌🍁`)
/// - `deobfuscated`: additionally strips intra-word obfuscation punctuation (`f.r.e.e` -> `free`) and folds leetspeak (`s3lf h4rm` -> `self harm`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedViews {
    pub normalized: String,
    pub deobfuscated: String,
}

fn is_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
    )
}

fn is_obfuscation_sep(c: char) -> bool {
    matches!(c, '.' | '-' | '_' | '*' | '~' | '|' | '/')
}

fn fold_leet_char(c: char) -> char {
    match c {
        '0' => 'o',
        '1' => 'i',
        '3' => 'e',
        '4' => 'a',
        '5' => 's',
        '7' => 't',
        '@' => 'a',
        '$' => 's',
        '!' => 'i',
        other => other,
    }
}

fn collapse_token_obfuscation(token: &str) -> String {
    let chars: Vec<char> = token.chars().collect();
    let mut out = String::with_capacity(token.len());
    for (idx, &ch) in chars.iter().enumerate() {
        if is_obfuscation_sep(ch) {
            let prev_ok = idx > 0 && !is_obfuscation_sep(chars[idx - 1]);
            let next_ok = idx + 1 < chars.len() && !is_obfuscation_sep(chars[idx + 1]);
            if prev_ok && next_ok {
                // Strip interior separator (e.g. "f.r.e.e" -> "free", "k-y-s" -> "kys").
                continue;
            }
        }
        out.push(ch);
    }
    out
}

/// Produce both normalized text views according to `NormalizationConfig`.
pub fn normalize_variants(input: &str, cfg: &NormalizationConfig) -> NormalizedViews {
    let mut base = String::with_capacity(input.len());
    for ch in input.chars() {
        if cfg.strip_zero_width && is_zero_width(ch) {
            continue;
        }
        base.push(ch);
    }
    let normalized = if cfg.lowercase {
        base.to_lowercase()
    } else {
        base
    };

    let collapsed = if cfg.collapse_obfuscated_punctuation {
        let mut out = String::with_capacity(normalized.len());
        let mut current_token = String::new();
        for ch in normalized.chars() {
            if ch.is_whitespace() {
                if !current_token.is_empty() {
                    out.push_str(&collapse_token_obfuscation(&current_token));
                    current_token.clear();
                }
                out.push(ch);
            } else {
                current_token.push(ch);
            }
        }
        if !current_token.is_empty() {
            out.push_str(&collapse_token_obfuscation(&current_token));
        }
        out
    } else {
        normalized.clone()
    };

    let deobfuscated = if cfg.leetspeak_fold {
        collapsed.chars().map(fold_leet_char).collect()
    } else {
        collapsed
    };

    NormalizedViews {
        normalized,
        deobfuscated,
    }
}

/// A raw rule hit returned by `RuleScanner::scan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleMatch {
    pub rule_id: String,
    pub category: String,
    pub severity: Severity,
    pub source: RuleSource,
    pub matched_term: String,
    pub cooldown_secs: u64,
    pub trigger_snapshot: bool,
    pub gloss: String,
}

struct CompiledRule {
    rule: AlertRule,
    keywords_norm: Vec<(String, String)>,
    regexes: Vec<(String, Regex)>,
    stopwords_norm: Vec<String>,
    effective_cooldown_secs: u64,
}

/// Pre-compiled alert rule scanner built from `RulesDocument`.
pub struct RuleScanner {
    normalization: NormalizationConfig,
    global_stopwords_norm: Vec<String>,
    rules: Vec<CompiledRule>,
}

impl RuleScanner {
    pub fn new(doc: &RulesDocument) -> Result<Self, PolicyError> {
        doc.validate()?;
        let norm_cfg = doc.normalization.clone();
        let global_stopwords_norm = doc
            .global_allowlist
            .stopwords
            .iter()
            .map(|s| normalize_variants(s, &norm_cfg).normalized)
            .filter(|s| !s.is_empty())
            .collect();

        let mut rules = Vec::with_capacity(doc.rules.len());
        for r in &doc.rules {
            let keywords_norm = r
                .keywords
                .iter()
                .map(|kw| (kw.clone(), normalize_variants(kw, &norm_cfg).normalized))
                .filter(|(_, norm)| !norm.is_empty())
                .collect();

            let mut compiled_regexes = Vec::with_capacity(r.regexes.len());
            for pat in &r.regexes {
                let re = Regex::new(pat).map_err(|source| PolicyError::InvalidRegex {
                    rule_id: r.id.clone(),
                    pattern: pat.clone(),
                    source,
                })?;
                compiled_regexes.push((pat.clone(), re));
            }

            let stopwords_norm = r
                .stopwords
                .iter()
                .map(|s| normalize_variants(s, &norm_cfg).normalized)
                .filter(|s| !s.is_empty())
                .collect();

            rules.push(CompiledRule {
                effective_cooldown_secs: r
                    .cooldown_secs
                    .unwrap_or(doc.escalation.default_cooldown_secs),
                rule: r.clone(),
                keywords_norm,
                regexes: compiled_regexes,
                stopwords_norm,
            });
        }

        Ok(Self {
            normalization: norm_cfg,
            global_stopwords_norm,
            rules,
        })
    }

    /// Scan `text` emitted from `source` and return all matching rules.
    pub fn scan(&self, source: RuleSource, text: &str) -> Vec<RuleMatch> {
        let views = normalize_variants(text, &self.normalization);
        if views.normalized.trim().is_empty() {
            return Vec::new();
        }

        // Global educational allowlist check suppresses noisy false positives.
        if self
            .global_stopwords_norm
            .iter()
            .any(|sw| contains_keyword(&views.normalized, sw, false))
        {
            return Vec::new();
        }

        let mut matches = Vec::new();
        for compiled in &self.rules {
            if !compiled.rule.sources.contains(&source) {
                continue;
            }
            if compiled
                .stopwords_norm
                .iter()
                .any(|sw| contains_keyword(&views.normalized, sw, false))
            {
                continue;
            }

            if let Some(term) = find_rule_match(compiled, &views) {
                matches.push(RuleMatch {
                    rule_id: compiled.rule.id.clone(),
                    category: compiled.rule.category.clone(),
                    severity: compiled.rule.severity,
                    source,
                    matched_term: term,
                    cooldown_secs: compiled.effective_cooldown_secs,
                    trigger_snapshot: compiled.rule.trigger_snapshot,
                    gloss: compiled.rule.gloss.clone(),
                });
            }
        }
        matches
    }
}

fn find_rule_match(compiled: &CompiledRule, views: &NormalizedViews) -> Option<String> {
    let whole_word = compiled.rule.whole_word;

    for (raw_kw, norm_kw) in &compiled.keywords_norm {
        if contains_keyword(&views.normalized, norm_kw, whole_word)
            || contains_keyword(&views.deobfuscated, norm_kw, whole_word)
        {
            return Some(raw_kw.clone());
        }
    }

    for (raw_pat, re) in &compiled.regexes {
        if re.is_match(&views.normalized) || re.is_match(&views.deobfuscated) {
            return Some(raw_pat.clone());
        }
    }

    None
}

fn contains_keyword(haystack: &str, needle: &str, whole_word: bool) -> bool {
    if needle.is_empty() {
        return false;
    }
    if !whole_word {
        return haystack.contains(needle);
    }

    let first_alnum = needle.chars().next().is_some_and(|c| c.is_alphanumeric());
    let last_alnum = needle.chars().last().is_some_and(|c| c.is_alphanumeric());

    let mut search_from = 0usize;
    while let Some(rel_idx) = haystack[search_from..].find(needle) {
        let start = search_from + rel_idx;
        let end = start + needle.len();

        let left_ok = !first_alnum
            || haystack[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
        let right_ok = !last_alnum
            || haystack[end..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());

        if left_ok && right_ok {
            return true;
        }
        // Advance past the start of this match by one Unicode scalar.
        if let Some(ch) = haystack[start..].chars().next() {
            search_from = start + ch.len_utf8();
        } else {
            break;
        }
    }
    false
}

/// Final post-cooldown, post-escalation alert ready for local storage and parent notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatedAlert {
    pub rule_id: String,
    pub category: String,
    pub base_severity: Severity,
    pub effective_severity: Severity,
    pub escalated: bool,
    pub window_score: u32,
    pub trigger_snapshot: bool,
    pub matched_term: String,
    pub source: RuleSource,
    pub gloss: String,
}

/// Stateful per-account sliding-window escalation and per-rule cooldown engine.
#[derive(Clone, Debug)]
pub struct AlertEscalationEngine {
    config: EscalationConfig,
    /// `(account_key, rule_id)` -> last emitted timestamp (unix epoch secs).
    last_fired: HashMap<(String, String), u64>,
    /// `account_key` -> sliding window of `(timestamp_epoch, score)`.
    score_windows: HashMap<String, VecDeque<(u64, u32)>>,
}

impl AlertEscalationEngine {
    pub fn new(config: EscalationConfig) -> Self {
        Self {
            config,
            last_fired: HashMap::new(),
            score_windows: HashMap::new(),
        }
    }

    /// Process raw `RuleMatch` hits for an account at `now_epoch`, applying per-rule cooldowns
    /// and sliding-window escalation (including optional `late_night_mic_active` bonus).
    pub fn evaluate_matches(
        &mut self,
        account_key: &str,
        now_epoch: u64,
        matches: Vec<RuleMatch>,
        late_night_mic_active: bool,
    ) -> Vec<EvaluatedAlert> {
        let window_secs = self.config.window_minutes.saturating_mul(60);
        let cutoff = now_epoch.saturating_sub(window_secs);

        let window = self
            .score_windows
            .entry(account_key.to_string())
            .or_default();
        while let Some(&(ts, _)) = window.front() {
            if ts < cutoff {
                window.pop_front();
            } else {
                break;
            }
        }

        let mut emitted = Vec::new();
        for m in matches {
            let cooldown_key = (account_key.to_string(), m.rule_id.clone());
            if let Some(&prev_ts) = self.last_fired.get(&cooldown_key) {
                if now_epoch >= prev_ts && now_epoch - prev_ts < m.cooldown_secs {
                    continue;
                }
            }
            self.last_fired.insert(cooldown_key, now_epoch);

            let base_score = self.config.severity_scores.score_for(m.severity);
            window.push_back((now_epoch, base_score));

            let cumulative_events: u32 = window.iter().map(|&(_, s)| s).sum();
            let mic_bonus = if late_night_mic_active {
                self.config.late_night_mic_bonus_score
            } else {
                0
            };
            let window_score = cumulative_events.saturating_add(mic_bonus);

            let escalated = m.severity < Severity::High
                && window_score >= self.config.escalate_to_high_threshold;
            let effective_severity = if escalated {
                Severity::High
            } else {
                m.severity
            };

            emitted.push(EvaluatedAlert {
                rule_id: m.rule_id,
                category: m.category,
                base_severity: m.severity,
                effective_severity,
                escalated,
                window_score,
                trigger_snapshot: m.trigger_snapshot || escalated,
                matched_term: m.matched_term,
                source: m.source,
                gloss: m.gloss,
            });
        }
        emitted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_view_normalization_handles_zero_width_punctuation_leetspeak_and_emojis() {
        let cfg = NormalizationConfig {
            lowercase: true,
            strip_zero_width: true,
            collapse_obfuscated_punctuation: true,
            leetspeak_fold: true,
        };

        let v1 = normalize_variants("F.\u{200B}r.e.e V.P.N", &cfg);
        assert_eq!(v1.deobfuscated, "free vpn");

        let v2 = normalize_variants("s3lf h4rm", &cfg);
        assert_eq!(v2.deobfuscated, "self harm");

        let v3 = normalize_variants("CD9 alert 🔌🍁", &cfg);
        assert_eq!(v3.normalized, "cd9 alert 🔌🍁");
        assert!(v3.normalized.contains("cd9"));
        assert!(v3.normalized.contains("🔌🍁"));
    }

    #[test]
    fn whole_word_matcher_avoids_substrings() {
        assert!(contains_keyword("hey pos!", "pos", true));
        assert!(contains_keyword("pos", "pos", true));
        assert!(!contains_keyword("position", "pos", true));
        assert!(!contains_keyword("deposit", "pos", true));
        assert!(!contains_keyword("opposite", "pos", true));
    }
}

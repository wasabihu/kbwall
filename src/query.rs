use crate::cjk::{
    cjk_variants, contains_cjk, extract_clause_groups, is_cjk_ideograph, to_simplified,
    PinyinCorrection,
};
use crate::config::{home_dir, path_matches_glob, KbConfig, SourceConfig, BUILTIN_SECRET_EXCLUDES};
use crate::http_loopback::ReadOnlyHttpClient;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub(crate) const DOC_FORMATS: &[&str] = &[
    "md",
    "pdf",
    "docx",
    "pptx",
    "xlsx",
    "epub",
    "txt",
    "txt-prose",
    "html",
];

pub(crate) const CODE_FORMATS: &[&str] = &[
    "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "rs", "go", "sh", "bash", "zsh", "swift", "java",
    "kt", "c", "cpp", "h", "rb", "php", "cs", "scala", "lua", "zig", "sol", "sql", "yaml", "yml",
    "toml", "plist", "css",
];

const STOP_PHRASES: &[&str] = &[
    "怎么看",
    "怎么办",
    "怎么样",
    "有没有",
    "有哪些",
    "有什么",
    "是什么",
    "为什么",
    "能不能",
    "帮我找",
    "帮我查",
    "请帮我",
    "查一下",
    "找一下",
    "搜一下",
    "告诉我",
    "关于",
    "里面",
    "其中",
    "有关",
    "方面",
    "如何",
    "怎么",
    "什么",
    "哪些",
];

#[derive(Debug, Clone)]
pub(crate) struct QueryAnalysis {
    pub(crate) raw_chunks: Vec<String>,
    pub(crate) unicode_terms: Vec<String>,
    pub(crate) cjk_words: Vec<String>,
    pub(crate) cjk_concept_groups: Vec<Vec<String>>,
    pub(crate) unicode_synonyms: Vec<(String, Vec<String>)>,
    pub(crate) bigram_groups: Vec<Vec<String>>,
    pub(crate) clause_groups: Vec<Vec<String>>,
    pub(crate) synonym_terms: Vec<String>,
    pub(crate) pinyin_corrections: Vec<PinyinCorrection>,
}

#[derive(Debug, Clone)]
pub(crate) struct SearchHit {
    pub(crate) index: String,
    pub(crate) doc_id: String,
    pub(crate) cite: Option<String>,
    pub(crate) target_key: String,
    pub(crate) target_name: String,
    pub(crate) group: String,
    pub(crate) format: String,
    pub(crate) rel_path: String,
    pub(crate) abs_path: String,
    pub(crate) title: String,
    pub(crate) lines: String,
    pub(crate) page: Option<u64>,
    pub(crate) pdf_pages_total: Option<u64>,
    pub(crate) score: f64,
    pub(crate) snippet: String,
    pub(crate) context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ZeroHitsDiagnostic {
    pub(crate) reason: String,
    pub(crate) detail: Option<String>,
    pub(crate) suggested_prefixes: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct SearchResponse {
    pub(crate) query: String,
    pub(crate) scope: String,
    pub(crate) group: String,
    pub(crate) mode_used: String,
    pub(crate) took_ms: u64,
    pub(crate) total: u64,
    pub(crate) fuzzy_used: bool,
    pub(crate) anchor_relaxed: bool,
    pub(crate) pinyin_corrections: Vec<PinyinCorrection>,
    pub(crate) hits: Vec<SearchHit>,
    pub(crate) zero_hits_reason: Option<ZeroHitsDiagnostic>,
}

#[derive(Debug, Clone)]
pub(crate) struct SearchRequest<'a> {
    pub(crate) query: &'a str,
    pub(crate) target: Option<&'a str>,
    pub(crate) group: Option<&'a str>,
    pub(crate) scope: &'a str,
    pub(crate) include_non_default: bool,
    pub(crate) limit: usize,
    pub(crate) mode: &'a str,
    pub(crate) max_chars: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct DefRequest<'a> {
    pub(crate) symbol: &'a str,
    pub(crate) kind: Option<&'a str>,
    pub(crate) lang: Option<&'a str>,
    pub(crate) target: Option<&'a str>,
    pub(crate) group: Option<&'a str>,
    pub(crate) include_non_default: bool,
    pub(crate) limit: usize,
}

#[derive(Debug, Clone)]
pub(crate) struct DefHit {
    pub(crate) index: String,
    pub(crate) doc_id: String,
    pub(crate) cite: Option<String>,
    pub(crate) target_key: String,
    pub(crate) target_name: String,
    pub(crate) group: String,
    pub(crate) format: String,
    pub(crate) rel_path: String,
    pub(crate) abs_path: String,
    pub(crate) name: String,
    pub(crate) kind: String,
    pub(crate) language: String,
    pub(crate) lines: String,
    pub(crate) score: f64,
    pub(crate) code: String,
}

#[derive(Debug, Clone)]
pub(crate) struct DefResponse {
    pub(crate) symbol: String,
    pub(crate) kind_filter: Option<String>,
    pub(crate) lang_filter: Option<String>,
    pub(crate) group: String,
    pub(crate) took_ms: u64,
    pub(crate) total: u64,
    pub(crate) hits: Vec<DefHit>,
    pub(crate) zero_hits_reason: Option<ZeroHitsDiagnostic>,
}

#[derive(Debug, Clone)]
pub(crate) struct SourceStatus {
    pub(crate) key: String,
    pub(crate) name: String,
    pub(crate) prefix: String,
    pub(crate) group: String,
    pub(crate) group_label: String,
    pub(crate) path: PathBuf,
    pub(crate) exists: bool,
    pub(crate) default_included: bool,
    pub(crate) docs: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct EngineStatus {
    pub(crate) ok: bool,
    pub(crate) url: String,
    pub(crate) total_docs: u64,
    pub(crate) indices_error: Option<String>,
    pub(crate) sources: Vec<SourceStatus>,
}

const STATUS_HEALTH_TIMEOUT: Duration = Duration::from_secs(3);
const STATUS_INDICES_TIMEOUT: Duration = Duration::from_secs(12);

const MAX_QUERY_CHARS: usize = 512;
const MAX_QUERY_BYTES: usize = 2048;

fn escape_es_wildcard(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | '*' | '?') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !item.is_empty() && !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}

fn extract_unicode_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        let is_word_char =
            !is_cjk_ideograph(ch) && (ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | '+'));
        if is_word_char {
            cur.push(ch);
        } else {
            let trimmed = cur.trim_matches(|c| matches!(c, '-' | '.' | '+'));
            if trimmed.chars().count() >= 2 && trimmed.chars().any(char::is_alphanumeric) {
                push_unique(&mut out, trimmed.to_string());
            }
            cur.clear();
        }
    }
    let trimmed = cur.trim_matches(|c| matches!(c, '-' | '.' | '+'));
    if trimmed.chars().count() >= 2 && trimmed.chars().any(char::is_alphanumeric) {
        push_unique(&mut out, trimmed.to_string());
    }
    out
}

fn extract_cjk_spans(text: &str) -> Vec<String> {
    let mut spans = Vec::new();
    let mut cur = String::new();
    for ch in text.chars() {
        if is_cjk_ideograph(ch) {
            cur.push(ch);
        } else if !cur.is_empty() {
            spans.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        spans.push(cur);
    }
    spans
}

fn expand_concept_synonyms(concept: &str, groups: &[Vec<String>]) -> Vec<String> {
    let trimmed_concept = concept.trim();
    if trimmed_concept.is_empty() {
        return Vec::new();
    }
    let c_low = trimmed_concept.to_ascii_lowercase();
    let c_simp = to_simplified(&c_low);
    let c_has_cjk = contains_cjk(&c_low);

    let mut out = Vec::new();
    push_unique(&mut out, trimmed_concept.to_string());
    if c_has_cjk {
        for v in cjk_variants(trimmed_concept) {
            push_unique(&mut out, v);
        }
    }

    for group in groups {
        let matched = group.iter().any(|cand| {
            let cl = cand.trim().to_ascii_lowercase();
            if cl.is_empty() {
                return false;
            }
            if c_has_cjk || contains_cjk(&cl) {
                cl == c_low || to_simplified(&cl) == c_simp
            } else {
                cl == c_low
            }
        });
        if matched {
            for cand in group {
                let t = cand.trim();
                if t.is_empty() {
                    continue;
                }
                push_unique(&mut out, t.to_string());
                if contains_cjk(t) {
                    for v in cjk_variants(t) {
                        push_unique(&mut out, v);
                    }
                }
            }
        }
    }
    out
}

/// Split an unspaced CJK compound span (such as `"腾讯股东应占溢利"` or `"阿里巴巴股份回购"`)
/// around the longest matching multi-character synonym phrase when doing so leaves a valid
/// `>= 2`-char entity prefix/suffix, while keeping exact synonym phrases intact.
fn split_cjk_span_around_synonyms(span: &str, groups: &[Vec<String>]) -> Vec<String> {
    let span_chars: Vec<char> = span.chars().collect();
    if span_chars.len() < 4 {
        return vec![span.to_string()];
    }
    let span_simp = to_simplified(&span.to_ascii_lowercase());
    let span_simp_chars: Vec<char> = span_simp.chars().collect();
    if span_simp_chars.len() != span_chars.len() {
        return vec![span.to_string()];
    }

    // If the entire span already exact-matches a configured synonym entry, keep it whole.
    for group in groups {
        for cand in group {
            let cl = cand.trim().to_ascii_lowercase();
            if !cl.is_empty() && contains_cjk(&cl) && to_simplified(&cl) == span_simp {
                return vec![span.to_string()];
            }
        }
    }

    let mut best_match: Option<(usize, usize)> = None;
    for group in groups {
        for cand in group {
            let cl = cand.trim().to_ascii_lowercase();
            if cl.is_empty() || !contains_cjk(&cl) || cl.chars().any(|c| !is_cjk_ideograph(c)) {
                continue;
            }
            let cand_simp = to_simplified(&cl);
            let cand_chars: Vec<char> = cand_simp.chars().collect();
            let clen = cand_chars.len();
            if clen < 2 || clen >= span_chars.len() {
                continue;
            }
            for start in 0..=(span_simp_chars.len() - clen) {
                if span_simp_chars.get(start..start + clen) == Some(cand_chars.as_slice()) {
                    let prefix_len = start;
                    let suffix_len = span_chars.len() - (start + clen);
                    let valid_split = (prefix_len == 0 || prefix_len >= 2)
                        && (suffix_len == 0 || suffix_len >= 2)
                        && (prefix_len >= 2 || suffix_len >= 2);
                    if valid_split && best_match.is_none_or(|(_, prev_len)| clen > prev_len) {
                        best_match = Some((start, clen));
                    }
                }
            }
        }
    }

    if let Some((start, clen)) = best_match {
        let mut parts = Vec::with_capacity(3);
        if start >= 2 {
            if let Some(p) = span_chars.get(..start) {
                parts.push(p.iter().collect());
            }
        }
        if let Some(m) = span_chars.get(start..start + clen) {
            parts.push(m.iter().collect());
        }
        if start + clen + 2 <= span_chars.len() {
            if let Some(s) = span_chars.get(start + clen..) {
                parts.push(s.iter().collect());
            }
        }
        if parts.len() >= 2 {
            return parts;
        }
    }
    vec![span.to_string()]
}

fn expand_synonyms(query_lower: &str, terms: &[String], groups: &[Vec<String>]) -> Vec<String> {
    let query_simp = to_simplified(query_lower);
    let mut out = Vec::new();
    for group in groups {
        let mut matched: Option<String> = None;
        for cand in group {
            let cl = cand.trim().to_ascii_lowercase();
            if cl.is_empty() {
                continue;
            }
            let hit_in_query = if contains_cjk(&cl) {
                let cl_simp = to_simplified(&cl);
                query_lower.contains(&cl) || (!cl_simp.is_empty() && query_simp.contains(&cl_simp))
            } else {
                terms.iter().any(|t| t.eq_ignore_ascii_case(&cl))
            };
            if hit_in_query {
                matched = Some(cl);
                break;
            }
        }
        if let Some(m) = matched {
            let m_simp = to_simplified(&m);
            for cand in group {
                let trimmed = cand.trim();
                if !trimmed.is_empty()
                    && !trimmed.eq_ignore_ascii_case(&m)
                    && to_simplified(&trimmed.to_ascii_lowercase()) != m_simp
                {
                    push_unique(&mut out, trimmed.to_string());
                }
                for variant in cjk_variants(trimmed) {
                    if !variant.is_empty() && !variant.eq_ignore_ascii_case(&m) {
                        push_unique(&mut out, variant);
                    }
                }
            }
        }
    }
    out
}

/// Analyze any multilingual query (English, European, Japanese, Korean, Chinese, or mixed).
/// When `enable_cjk_enhance` is true and CJK ideographs are present, automatically adds
/// Simplified/Traditional variants, homophone snapping, statutory clause variants, and
/// per-concept synonym expansions.
pub(crate) fn analyze_query(query: &str, cfg: &KbConfig) -> QueryAnalysis {
    let raw_chunks: Vec<String> = query
        .split_whitespace()
        .map(str::trim)
        .filter(|s| s.chars().count() >= 2)
        .map(ToString::to_string)
        .collect();

    let has_cjk = cfg.enable_cjk_enhance && contains_cjk(query);

    let (clause_groups, mut cleaned) = if has_cjk {
        let mut stripped = query.to_string();
        for sp in STOP_PHRASES {
            stripped = stripped.replace(sp, " ");
        }
        extract_clause_groups(&stripped)
    } else {
        (Vec::new(), query.to_string())
    };

    let mut cjk_concept_groups: Vec<Vec<String>> = Vec::new();
    let mut cjk_words = Vec::new();

    // Detect mixed alphanumeric+CJK synonym triggers (e.g. `"k药"` -> `["k药", "帕博利珠单抗", "pembrolizumab", "keytruda"]`)
    // before splitting into pure-Unicode vs pure-CJK spans so single-char stems aren't orphaned.
    if has_cjk && !cfg.synonym_groups.is_empty() {
        let cleaned_low_simp = to_simplified(&cleaned.to_ascii_lowercase());
        for group in &cfg.synonym_groups {
            for cand in group {
                let cl = cand.trim().to_ascii_lowercase();
                let is_mixed = contains_cjk(&cl) && cl.chars().any(|c| c.is_ascii_alphanumeric());
                if is_mixed {
                    let cl_simp = to_simplified(&cl);
                    if !cl_simp.is_empty() && cleaned_low_simp.contains(&cl_simp) {
                        let expanded = expand_concept_synonyms(cand, &cfg.synonym_groups);
                        if !expanded.is_empty() && !cjk_concept_groups.contains(&expanded) {
                            cjk_concept_groups.push(expanded);
                        }
                        push_unique(&mut cjk_words, cand.trim().to_string());
                        cleaned = cleaned.replace(cand.trim(), " ");
                        cleaned = cleaned.replace(&cl, " ");
                    }
                }
            }
        }
    }

    let unicode_terms = extract_unicode_words(&cleaned);
    let mut bigram_groups: Vec<Vec<String>> = Vec::new();
    let mut pinyin_corrections = Vec::new();

    if has_cjk {
        let mut seen_bg = HashSet::new();
        for span in extract_cjk_spans(&cleaned) {
            let (snapped, corrs, snapped_terms) = cfg.pinyin_vocab.snap_homophones(&span);
            for c in corrs {
                if !pinyin_corrections.contains(&c) {
                    pinyin_corrections.push(c);
                }
            }
            for st in &snapped_terms {
                push_unique(&mut cjk_words, st.clone());
            }
            if span.chars().count() >= 2 {
                push_unique(&mut cjk_words, snapped.clone());
                if snapped != span {
                    push_unique(&mut cjk_words, span.clone());
                }
                for concept_piece in split_cjk_span_around_synonyms(&snapped, &cfg.synonym_groups) {
                    push_unique(&mut cjk_words, concept_piece.clone());
                    let mut expanded = expand_concept_synonyms(&concept_piece, &cfg.synonym_groups);
                    if snapped != span && concept_piece == snapped {
                        for orig_v in cjk_variants(&span) {
                            push_unique(&mut expanded, orig_v);
                        }
                    }
                    if !expanded.is_empty() && !cjk_concept_groups.contains(&expanded) {
                        cjk_concept_groups.push(expanded);
                    }
                }
            }

            let chars: Vec<char> = snapped.chars().collect();
            if chars.len() == 1 {
                if let Some(&ch) = chars.first() {
                    let s = ch.to_string();
                    if seen_bg.insert(s.clone()) {
                        bigram_groups.push(cjk_variants(&s));
                    }
                }
            } else if chars.len() >= 2 {
                for pair in chars.windows(2) {
                    let bg: String = pair.iter().collect();
                    if seen_bg.insert(bg.clone()) {
                        bigram_groups.push(cjk_variants(&bg));
                    }
                }
            }
        }
    }

    let mut unicode_synonyms: Vec<(String, Vec<String>)> = Vec::new();
    for ut in &unicode_terms {
        if !is_structural_identifier_anchor(ut) {
            let syns = expand_concept_synonyms(ut, &cfg.synonym_groups);
            if syns.len() > 1 {
                unicode_synonyms.push((ut.clone(), syns));
            }
        }
    }

    let query_lower = query.to_ascii_lowercase();
    let synonym_terms = expand_synonyms(&query_lower, &unicode_terms, &cfg.synonym_groups);

    QueryAnalysis {
        raw_chunks,
        unicode_terms,
        cjk_words,
        cjk_concept_groups,
        unicode_synonyms,
        bigram_groups,
        clause_groups,
        synonym_terms,
        pinyin_corrections,
    }
}

const SLIM_SEARCH_SOURCE_FIELDS: &[&str] = &[
    "ax_path",
    "ax_format",
    "ax_locator",
    "title",
    "name",
    "kind",
    "language",
    "start_line",
    "end_line",
    "line",
    "path",
    "page",
    "pdf_pages_total",
];

const FULL_SEARCH_SOURCE_FIELDS: &[&str] = &[
    "ax_path",
    "ax_format",
    "ax_locator",
    "title",
    "name",
    "kind",
    "language",
    "start_line",
    "end_line",
    "line",
    "path",
    "page",
    "pdf_pages_total",
    "body",
    "text",
    "content",
    "code",
    "impl",
];

/// Emit an FTS-projectable exact keyword filter disjunction using metacharacter-free
/// `{"wildcard": {field: {"value": v, "case_insensitive": false}}}` nodes instead of
/// `QueryNode::Terms` (`{"terms": ...}`) or `QueryNode::Term` (`{"term": ...}`).
///
/// Why metacharacter-free `wildcard` instead of `term` or `terms`:
/// 1. `QueryNode::Terms` returns `None` in `xerj-engine`'s `query_node_to_fts_projected`,
///    disabling the segment FTS fast path (`+806 ms` penalty).
/// 2. `QueryNode::Term` inside `filter` is harvested by `xerj-engine`'s
///    `collect_passage_query_fields`, causing `fields._passage` to emit `field: "ax_format"` /
///    `snippet: "pdf"` (`cite: xerj://...#b=0-3&f=ax_format`)!
/// 3. `QueryNode::Wildcard` with zero `*`/`?` metacharacters projects 100% to an exact keyword
///    FST lookup (`index.rs:59113`) while being ignored by `collect_passage_query_fields`!
pub(crate) fn fts_terms_disjunction(field: &str, values: &[&str]) -> Value {
    let should: Vec<Value> = values
        .iter()
        .map(|v| {
            json!({
                "wildcard": {
                    field: {
                        "value": *v,
                        "case_insensitive": false
                    }
                }
            })
        })
        .collect();
    json!({
        "bool": {
            "should": should,
            "minimum_should_match": 1
        }
    })
}

fn fts_string_terms_disjunction(field: &str, values: &[String]) -> Value {
    let should: Vec<Value> = values
        .iter()
        .map(|v| {
            json!({
                "wildcard": {
                    field: {
                        "value": v,
                        "case_insensitive": false
                    }
                }
            })
        })
        .collect();
    json!({
        "bool": {
            "should": should,
            "minimum_should_match": 1
        }
    })
}

fn has_inner_camel_case(term: &str) -> bool {
    let mut saw_lower = false;
    for ch in term.chars() {
        if ch.is_ascii_lowercase() {
            saw_lower = true;
        } else if ch.is_ascii_uppercase() && saw_lower {
            return true;
        }
    }
    false
}

/// Structural code identifiers (`snake_case`, `Foo::bar`, digits, inner `camelCase`, or `len >= 12`)
/// are irreplaceable mandatory anchors: they MUST remain required in `must` even on Pass 2
/// relaxation so a plain prose word like `"Rust"` can never satisfy quorum while dropping
/// `"no_such_method_x9182"`.
fn is_structural_identifier_anchor(term: &str) -> bool {
    term.contains('_')
        || term.contains("::")
        || term.contains('/')
        || term.chars().any(|c| c.is_ascii_digit())
        || has_inner_camel_case(term)
        || term.chars().count() >= 12
}

fn is_hard_unicode_anchor(term: &str) -> bool {
    term.chars().count() >= 4 || is_structural_identifier_anchor(term)
}

fn unicode_anchor_unit(
    term: &str,
    synonyms: Option<&[String]>,
    fields: &[&str],
    fuzzy: bool,
    docs_only: bool,
) -> Value {
    let mut should = vec![
        json!({
            "multi_match": {
                "query": term,
                "fields": fields,
                "operator": "and",
                "lenient": true,
                "boost": 3.0
            }
        }),
        json!({ "match_phrase": { "body": { "query": term, "boost": 3.5 } } }),
    ];
    if let Some(syns) = synonyms {
        for syn in syns.iter().take(10) {
            if syn.eq_ignore_ascii_case(term) {
                continue;
            }
            should.push(json!({
                "multi_match": {
                    "query": syn,
                    "fields": fields,
                    "operator": "and",
                    "lenient": true,
                    "boost": 2.4
                }
            }));
        }
    }
    if !docs_only {
        should.push(
            json!({ "term": { "name": { "value": term, "case_insensitive": true, "boost": 6.0 } } }),
        );
        should.push(json!({ "match_phrase": { "code": { "query": term, "boost": 4.0 } } }));
        should.push(json!({ "match_phrase": { "impl": { "query": term, "boost": 2.0 } } }));
        should.push(json!({ "match_phrase": { "text": { "query": term, "boost": 2.5 } } }));
    }
    if fuzzy
        && term.chars().count() >= 4
        && !term.chars().any(|c| c.is_ascii_digit())
        && term.chars().all(|c| c.is_alphanumeric() || c == '_')
    {
        let low = term.to_lowercase();
        for f in if docs_only {
            &["body"][..]
        } else {
            &["body", "code"][..]
        } {
            should.push(json!({
                "fuzzy": {
                    (*f): {
                        "value": low,
                        "fuzziness": "AUTO",
                        "prefix_length": 2,
                        "boost": 2.5
                    }
                }
            }));
        }
    }
    json!({
        "bool": {
            "should": should,
            "minimum_should_match": 1
        }
    })
}

fn clause_anchor_unit(variants: &[String], docs_only: bool) -> Value {
    let mut should = Vec::new();
    for v in variants.iter().take(10) {
        should.push(json!({ "match_phrase": { "body": { "query": v, "boost": 4.5 } } }));
        should.push(json!({ "match_phrase": { "title": { "query": v, "boost": 4.0 } } }));
        if !docs_only {
            should.push(json!({ "match_phrase": { "text": { "query": v, "boost": 3.5 } } }));
        }
    }
    json!({
        "bool": {
            "should": should,
            "minimum_should_match": 1
        }
    })
}

fn concept_group_fts_unit(variants: &[String], text_fields: &[&str], strict: bool) -> Value {
    let mut var_clauses = Vec::with_capacity(variants.len().clamp(1, 12));
    for v in variants.iter().take(12) {
        let char_len = v.chars().count();
        let is_cjk = contains_cjk(v);
        if !is_cjk || (strict && char_len <= 7) || char_len <= 3 {
            var_clauses.push(json!({
                "multi_match": {
                    "query": v,
                    "fields": text_fields,
                    "operator": "and",
                    "lenient": true,
                    "boost": 2.0
                }
            }));
        } else {
            let msm = if strict { "75%" } else { "50%" };
            var_clauses.push(json!({
                "multi_match": {
                    "query": v,
                    "fields": text_fields,
                    "minimum_should_match": msm,
                    "lenient": true,
                    "boost": 2.0
                }
            }));
        }
    }
    if var_clauses.len() == 1 {
        var_clauses.pop().unwrap_or_else(|| json!({}))
    } else {
        json!({
            "bool": {
                "should": var_clauses,
                "minimum_should_match": 1
            }
        })
    }
}

fn concept_group_subword_fts_unit(variants: &[String], text_fields: &[&str]) -> Value {
    let mut var_clauses = Vec::with_capacity(variants.len().clamp(1, 12));
    for v in variants.iter().take(12) {
        let char_len = v.chars().count();
        let is_cjk = contains_cjk(v);
        if !is_cjk || char_len <= 3 {
            var_clauses.push(json!({
                "multi_match": {
                    "query": v,
                    "fields": text_fields,
                    "operator": "and",
                    "lenient": true,
                    "boost": 2.0
                }
            }));
        } else {
            var_clauses.push(json!({
                "multi_match": {
                    "query": v,
                    "fields": text_fields,
                    "minimum_should_match": 1,
                    "lenient": true,
                    "boost": 1.6
                }
            }));
        }
    }
    if var_clauses.len() == 1 {
        var_clauses.pop().unwrap_or_else(|| json!({}))
    } else {
        json!({
            "bool": {
                "should": var_clauses,
                "minimum_should_match": 1
            }
        })
    }
}

fn build_cjk_sparse_backfill_body(
    query: &str,
    info: &QueryAnalysis,
    limit: usize,
    mode: &str,
    scope: &str,
) -> Value {
    let fetch_size = limit.saturating_mul(4).clamp(16, 64);
    let docs_only = scope == "docs";
    let code_only = scope == "code";
    let text_fields: &[&str] = if code_only {
        &[
            "defs^4",
            "symbols.name^3",
            "code^3.5",
            "impl^1.8",
            "body",
            "text",
        ]
    } else if docs_only {
        &["title^3.5", "body^2"]
    } else {
        &[
            "title^3.5",
            "body^2",
            "text^1.5",
            "defs^3",
            "code^2.5",
            "impl^1.2",
            "symbols.name^2",
        ]
    };

    let mut must_clauses: Vec<Value> = Vec::new();
    for w in info.unicode_terms.iter().take(8) {
        let syns = info
            .unicode_synonyms
            .iter()
            .find(|(k, _)| k == w)
            .map(|(_, v)| v.as_slice());
        must_clauses.push(unicode_anchor_unit(w, syns, text_fields, false, docs_only));
    }

    let mut concept_units: Vec<Value> = Vec::new();
    for (idx, cg) in info.cjk_concept_groups.iter().take(8).enumerate() {
        // Keep the primary non-synonym-expanded entity strict (`operator: "and"`) while
        // relaxing >=4-char secondary/metric concepts to sub-bigram match (`minimum_should_match: 1`),
        // and require ALL concepts (`w_msm = n` for `n <= 3`) so unrelated entities never leak in.
        if idx == 0 && cg.len() <= 2 {
            concept_units.push(concept_group_fts_unit(cg, text_fields, true));
        } else {
            concept_units.push(concept_group_subword_fts_unit(cg, text_fields));
        }
    }
    let n = concept_units.len();
    if n > 0 {
        let w_msm = if n <= 3 {
            n
        } else {
            ((n * 3).div_ceil(4)).max(2)
        };
        must_clauses.push(json!({
            "bool": {
                "should": concept_units,
                "minimum_should_match": w_msm
            }
        }));
    }

    let mut should: Vec<Value> = Vec::new();
    if query.chars().count() >= 3 {
        should.push(json!({ "match_phrase": { "body": { "query": query, "boost": 5.0 } } }));
    }
    let mut bool_clause = json!({
        "must": must_clauses,
        "should": should,
        "must_not": [{ "prefix": { "ax_format": "bak-" } }]
    });
    if let Some(map) = bool_clause.as_object_mut() {
        if code_only {
            map.insert(
                "filter".to_string(),
                json!([fts_terms_disjunction("ax_format", CODE_FORMATS)]),
            );
        } else if docs_only {
            map.insert(
                "filter".to_string(),
                json!([fts_terms_disjunction("ax_format", DOC_FORMATS)]),
            );
        }
    }

    let dsl_query = if mode == "hybrid" {
        json!({
            "hybrid": {
                "queries": [
                    { "query": { "bool": bool_clause }, "weight": 1.0 },
                    {
                        "query": {
                            "semantic": {
                                "field": "body",
                                "query": query,
                                "k": fetch_size,
                                "filter": build_scope_filter_clause(scope)
                            }
                        },
                        "weight": 0.4
                    }
                ]
            }
        })
    } else {
        json!({ "bool": bool_clause })
    };

    let source_fields = if mode == "hybrid" {
        FULL_SEARCH_SOURCE_FIELDS
    } else {
        SLIM_SEARCH_SOURCE_FIELDS
    };
    let mut body = json!({
        "query": dsl_query,
        "size": fetch_size,
        "_source": source_fields
    });
    if mode != "hybrid" {
        if let Some(map) = body.as_object_mut() {
            map.insert("fields".to_string(), json!(["_passage"]));
        }
    }
    body
}

fn build_cjk_recall_clause(
    info: &QueryAnalysis,
    text_fields: &[&str],
    require_anchors: bool,
    has_hard_anchors: bool,
) -> Option<Value> {
    let mut concept_units: Vec<Value> = Vec::new();
    if !info.cjk_concept_groups.is_empty() {
        for cg in info.cjk_concept_groups.iter().take(8) {
            concept_units.push(concept_group_fts_unit(cg, text_fields, require_anchors));
        }
    } else if !info.cjk_words.is_empty() {
        for w in info.cjk_words.iter().take(8) {
            let vars = cjk_variants(w);
            concept_units.push(concept_group_fts_unit(&vars, text_fields, require_anchors));
        }
    } else if !info.bigram_groups.is_empty() {
        for bg in info.bigram_groups.iter().take(8) {
            concept_units.push(concept_group_fts_unit(bg, text_fields, require_anchors));
        }
    }
    if concept_units.is_empty() {
        return None;
    }

    let n = concept_units.len();
    let w_msm = if n <= 1 {
        1
    } else if require_anchors {
        if has_hard_anchors {
            n.div_ceil(2).max(1)
        } else if n <= 3 {
            n
        } else {
            ((n * 3).div_ceil(4)).max(2)
        }
    } else {
        n.div_ceil(2).max(1)
    };

    if n == 1 {
        Some(concept_units.pop().unwrap_or_else(|| json!({})))
    } else {
        Some(json!({
            "bool": {
                "should": concept_units,
                "minimum_should_match": w_msm
            }
        }))
    }
}

fn build_sidecar_wildcard_body(
    query: &str,
    info: &QueryAnalysis,
    limit: usize,
    scope: &str,
) -> Option<Value> {
    let fetch_size = limit.saturating_mul(4).clamp(16, 64);
    let raw_ws: Vec<&str> = query
        .split_whitespace()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(4)
        .collect();
    let tokens: Vec<&str> = if !raw_ws.is_empty() {
        raw_ws
    } else if !info.unicode_terms.is_empty() {
        info.unicode_terms
            .iter()
            .take(4)
            .map(String::as_str)
            .collect()
    } else {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return None;
        }
        vec![trimmed]
    };

    let mut must_clauses: Vec<Value> = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let mut variants = if contains_cjk(tok) {
            cjk_variants(tok)
        } else {
            vec![tok.to_string()]
        };
        variants.truncate(2);
        let mut should: Vec<Value> = Vec::with_capacity(variants.len() * 3);
        for v in variants {
            let esc = escape_es_wildcard(&v);
            if esc.is_empty() {
                continue;
            }
            let pat = format!("*{esc}*");
            should.push(json!({
                "wildcard": { "title": { "value": pat, "case_insensitive": true, "boost": 3.5 } }
            }));
            should.push(json!({
                "wildcard": { "ax_path": { "value": pat, "case_insensitive": true, "boost": 3.0 } }
            }));
        }
        if !should.is_empty() {
            must_clauses.push(json!({
                "bool": {
                    "should": should,
                    "minimum_should_match": 1
                }
            }));
        }
    }
    if must_clauses.is_empty() {
        return None;
    }

    let mut bool_obj = json!({
        "must": must_clauses,
        "must_not": [{ "prefix": { "ax_format": "bak-" } }]
    });
    if scope == "docs" {
        if let Some(map) = bool_obj.as_object_mut() {
            map.insert(
                "filter".to_string(),
                json!([fts_terms_disjunction("ax_format", DOC_FORMATS)]),
            );
        }
    }
    Some(json!({
        "query": { "bool": bool_obj },
        "size": fetch_size,
        "_source": FULL_SEARCH_SOURCE_FIELDS
    }))
}

fn build_wildcard_fallback_body(
    query: &str,
    info: &QueryAnalysis,
    limit: usize,
    scope: &str,
) -> Value {
    let fetch_size = limit.saturating_mul(4).clamp(16, 64);
    let mut must_clauses: Vec<Value> = Vec::new();
    let raw_ws: Vec<&str> = query
        .split_whitespace()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(3)
        .collect();
    let tokens: Vec<&str> = if !raw_ws.is_empty() {
        raw_ws
    } else if !info.unicode_terms.is_empty() {
        info.unicode_terms
            .iter()
            .take(3)
            .map(String::as_str)
            .collect()
    } else {
        vec![query.trim()]
    };
    for tok in tokens {
        let esc = escape_es_wildcard(tok);
        if esc.is_empty() {
            continue;
        }
        must_clauses.push(json!({
            "bool": {
                "should": [
                    { "wildcard": { "title": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 3.5 } } },
                    { "wildcard": { "ax_path": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 3.0 } } }
                ],
                "minimum_should_match": 1
            }
        }));
    }
    let mut bool_obj = json!({
        "must": must_clauses,
        "must_not": [{ "prefix": { "ax_format": "bak-" } }]
    });
    if let Some(map) = bool_obj.as_object_mut() {
        match scope {
            "code" => {
                map.insert(
                    "filter".to_string(),
                    json!([fts_terms_disjunction("ax_format", CODE_FORMATS)]),
                );
            }
            "docs" => {
                map.insert(
                    "filter".to_string(),
                    json!([fts_terms_disjunction("ax_format", DOC_FORMATS)]),
                );
            }
            _ => {}
        }
    }
    json!({
        "query": { "bool": bool_obj },
        "size": fetch_size,
        "_source": FULL_SEARCH_SOURCE_FIELDS
    })
}

pub(crate) fn build_search_body(
    query: &str,
    info: &QueryAnalysis,
    limit: usize,
    mode: &str,
    scope: &str,
    require_anchors: bool,
    fuzzy_terms: bool,
) -> Value {
    let fetch_size = limit.saturating_mul(4).clamp(16, 64);
    let bool_clause = if scope == "code" {
        let code_fields = &[
            "defs^4",
            "symbols.name^3",
            "code^3.5",
            "impl^1.8",
            "body",
            "text",
        ];
        let mut must_clauses: Vec<Value> = Vec::new();
        let mut code_should: Vec<Value> = Vec::new();
        if query.chars().count() >= 3 && query.chars().any(char::is_whitespace) {
            code_should
                .push(json!({ "match_phrase": { "defs": { "query": query, "boost": 4.0 } } }));
            code_should
                .push(json!({ "match_phrase": { "code": { "query": query, "boost": 4.5 } } }));
        }
        if !query.chars().any(char::is_whitespace) {
            code_should.push(json!({
                "term": { "name": { "value": query, "case_insensitive": true, "boost": 8.0 } }
            }));
        }

        let mut all_anchors: Vec<Value> = Vec::new();
        let mut hard_anchors: Vec<Value> = Vec::new();
        let mut structural_anchors: Vec<Value> = Vec::new();
        for w in info.unicode_terms.iter().take(10) {
            let syns = info
                .unicode_synonyms
                .iter()
                .find(|(k, _)| k == w)
                .map(|(_, v)| v.as_slice());
            let unit = unicode_anchor_unit(w, syns, code_fields, fuzzy_terms, false);
            if is_structural_identifier_anchor(w) {
                structural_anchors.push(unit.clone());
            }
            if is_hard_unicode_anchor(w) {
                hard_anchors.push(unit.clone());
            }
            all_anchors.push(unit);
        }
        for cg in info.clause_groups.iter().take(4) {
            let unit = clause_anchor_unit(cg, false);
            structural_anchors.push(unit.clone());
            hard_anchors.push(unit.clone());
            all_anchors.push(unit);
        }

        if !all_anchors.is_empty() {
            let total_a = all_anchors.len();
            let msm = if require_anchors {
                if total_a <= 2 {
                    total_a
                } else {
                    ((total_a * 3).div_ceil(4)).max(2)
                }
            } else {
                ((total_a * 2) / 3).max(1)
            };
            must_clauses
                .push(json!({ "bool": { "should": all_anchors, "minimum_should_match": msm } }));
            // Irreplaceable structural identifier / statutory clause guard ([Q3] + D4):
            // never let prose words like `"Rust"` or `"def"` satisfy quorum while dropping a
            // structural identifier (`no_such_method_x9182`, `sync_target`, `Foo::bar`).
            if !structural_anchors.is_empty()
                && (!require_anchors || structural_anchors.len() < total_a)
            {
                let s_len = structural_anchors.len();
                let s_msm = if require_anchors || s_len <= 2 {
                    s_len
                } else {
                    ((s_len * 2).div_ceil(3)).max(2)
                };
                must_clauses.push(
                    json!({ "bool": { "should": structural_anchors, "minimum_should_match": s_msm } }),
                );
            } else if !require_anchors && !hard_anchors.is_empty() && hard_anchors.len() < total_a {
                let hard_msm = ((hard_anchors.len() * 2) / 3).max(1);
                must_clauses.push(
                    json!({ "bool": { "should": hard_anchors, "minimum_should_match": hard_msm } }),
                );
            }
        }

        if let Some(cjk_clause) = build_cjk_recall_clause(
            info,
            code_fields,
            require_anchors,
            !info.unicode_terms.is_empty(),
        ) {
            must_clauses.push(cjk_clause);
        }

        if must_clauses.is_empty() {
            must_clauses.push(
                json!({ "multi_match": { "query": query, "fields": code_fields, "operator": "and", "lenient": true } }),
            );
        }
        json!({
            "must": must_clauses,
            "should": code_should,
            "filter": [fts_terms_disjunction("ax_format", CODE_FORMATS)],
            "must_not": [{ "prefix": { "ax_format": "bak-" } }]
        })
    } else {
        let docs_only = scope == "docs";
        let text_fields: &[&str] = if docs_only {
            &["title^3.5", "body^2"]
        } else {
            &[
                "title^3.5",
                "body^2",
                "text^1.5",
                "defs^3",
                "code^2.5",
                "impl^1.2",
                "symbols.name^2",
            ]
        };
        let mut must_clauses: Vec<Value> = Vec::new();
        let mut should: Vec<Value> = Vec::new();
        if query.chars().count() >= 3 {
            should.push(json!({ "match_phrase": { "body": { "query": query, "boost": 5.0 } } }));
        }

        let mut anchor_clauses: Vec<Value> = Vec::new();
        let mut hard_anchors: Vec<Value> = Vec::new();
        let mut structural_anchors: Vec<Value> = Vec::new();
        for w in info.unicode_terms.iter().take(8) {
            let syns = info
                .unicode_synonyms
                .iter()
                .find(|(k, _)| k == w)
                .map(|(_, v)| v.as_slice());
            let unit = unicode_anchor_unit(w, syns, text_fields, fuzzy_terms, docs_only);
            if is_structural_identifier_anchor(w) {
                structural_anchors.push(unit.clone());
            }
            if is_hard_unicode_anchor(w) {
                hard_anchors.push(unit.clone());
            }
            anchor_clauses.push(unit);
        }
        for cg in info.clause_groups.iter().take(4) {
            let unit = clause_anchor_unit(cg, docs_only);
            structural_anchors.push(unit.clone());
            hard_anchors.push(unit.clone());
            anchor_clauses.push(unit);
        }

        let has_hard_anchors = !hard_anchors.is_empty();
        if !anchor_clauses.is_empty() {
            let total_a = anchor_clauses.len();
            if require_anchors {
                let a_msm = if total_a <= 2 {
                    total_a
                } else {
                    ((total_a * 3).div_ceil(4)).max(2)
                };
                must_clauses.push(json!({
                    "bool": { "should": anchor_clauses, "minimum_should_match": a_msm }
                }));
                if !structural_anchors.is_empty()
                    && structural_anchors.len() < total_a
                    && total_a > 2
                {
                    let s_len = structural_anchors.len();
                    let s_msm = if s_len <= 2 {
                        s_len
                    } else {
                        ((s_len * 2).div_ceil(3)).max(2)
                    };
                    must_clauses.push(json!({
                        "bool": { "should": structural_anchors, "minimum_should_match": s_msm }
                    }));
                }
            } else if !structural_anchors.is_empty() {
                // Irreplaceable structural identifier / statutory clause guard ([Q3] + D4):
                // structural identifiers (`_`, `::`, digits, inner camelCase, `len >= 12`) and
                // statutory clauses (`第18条`) MUST remain mandatory on relaxation so plain
                // prose tokens like `"Rust"` can never satisfy quorum alone!
                let s_len = structural_anchors.len();
                let s_msm = if s_len <= 2 {
                    s_len
                } else {
                    ((s_len * 2).div_ceil(3)).max(2)
                };
                must_clauses.push(json!({
                    "bool": { "should": structural_anchors, "minimum_should_match": s_msm }
                }));
            } else if has_hard_anchors {
                let hard_msm = ((hard_anchors.len() * 2) / 3).max(1);
                must_clauses.push(json!({
                    "bool": { "should": hard_anchors, "minimum_should_match": hard_msm }
                }));
            } else {
                let soft_msm = ((total_a * 2) / 3).max(1);
                must_clauses.push(json!({
                    "bool": { "should": anchor_clauses, "minimum_should_match": soft_msm }
                }));
            }
        }

        if let Some(cjk_clause) =
            build_cjk_recall_clause(info, text_fields, require_anchors, has_hard_anchors)
        {
            must_clauses.push(cjk_clause);
        }

        if must_clauses.is_empty() {
            must_clauses.push(json!({
                "multi_match": { "query": query, "fields": text_fields, "operator": "and", "lenient": true }
            }));
        }

        // Bounded multi-bigram key-phrase boosts (`len >= 3` only; 2-char bigrams are already
        // single tokens in `xerj_cjk`, and title/path boosts are scored in `<20 µs` in Rust).
        let mut key_phrases: Vec<String> = Vec::new();
        for w in info
            .cjk_words
            .iter()
            .chain(info.synonym_terms.iter())
            .chain(info.raw_chunks.iter())
        {
            for v in cjk_variants(w) {
                let len = v.chars().count();
                if (3..=24).contains(&len) {
                    push_unique(&mut key_phrases, v);
                }
            }
        }
        for sw in &info.synonym_terms {
            if !contains_cjk(sw) && (2..=32).contains(&sw.chars().count()) {
                push_unique(&mut key_phrases, sw.clone());
            }
        }
        for kp in key_phrases.iter().take(3) {
            should.push(json!({ "match_phrase": { "body": { "query": kp, "boost": 4.0 } } }));
        }

        let mut obj = json!({
            "must": must_clauses,
            "should": should,
            "must_not": [{ "prefix": { "ax_format": "bak-" } }]
        });
        if docs_only {
            if let Some(map) = obj.as_object_mut() {
                map.insert(
                    "filter".to_string(),
                    json!([fts_terms_disjunction("ax_format", DOC_FORMATS)]),
                );
            }
        }
        obj
    };

    let dsl_query = if mode == "hybrid" {
        // XERJ requires `hybrid` to sit at the top-level query (wrapping `hybrid` inside
        // an outer `bool { must: hybrid, filter }` silently drops hits and ignores `post_filter`).
        // Push the exact same scope and `bak-` constraints down into EVERY sub-query leg.
        json!({
            "hybrid": {
                "queries": [
                    { "query": { "bool": bool_clause }, "weight": 1.0 },
                    {
                        "query": {
                            "semantic": {
                                "field": "body",
                                "query": query,
                                "k": fetch_size,
                                "filter": build_scope_filter_clause(scope)
                            }
                        },
                        "weight": 0.4
                    }
                ]
            }
        })
    } else {
        json!({ "bool": bool_clause })
    };

    let source_fields = if mode == "hybrid" {
        FULL_SEARCH_SOURCE_FIELDS
    } else {
        SLIM_SEARCH_SOURCE_FIELDS
    };
    let mut body = json!({
        "query": dsl_query,
        "size": fetch_size,
        "_source": source_fields
    });
    // XERJ rejects `fields: ["_passage"]` on `hybrid` fusion queries (HTTP 400); request
    // `_passage` only on non-hybrid searches and extract spans from `_source` for hybrid.
    if mode != "hybrid" {
        if let Some(map) = body.as_object_mut() {
            map.insert("fields".to_string(), json!(["_passage"]));
        }
    }
    body
}

fn build_scope_filter_clause(scope: &str) -> Value {
    let must_not = json!([{ "prefix": { "ax_format": "bak-" } }]);
    match scope {
        "code" => json!({
            "bool": {
                "filter": [fts_terms_disjunction("ax_format", CODE_FORMATS)],
                "must_not": must_not
            }
        }),
        "docs" => json!({
            "bool": {
                "filter": [fts_terms_disjunction("ax_format", DOC_FORMATS)],
                "must_not": must_not
            }
        }),
        _ => json!({
            "bool": {
                "must_not": must_not
            }
        }),
    }
}

pub(crate) fn resolve_prefixes<'a>(
    cfg: &'a KbConfig,
    target: Option<&str>,
    group: Option<&str>,
    include_non_default: bool,
) -> Result<Vec<&'a SourceConfig>, String> {
    if let Some(t) = target.map(str::trim).filter(|s| !s.is_empty()) {
        let found = cfg.sources.iter().find(|s| s.key == t).ok_or_else(|| {
            let keys: Vec<&str> = cfg.sources.iter().map(|s| s.key.as_str()).collect();
            format!("Unknown target '{t}'. Available: {}", keys.join(", "))
        })?;
        return Ok(vec![found]);
    }
    if let Some(g) = group
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
    {
        let matched: Vec<&SourceConfig> = cfg.sources.iter().filter(|s| s.group == g).collect();
        if matched.is_empty() {
            let gkeys: Vec<&str> = cfg.groups.iter().map(|gd| gd.key.as_str()).collect();
            return Err(format!(
                "Unknown or empty group '{g}'. Available: {}",
                gkeys.join(", ")
            ));
        }
        return Ok(matched);
    }
    Ok(cfg
        .sources
        .iter()
        .filter(|s| include_non_default || s.default_included)
        .collect())
}

const XERJ_URI_FALLBACK_BYTES: usize = 240;
const XERJ_URI_MIN_CHUNK_BYTES: usize = 12;

fn hex_upper(nibble: u8) -> char {
    match nibble & 0x0f {
        n @ 0..=9 => char::from(b'0' + n),
        n => char::from(b'A' + (n - 10)),
    }
}

/// Percent-encode a URI path/query component per RFC 3986 (leaving only
/// unreserved `A-Z a-z 0-9 - . _ ~` unencoded, using uppercase hex).
pub(crate) fn percent_encode_rfc3986(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(hex_upper(b >> 4));
            out.push(hex_upper(b & 0x0f));
        }
    }
    out
}

fn is_valid_xerj_index(index: &str) -> bool {
    !index.is_empty()
        && !index.starts_with('_')
        && !index.contains("..")
        && !index.chars().any(|c| {
            matches!(c, '/' | '\\' | '*' | '?' | '#' | ':') || c.is_whitespace() || c.is_control()
        })
}

fn is_valid_xerj_doc_id(doc_id: &str) -> bool {
    !doc_id.is_empty() && !doc_id.chars().any(char::is_control)
}

fn is_valid_xerj_field(field: &str) -> bool {
    !field.is_empty()
        && !field.contains("..")
        && !field.chars().any(|c| {
            matches!(c, '/' | '\\' | '*' | '?' | '#' | ':' | '&' | '=')
                || c.is_whitespace()
                || c.is_control()
        })
}

/// Snap `max_bytes` down to a valid UTF-8 character boundary in `s` (MSRV 1.88 compatible).
fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn strip_edge_ellipsis(mut s: &str) -> &str {
    loop {
        let next = s
            .trim()
            .trim_start_matches("...")
            .trim_start_matches('…')
            .trim_end_matches("...")
            .trim_end_matches('…')
            .trim();
        if next.len() == s.len() {
            return next;
        }
        s = next;
    }
}

/// Locate a multi-token `needle` inside `full_text` where each whitespace gap in
/// `needle` matches one or more whitespace characters in `full_text`, returning exact
/// UTF-8 byte offsets `(byte_start, byte_end)` on guaranteed char boundaries.
fn find_span_ws_flexible(full_text: &str, needle: &str) -> Option<(usize, usize)> {
    let tokens: Vec<&str> = needle.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    let first = *tokens.first()?;
    let tail = tokens.get(1..).unwrap_or(&[]);
    let mut search_from = 0usize;
    while let Some(haystack) = full_text.get(search_from..) {
        let Some(rel_start) = haystack.find(first) else {
            break;
        };
        let start = search_from + rel_start;
        let mut cursor = start + first.len();
        let mut matched_all = true;
        for &tok in tail {
            let Some(rest) = full_text.get(cursor..) else {
                matched_all = false;
                break;
            };
            let ws_bytes: usize = rest
                .chars()
                .take_while(|c| c.is_whitespace())
                .map(char::len_utf8)
                .sum();
            if ws_bytes == 0 {
                matched_all = false;
                break;
            }
            let after_ws = cursor + ws_bytes;
            if full_text
                .get(after_ws..)
                .is_some_and(|s| s.starts_with(tok))
            {
                cursor = after_ws + tok.len();
            } else {
                matched_all = false;
                break;
            }
        }
        if matched_all {
            return Some((start, cursor));
        }
        let step = full_text
            .get(start..)
            .and_then(|s| s.chars().next())
            .map_or(1, char::len_utf8);
        search_from = start + step;
    }
    None
}

fn locate_utf8_byte_span(full_text: &str, excerpt: &str) -> Option<(usize, usize)> {
    if full_text.is_empty() {
        return None;
    }
    if !excerpt.is_empty() {
        if let Some(start) = full_text.find(excerpt) {
            return Some((start, start + excerpt.len()));
        }
    }
    let trimmed = excerpt.trim();
    if !trimmed.is_empty() && trimmed != excerpt {
        if let Some(start) = full_text.find(trimmed) {
            return Some((start, start + trimmed.len()));
        }
    }
    let stripped = strip_edge_ellipsis(trimmed);
    if !stripped.is_empty() {
        if stripped != trimmed {
            if let Some(start) = full_text.find(stripped) {
                return Some((start, start + stripped.len()));
            }
        }
        if let Some(span) = find_span_ws_flexible(full_text, stripped) {
            return Some(span);
        }
    }

    // Ellipsis-joined or multi-line non-contiguous excerpts: pick the longest contiguous
    // matching chunk (>= 12 UTF-8 bytes), breaking ties in favor of earlier chunks.
    let mut best_span: Option<(usize, usize)> = None;
    let mut best_len = 0usize;
    for line in trimmed.split(['\n', '\r']) {
        for piece in line.split("...").flat_map(|seg| seg.split('…')) {
            let chunk = piece.trim();
            if chunk.len() < XERJ_URI_MIN_CHUNK_BYTES {
                continue;
            }
            let matched = full_text
                .find(chunk)
                .map(|s| (s, s + chunk.len()))
                .or_else(|| find_span_ws_flexible(full_text, chunk));
            if let Some((s, e)) = matched {
                let span_len = e.saturating_sub(s);
                if span_len >= XERJ_URI_MIN_CHUNK_BYTES && span_len > best_len {
                    best_len = span_len;
                    best_span = Some((s, e));
                }
            }
        }
    }
    if best_span.is_some() {
        return best_span;
    }

    // Deterministic bounded prefix fallback snapped to a valid UTF-8 char boundary so
    // downstream `claimcite` `verify_xerj_span` always verifies the span byte-for-byte.
    let end = floor_char_boundary(full_text, full_text.len().min(XERJ_URI_FALLBACK_BYTES));
    (end > 0).then_some((0, end))
}

fn format_xerj_uri(
    index: &str,
    doc_id: &str,
    field: Option<&str>,
    byte_start: usize,
    byte_end: Option<usize>,
) -> Option<String> {
    if !is_valid_xerj_index(index) || !is_valid_xerj_doc_id(doc_id) {
        return None;
    }
    if let Some(end) = byte_end {
        if end < byte_start {
            return None;
        }
    }
    let field_suffix = match field {
        Some(f) if !f.is_empty() => {
            if !is_valid_xerj_field(f) {
                return None;
            }
            format!("&f={}", percent_encode_rfc3986(f))
        }
        _ => String::new(),
    };
    let enc_index = percent_encode_rfc3986(index);
    let enc_doc_id = percent_encode_rfc3986(doc_id);
    Some(match byte_end {
        Some(end) => format!("xerj://{enc_index}/{enc_doc_id}#b={byte_start}-{end}{field_suffix}"),
        None => format!("xerj://{enc_index}/{enc_doc_id}#b={byte_start}{field_suffix}"),
    })
}

/// Build a canonical, host-free `xerj://` evidence URI aligned byte-for-byte with
/// `claimcite`:
/// `xerj://<percent_encoded_index>/<percent_encoded_doc_id>#b=<byte_start>-<byte_end>&f=<field>`
pub(crate) fn build_xerj_evidence_uri(
    index: &str,
    doc_id: &str,
    field: &str,
    full_text: &str,
    excerpt: &str,
) -> Option<String> {
    if !is_valid_xerj_index(index) || !is_valid_xerj_doc_id(doc_id) {
        return None;
    }
    let opt_field = if field.is_empty() {
        None
    } else {
        if !is_valid_xerj_field(field) {
            return None;
        }
        Some(field)
    };
    let (byte_start, byte_end) = locate_utf8_byte_span(full_text, excerpt)?;
    format_xerj_uri(index, doc_id, opt_field, byte_start, Some(byte_end))
}

fn resolve_source_text<'a>(
    src: &'a Value,
    preferred_field: Option<&'a str>,
) -> Option<(&'a str, &'a str)> {
    if let Some(pf) = preferred_field {
        if let Some(s) = src
            .get(pf)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Some((pf, s));
        }
    }
    for cand in ["body", "text", "content", "code", "impl"] {
        if let Some(s) = src
            .get(cand)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Some((cand, s));
        }
    }
    if let Some(s) = src
        .get("title")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Some(("title", s));
    }
    None
}

fn clean_snippet(raw: &str, max_chars: usize) -> String {
    let mut compact = String::with_capacity(raw.len().min(max_chars + 16));
    let mut prev_ws = true;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                compact.push(' ');
                prev_ws = true;
            }
        } else {
            compact.push(ch);
            prev_ws = false;
        }
    }
    let trimmed = compact.trim();
    let count = trimmed.chars().count();
    if count <= max_chars {
        return trimmed.to_string();
    }
    let cut: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{cut}…")
}

fn is_metadata_only_passage_field(field: &str) -> bool {
    matches!(
        field,
        "ax_format" | "kind" | "language" | "ax_locator" | "ax_path" | "path"
    )
}

fn normalize_hits(
    raw_resp: &Value,
    cfg: &KbConfig,
    allowed_sources: &[&SourceConfig],
    max_chars: usize,
) -> Vec<SearchHit> {
    let Some(arr) = raw_resp.pointer("/hits/hits").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let idx_name = item
            .get("_index")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let doc_id = item
            .get("_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let src = item.get("_source").unwrap_or(&Value::Null);
        let mut fallback_title = match src.get("title") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            _ => String::new(),
        };
        if fallback_title.trim().is_empty() {
            if let Some(sym_name) = src.get("name").and_then(Value::as_str) {
                fallback_title = sym_name.to_string();
            }
        }
        let passage_val = item.pointer("/fields/_passage/0").filter(|v| {
            !v.get("field")
                .and_then(Value::as_str)
                .is_some_and(is_metadata_only_passage_field)
        });
        let passage_field = passage_val
            .and_then(|v| v.get("field"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let passage_start = passage_val
            .and_then(|v| v.get("start_offset"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
        let passage_end = passage_val
            .and_then(|v| v.get("end_offset"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
        let passage_text = passage_val
            .and_then(|v| v.as_str().or_else(|| v.get("text").and_then(Value::as_str)))
            .filter(|s| !s.is_empty());

        let source_text = resolve_source_text(src, passage_field);
        let raw_excerpt = passage_text
            .or_else(|| source_text.map(|(_, s)| s))
            .unwrap_or(&fallback_title);
        let snippet = clean_snippet(raw_excerpt, max_chars);

        let slim_passage_cite = match (passage_field, passage_start, passage_end, passage_text) {
            (Some(pf), Some(so), Some(eo), Some(pt))
                if src.get(pf).is_none() && so < eo && eo.saturating_sub(so) == pt.len() =>
            {
                format_xerj_uri(&idx_name, &doc_id, Some(pf), so, Some(eo))
            }
            _ => None,
        };

        let cite = if slim_passage_cite.is_some() {
            slim_passage_cite
        } else if let Some((resolved_field, full_text)) = source_text {
            // Prefer XERJ's verified `_passage` byte offsets when they match `full_text`
            // verbatim on the same field (this also disambiguates duplicate substrings).
            let verified_passage_span = match (passage_start, passage_end, passage_text) {
                (Some(so), Some(eo), Some(pt))
                    if passage_field.is_none_or(|pf| pf == resolved_field)
                        && so < eo
                        && full_text.get(so..eo) == Some(pt) =>
                {
                    Some((so, eo))
                }
                _ => None,
            };
            if let Some((so, eo)) = verified_passage_span {
                format_xerj_uri(&idx_name, &doc_id, Some(resolved_field), so, Some(eo))
            } else {
                let excerpt_for_uri = if passage_text.is_some() {
                    raw_excerpt
                } else {
                    snippet.as_str()
                };
                build_xerj_evidence_uri(
                    &idx_name,
                    &doc_id,
                    resolved_field,
                    full_text,
                    excerpt_for_uri,
                )
            }
        } else {
            // Fallback when `_source` text fields were not returned but XERJ `_passage`
            // supplied byte offsets matching the returned UTF-8 passage slice length.
            match (passage_start, passage_end, passage_text) {
                (Some(so), Some(eo), Some(pt)) if so < eo && eo.saturating_sub(so) == pt.len() => {
                    format_xerj_uri(&idx_name, &doc_id, passage_field, so, Some(eo))
                }
                (Some(so), None, Some(_)) => {
                    format_xerj_uri(&idx_name, &doc_id, passage_field, so, None)
                }
                _ => None,
            }
        };

        let start = src
            .get("start_line")
            .or_else(|| src.get("line"))
            .and_then(Value::as_u64);
        let end = src.get("end_line").and_then(Value::as_u64).or(start);
        let lines = match (start, end) {
            (Some(s), Some(e)) if s > 0 && e > 0 && s != e => format!("{s}-{e}"),
            (Some(s), _) if s > 0 => s.to_string(),
            _ => String::new(),
        };

        let rel_path = src
            .get("ax_path")
            .or_else(|| src.get("path"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fmt = src
            .get("ax_format")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut title_str = fallback_title.trim().to_string();
        if fmt == "pdf" && (title_str.is_empty() || title_str.chars().all(|c| c.is_ascii_digit())) {
            if let Some(fname) = std::path::Path::new(&rel_path)
                .file_name()
                .and_then(|s| s.to_str())
            {
                title_str = fname.to_string();
            }
        }

        let page = src.get("page").and_then(Value::as_u64).filter(|&p| p > 0);
        let pdf_pages_total = src
            .get("pdf_pages_total")
            .and_then(Value::as_u64)
            .filter(|&p| p > 0);

        // P0-1 Fail-Closed scope guard: drop any hit from an unconfigured index or a source
        // outside the resolved `allowed_sources` (e.g. overlapping shorter prefix `{prefix}-*`
        // matching a longer peer prefix) so out-of-scope hits never surface or reach context_lines.
        let Some(owner) = cfg.match_index_owner(&idx_name) else {
            continue;
        };
        if !allowed_sources.iter().any(|s| s.key == owner.key) {
            continue;
        }
        // P0-2 firewall guard: never leak excluded secret files or traversal paths via snippets.
        if cfg.is_hit_path_blocked(Some(owner), &rel_path) {
            continue;
        }
        let abs_path = if rel_path.is_empty() {
            owner.path.display().to_string()
        } else {
            owner.path.join(&rel_path).display().to_string()
        };
        let target_key = owner.key.clone();
        let target_name = owner.name.clone();
        let group = owner.group.clone();

        let score =
            (item.get("_score").and_then(Value::as_f64).unwrap_or(0.0) * 1000.0).round() / 1000.0;

        out.push(SearchHit {
            index: idx_name,
            doc_id,
            cite,
            target_key,
            target_name,
            group,
            format: fmt,
            rel_path,
            abs_path,
            title: title_str,
            lines,
            page,
            pdf_pages_total,
            score,
            snippet,
            context: None,
        });
    }
    out
}

const MAX_ZERO_HITS_REASON_CHARS: usize = 64;
const MAX_ZERO_HITS_DETAIL_CHARS: usize = 360;
const MAX_SUGGESTED_PREFIXES: usize = 5;

const SECRET_KV_KEYS: &[&str] = &[
    "api_key",
    "apikey",
    "secret",
    "secret_key",
    "access_key",
    "private_key",
    "password",
    "passwd",
    "pwd",
    "token",
    "auth_token",
    "access_token",
    "refresh_token",
    "client_secret",
    "session_key",
    "cookie",
    "authorization",
    "x-api-key",
    "database_url",
];

const NON_INDEX_FOLLOW_WORDS: &[&str] = &[
    "a", "an", "the", "this", "that", "these", "those", "any", "each", "your", "our", "no", "none",
    "every", "all", "some", "one", "index", "indices", "prefix", "prefixes",
];

const BENIGN_HYPHEN_WORDS: &[&str] = &[
    "read-only",
    "full-text",
    "case-insensitive",
    "case-sensitive",
    "zero-hit",
    "zero-hits",
    "non-empty",
    "non-zero",
    "in-memory",
    "multi-word",
    "built-in",
    "meaning-based",
    "single-node",
    "real-time",
];

fn normalize_single_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(512));
    let mut prev_ws = true;
    for ch in raw.chars() {
        if ch.is_whitespace() || ch.is_control() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out.trim().to_string()
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let cut: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    format!("{cut}…")
}

fn trim_token_wrappers(tok: &str) -> &str {
    tok.trim_matches(|c: char| {
        matches!(
            c,
            '[' | ']' | '`' | '"' | '\'' | '(' | ')' | ',' | '.' | ';' | ':' | '—' | '–'
        ) || c.is_whitespace()
    })
}

fn is_known_zero_hits_code(s: &str) -> bool {
    matches!(
        s,
        "no_index"
            | "no_match"
            | "empty_index"
            | "unknown_field"
            | "unknown_value"
            | "zero_hits"
            | "filter_mismatch"
    )
}

fn strip_prefix_ci<'a>(s: &'a str, prefix_lower: &str) -> Option<&'a str> {
    if s.len() < prefix_lower.len() || !s.is_char_boundary(prefix_lower.len()) {
        return None;
    }
    let (head, tail) = s.split_at(prefix_lower.len());
    head.eq_ignore_ascii_case(prefix_lower).then_some(tail)
}

fn find_ascii_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return None;
    }
    let hay_bytes = haystack.as_bytes();
    let needle_bytes = needle_lower.as_bytes();
    let limit = hay_bytes.len() - needle_bytes.len();
    for start in 0..=limit {
        if haystack.is_char_boundary(start)
            && hay_bytes
                .get(start..start + needle_bytes.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(needle_bytes))
        {
            return Some(start);
        }
    }
    None
}

fn is_secret_kv_key(raw_key: &str) -> bool {
    let key = raw_key
        .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .to_ascii_lowercase();
    if key.is_empty() {
        return false;
    }
    SECRET_KV_KEYS.iter().any(|&k| {
        key == k
            || key
                .strip_suffix(k)
                .is_some_and(|prefix| prefix.ends_with('_'))
    })
}

fn token_looks_like_secret(raw_tok: &str) -> bool {
    let tok = trim_token_wrappers(raw_tok);
    if tok.is_empty() {
        return false;
    }
    let lower = tok.to_ascii_lowercase();

    // Known credential/API token prefixes.
    let known_prefix = (lower.starts_with("sk-") && tok.len() >= 12)
        || lower.starts_with("sk_live_")
        || lower.starts_with("sk_test_")
        || lower.starts_with("pk_live_")
        || lower.starts_with("pk_test_")
        || lower.starts_with("rk_live_")
        || lower.starts_with("rk_test_")
        || lower.starts_with("ghp_")
        || lower.starts_with("gho_")
        || lower.starts_with("ghu_")
        || lower.starts_with("ghs_")
        || lower.starts_with("ghr_")
        || lower.starts_with("github_pat_")
        || lower.starts_with("xoxb-")
        || lower.starts_with("xoxp-")
        || lower.starts_with("xoxa-")
        || lower.starts_with("xoxr-")
        || lower.starts_with("xoxs-")
        || lower.starts_with("glpat-")
        || lower.starts_with("sq0csp-")
        || lower.starts_with("sq0atp-")
        || (lower.starts_with("hf_") && tok.len() >= 12)
        || (lower.starts_with("npm_") && tok.len() >= 12)
        || (tok.starts_with("AIza") && tok.len() >= 20)
        || ((tok.starts_with("AKIA") || tok.starts_with("ASIA"))
            && tok.len() == 20
            && tok
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
        || (tok.starts_with("eyJ") && tok.contains(".eyJ"));
    if known_prefix {
        return true;
    }

    // Inline key=value or key:value credential assignments.
    if let Some((k, v)) = tok.split_once('=') {
        if is_secret_kv_key(k) && !trim_token_wrappers(v).is_empty() {
            return true;
        }
    }
    if let Some((k, v)) = tok.split_once(':') {
        if is_secret_kv_key(k) && !trim_token_wrappers(v).is_empty() {
            return true;
        }
    }

    // URL with embedded credentials (scheme://user:pass@host).
    if let Some((_, after_scheme)) = tok.split_once("://") {
        let authority = after_scheme.split('/').next().unwrap_or("");
        if authority.contains('@') {
            return true;
        }
    }

    // Match against kbwall's immutable built-in secret filename/path globs.
    let norm = tok.replace('\\', "/");
    let file_name = norm.rsplit('/').next().unwrap_or(&norm);
    BUILTIN_SECRET_EXCLUDES
        .iter()
        .any(|pat| path_matches_glob(&norm, file_name, pat))
}

fn contains_secret_like_pattern(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("-----begin ")
        || lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("127.0.0.1")
        || lower.contains("localhost:")
    {
        return true;
    }

    let words: Vec<&str> = text.split_whitespace().collect();
    for (idx, &w) in words.iter().enumerate() {
        if token_looks_like_secret(w) {
            return true;
        }
        // Catch sub-tokens separated by punctuation like `foo,sk-ant-1234567890`.
        for sub in w.split([',', ';', '(', ')', '[', ']', '{', '}', '"', '\'', '`']) {
            if !sub.is_empty() && token_looks_like_secret(sub) {
                return true;
            }
        }
        // Catch two-token auth headers (`Bearer <token>`, `Basic <token>`) and `key: <value>`.
        let clean_lower = trim_token_wrappers(w).to_ascii_lowercase();
        if let Some(&next) = words.get(idx + 1) {
            let next_clean = trim_token_wrappers(next);
            if matches!(clean_lower.as_str(), "bearer" | "basic")
                && next_clean.len() >= 8
                && next_clean.chars().any(|c| c.is_ascii_alphanumeric())
            {
                return true;
            }
            if w.ends_with(':')
                && is_secret_kv_key(w.trim_end_matches(':'))
                && !next_clean.is_empty()
            {
                return true;
            }
            if next == "=" && is_secret_kv_key(w) {
                if let Some(&val) = words.get(idx + 2) {
                    if !trim_token_wrappers(val).is_empty() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn match_best_source_owner<'a>(
    normalized: &str,
    all_sources: &'a [SourceConfig],
) -> Option<&'a SourceConfig> {
    let mut best: Option<&SourceConfig> = None;
    let mut best_len = 0usize;
    for src in all_sources {
        let matches = normalized == src.prefix
            || normalized
                .strip_prefix(&src.prefix)
                .is_some_and(|rest| rest.starts_with('-'));
        if matches && src.prefix.len() >= best_len {
            best = Some(src);
            best_len = src.prefix.len();
        }
    }
    best
}

/// Fail-closed check: permits an index or prefix reference ONLY if its longest-matching owner
/// across ALL configured sources belongs to the active query's `allowed_sources` and it carries
/// no system/hidden/wildcard/secret markers.
fn is_prefix_or_index_allowed(
    cand: &str,
    allowed_sources: &[&SourceConfig],
    all_sources: &[SourceConfig],
) -> bool {
    let clean = trim_token_wrappers(cand);
    if clean.is_empty()
        || clean.starts_with('_')
        || clean.starts_with('.')
        || clean.eq_ignore_ascii_case("autoindex-catalog")
        || clean.contains("..")
        || clean
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '#') || c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let normalized = clean.strip_suffix("-*").unwrap_or(clean);
    if normalized.is_empty()
        || normalized.contains('*')
        || normalized.contains('?')
        || contains_secret_like_pattern(normalized)
    {
        return false;
    }
    let Some(owner) = match_best_source_owner(normalized, all_sources) else {
        return false;
    };
    allowed_sources
        .iter()
        .any(|allowed| allowed.key == owner.key)
}

/// Fail-closed check for a single index/prefix or comma-separated multi-prefix expression
/// (such as XERJ's `p11-*,p02-*` on multi-source searches or `is empty (idx1, idx2)`).
/// Returns `true` ONLY when the list is non-empty and EVERY entry passes `is_prefix_or_index_allowed`.
fn is_index_expr_allowed(
    expr: &str,
    allowed_sources: &[&SourceConfig],
    all_sources: &[SourceConfig],
) -> bool {
    let mut saw_any = false;
    for part in expr.split(',') {
        let trimmed = trim_token_wrappers(part);
        if trimmed.is_empty() {
            return false;
        }
        saw_any = true;
        if !is_prefix_or_index_allowed(trimmed, allowed_sources, all_sources) {
            return false;
        }
    }
    saw_any
}

fn push_allowed_suggestion(
    out: &mut Vec<String>,
    cand: &str,
    strip_wildcard: bool,
    allowed_sources: &[&SourceConfig],
    all_sources: &[SourceConfig],
) {
    if out.len() >= MAX_SUGGESTED_PREFIXES {
        return;
    }
    let clean = trim_token_wrappers(cand);
    if !is_prefix_or_index_allowed(clean, allowed_sources, all_sources) {
        return;
    }
    let final_tok = if strip_wildcard {
        clean.strip_suffix("-*").unwrap_or(clean)
    } else {
        clean
    };
    if !final_tok.is_empty() && !out.iter().any(|existing| existing == final_tok) {
        out.push(final_tok.to_string());
    }
}

fn strip_sentence_from(text: &str, phrase_lower: &str) -> (String, Option<String>) {
    let Some(start) = find_ascii_ci(text, phrase_lower) else {
        return (text.to_string(), None);
    };
    let after_phrase = start + phrase_lower.len();
    let tail = text.get(after_phrase..).unwrap_or("");
    // Find sentence terminator (`. ` or `.` at end or `;`).
    let mut rel_end = tail.len();
    for (idx, ch) in tail.char_indices() {
        if ch == ';' {
            rel_end = idx;
            break;
        }
        if ch == '.' {
            let next_byte = idx + ch.len_utf8();
            let at_boundary = tail
                .get(next_byte..)
                .is_none_or(|r| r.is_empty() || r.starts_with(' '));
            if at_boundary {
                rel_end = next_byte;
                break;
            }
        }
    }
    let extracted = tail.get(..rel_end).unwrap_or("").trim().to_string();
    let prefix = text.get(..start).unwrap_or("").trim_end();
    let suffix = tail.get(rel_end..).unwrap_or("").trim_start();
    let combined = match (prefix.is_empty(), suffix.is_empty()) {
        (true, true) => String::new(),
        (true, false) => suffix.to_string(),
        (false, true) => prefix.to_string(),
        (false, false) => format!("{prefix} {suffix}"),
    };
    (combined, Some(extracted))
}

fn has_disallowed_index_or_prefix_reference(
    text: &str,
    allowed_sources: &[&SourceConfig],
    all_sources: &[SourceConfig],
) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains(".xerj-")
        || lower.contains("autoindex-catalog")
        || lower.contains("/_cat/")
        || lower.contains("/_search")
    {
        return true;
    }

    // 1) Any wildcard index pattern (`foo-*` or `a-*,b-*`) or hidden/system index token anywhere in text.
    for raw_w in text.split_whitespace() {
        let tok = trim_token_wrappers(raw_w);
        if tok.is_empty() {
            continue;
        }
        if tok.ends_with("-*") && !is_index_expr_allowed(tok, allowed_sources, all_sources) {
            return true;
        }
        if tok.starts_with("_system") || tok.starts_with(".xerj") {
            return true;
        }
        // Check each comma-separated sub-token against every configured-but-disallowed source prefix.
        let was_quoted = raw_w.starts_with(['`', '[', '"', '\'']);
        for sub in tok.split(',') {
            let sub_clean = trim_token_wrappers(sub);
            if sub_clean.is_empty() {
                continue;
            }
            if sub_clean.ends_with("-*")
                && !is_prefix_or_index_allowed(sub_clean, allowed_sources, all_sources)
            {
                return true;
            }
            for src in all_sources {
                if allowed_sources.iter().any(|a| a.key == src.key) {
                    continue;
                }
                if sub_clean
                    .strip_prefix(&src.prefix)
                    .is_some_and(|rest| rest.starts_with('-'))
                    && !is_prefix_or_index_allowed(sub_clean, allowed_sources, all_sources)
                {
                    return true;
                }
                let distinctive =
                    src.prefix.len() >= 4 && (src.prefix.contains('-') || src.prefix.contains('_'));
                if sub_clean == src.prefix && (distinctive || was_quoted) {
                    return true;
                }
            }
        }
    }

    // 2) Contextual phrases introducing index or prefix names.
    let phrases = [
        "no index matches ",
        "no indices named ",
        "indices under ",
        "every index matching ",
        "index matching ",
        "with prefix ",
        "prefix: ",
        "prefix ",
        "closest: ",
        "closest prefix: ",
        "closest_prefix: ",
        "suggested prefix: ",
        "suggested_prefix: ",
        "closest ",
        "in `",
        "under `",
        "index `",
        "matching `",
        "matches `",
        "matches [",
        "index [",
        "is empty (",
    ];
    for phrase in phrases {
        let mut cursor = 0usize;
        while let Some(slice) = text.get(cursor..) {
            let Some(rel) = find_ascii_ci(slice, phrase) else {
                break;
            };
            let after = cursor + rel + phrase.len();
            let rest = text.get(after..).unwrap_or("");
            let extracted = if phrase.ends_with('`') {
                rest.split('`').next().unwrap_or("")
            } else if phrase.ends_with('[') {
                rest.split(']').next().unwrap_or("")
            } else if phrase.ends_with('(') {
                rest.split(')').next().unwrap_or("")
            } else {
                rest.split_whitespace().next().unwrap_or("")
            };
            let cand = trim_token_wrappers(extracted);
            if !cand.is_empty()
                && !NON_INDEX_FOLLOW_WORDS
                    .iter()
                    .any(|w| cand.eq_ignore_ascii_case(w))
                && !is_index_expr_allowed(cand, allowed_sources, all_sources)
            {
                return true;
            }
            cursor = after;
        }
    }

    // 3) Bare hyphenated index name immediately after `in ` at punctuation/end boundary
    //    (e.g. `no results in private-vault-docs.`).
    let words: Vec<&str> = text.split_whitespace().collect();
    for (idx, &w) in words.iter().enumerate() {
        if w.eq_ignore_ascii_case("in") {
            if let Some(&next) = words.get(idx + 1) {
                let clean = trim_token_wrappers(next);
                let ends_clause =
                    idx + 2 == words.len() || next.ends_with(['.', ';', ',', ':', ')', ']', '`']);
                let looks_like_index = clean.contains('-')
                    && clean
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphanumeric())
                    && !BENIGN_HYPHEN_WORDS
                        .iter()
                        .any(|b| clean.eq_ignore_ascii_case(b));
                if ends_clause
                    && looks_like_index
                    && !is_index_expr_allowed(clean, allowed_sources, all_sources)
                {
                    return true;
                }
            }
        }
    }

    false
}

fn sanitize_diagnostic_text(
    raw: &str,
    allowed_sources: &[&SourceConfig],
    all_sources: &[SourceConfig],
) -> (Option<String>, Vec<String>) {
    let mut working = normalize_single_line(raw);
    if working.is_empty() {
        return (None, Vec::new());
    }

    let mut suggested = Vec::new();

    // Strip node-wide index catalog dumps before clause inspection.
    for drop_phrase in [
        "indices on this node use these prefixes:",
        "`get /_cat/indices",
        "get /_cat/indices",
    ] {
        let (stripped, _) = strip_sentence_from(&working, drop_phrase);
        working = stripped;
    }

    // Filter `Existing index name(s) close to that: a, b, c.` strictly through the allowlist.
    let (after_close, close_list) =
        strip_sentence_from(&working, "existing index name(s) close to that:");
    working = after_close;
    if let Some(list_str) = close_list {
        for item in list_str.split(',') {
            push_allowed_suggestion(&mut suggested, item, false, allowed_sources, all_sources);
        }
    }

    // Split `;`-delimited clauses (XERJ `zero_hits.rs` format): strip node-wide prefix lists
    // and filter `closest:` suggestions through the active query allowlist.
    let mut kept_clauses = Vec::new();
    for raw_clause in working.split(';') {
        let clause = raw_clause.trim();
        if clause.is_empty() {
            continue;
        }
        let cl = clause.to_ascii_lowercase();
        if cl.starts_with("prefixes on this node:")
            || cl.starts_with("indices on this node:")
            || cl.starts_with("node prefixes:")
            || cl.starts_with("reindex with:")
            || cl.contains("xerj autoindex")
        {
            continue;
        }
        if let Some(rest) = strip_prefix_ci(clause, "closest:")
            .or_else(|| strip_prefix_ci(clause, "closest prefix:"))
            .or_else(|| strip_prefix_ci(clause, "suggested prefix:"))
            .or_else(|| strip_prefix_ci(clause, "suggested_prefix:"))
            .or_else(|| strip_prefix_ci(clause, "try prefix:"))
            .or_else(|| strip_prefix_ci(clause, "did you mean:"))
        {
            let before_paren = rest.split('(').next().unwrap_or(rest);
            for item in before_paren.split(',') {
                if let Some(first_tok) = item.split_whitespace().next() {
                    push_allowed_suggestion(
                        &mut suggested,
                        first_tok,
                        true,
                        allowed_sources,
                        all_sources,
                    );
                }
            }
            continue;
        }
        kept_clauses.push(clause);
    }

    let joined = kept_clauses.join("; ");
    let cleaned = joined.trim();
    if cleaned.is_empty() {
        return (None, suggested);
    }

    // Fail-closed: drop the text if any surviving index/prefix reference is disallowed or any
    // secret-like pattern remains.
    if has_disallowed_index_or_prefix_reference(cleaned, allowed_sources, all_sources)
        || contains_secret_like_pattern(cleaned)
    {
        return (None, suggested);
    }

    (
        Some(truncate_chars(cleaned, MAX_ZERO_HITS_DETAIL_CHARS)),
        suggested,
    )
}

fn is_suppressed_ax_format_unknown_value(
    code: Option<&str>,
    reason: Option<&str>,
    scope: &str,
) -> bool {
    let target_formats: &[&str] = match scope {
        "code" => CODE_FORMATS,
        "docs" => DOC_FORMATS,
        _ => return false,
    };
    let Some(c) = code else {
        return false;
    };
    if !c.trim().eq_ignore_ascii_case("unknown_value") {
        return false;
    }
    let Some(r) = reason else {
        return false;
    };
    let lower = r.to_ascii_lowercase();
    if !lower.contains("`ax_format` has no value") {
        return false;
    }
    let marker = "values seen in a sample of this index include:";
    let Some(pos) = lower.find(marker) else {
        return false;
    };
    let after = &lower[pos + marker.len()..];
    let sample_slice = after.split('.').next().unwrap_or(after);
    sample_slice
        .split(',')
        .map(|s| s.trim().trim_matches('`'))
        .filter(|s| !s.is_empty())
        .any(|fmt| target_formats.contains(&fmt))
}

fn is_zero_hits_hint_entry(code: Option<&str>, reason: Option<&str>) -> bool {
    if let Some(c) = code {
        if c.eq_ignore_ascii_case("lexical_on_semantic_text") {
            return false;
        }
        if is_known_zero_hits_code(&c.to_ascii_lowercase()) {
            return true;
        }
        return false;
    }
    let Some(r) = reason else {
        return false;
    };
    let lower = r.trim().to_ascii_lowercase();
    lower.starts_with("no results")
        || lower.starts_with("no index matches")
        || lower.starts_with("no indices named")
        || lower.starts_with("every index matching")
        || lower.starts_with("indices under ")
}

/// Extract and fail-closed sanitize zero-hit diagnostic metadata from a `xerj` (`v1.0.0-rc.104+` /
/// `rc.105`) search response.
///
/// Supports:
/// - Top-level `zero_hits_reason` (string or defensive object) + `zero_hits_hint` (string),
/// - HTTP `/_search` `_xerj.hints[]` zero-hit entries (`unknown_value`, `unknown_field`,
///   `zero_hits`, missing-index hints with `candidates`).
///
/// Security invariant (Fail-Closed):
/// - Never leaks unconfigured or out-of-scope index/prefix names (including node-wide prefix
///   listings and `closest:` / `candidates` suggestions).
/// - Never leaks secret-like tokens, credentials, URLs, or `BUILTIN_SECRET_EXCLUDES` paths.
/// - Suppresses false-positive `unknown_value` hints on `ax_format` when the sampled index
///   already contains formats belonging to the active `scope`.
/// - Degrades cleanly to `None` on missing, malformed, or wrong-type JSON fields.
pub(crate) fn extract_zero_hits_diagnostic(
    raw_resp: &Value,
    cfg: &KbConfig,
    allowed_sources: &[&SourceConfig],
    scope: &str,
) -> Option<ZeroHitsDiagnostic> {
    let mut reason_code: Option<String> = None;
    let mut detail_parts: Vec<String> = Vec::new();
    let mut suggested_prefixes: Vec<String> = Vec::new();

    let push_detail = |parts: &mut Vec<String>, text: String| {
        if !text.is_empty() && !parts.iter().any(|existing| existing == &text) {
            parts.push(text);
        }
    };

    // 1) Top-level `zero_hits_reason` (verified rc.105 string code, plus defensive object handling).
    match raw_resp.get("zero_hits_reason") {
        Some(Value::String(s)) => {
            let norm = normalize_single_line(s);
            let norm_lower = norm.to_ascii_lowercase();
            if is_known_zero_hits_code(&norm_lower) {
                reason_code = Some(norm_lower);
            } else if !norm.is_empty() {
                let (sanitized, sugg) =
                    sanitize_diagnostic_text(&norm, allowed_sources, &cfg.sources);
                for p in sugg {
                    push_allowed_suggestion(
                        &mut suggested_prefixes,
                        &p,
                        true,
                        allowed_sources,
                        &cfg.sources,
                    );
                }
                if let Some(clean) = sanitized {
                    reason_code = Some(truncate_chars(&clean, MAX_ZERO_HITS_REASON_CHARS));
                }
            }
        }
        Some(Value::Object(obj)) => {
            if let Some(code_str) = obj
                .get("code")
                .or_else(|| obj.get("reason"))
                .and_then(Value::as_str)
            {
                let norm = normalize_single_line(code_str);
                let norm_lower = norm.to_ascii_lowercase();
                if is_known_zero_hits_code(&norm_lower) {
                    reason_code = Some(norm_lower);
                } else if !norm.is_empty() {
                    let (sanitized, sugg) =
                        sanitize_diagnostic_text(&norm, allowed_sources, &cfg.sources);
                    for p in sugg {
                        push_allowed_suggestion(
                            &mut suggested_prefixes,
                            &p,
                            true,
                            allowed_sources,
                            &cfg.sources,
                        );
                    }
                    if let Some(clean) = sanitized {
                        reason_code = Some(truncate_chars(&clean, MAX_ZERO_HITS_REASON_CHARS));
                    }
                }
            }
            for detail_key in ["hint", "detail", "message"] {
                if let Some(h) = obj.get(detail_key).and_then(Value::as_str) {
                    let (sanitized, sugg) =
                        sanitize_diagnostic_text(h, allowed_sources, &cfg.sources);
                    for p in sugg {
                        push_allowed_suggestion(
                            &mut suggested_prefixes,
                            &p,
                            true,
                            allowed_sources,
                            &cfg.sources,
                        );
                    }
                    if let Some(clean) = sanitized {
                        push_detail(&mut detail_parts, clean);
                    }
                }
            }
            for prefix_key in ["closest_prefix", "suggested_prefix", "closest"] {
                if let Some(p) = obj.get(prefix_key).and_then(Value::as_str) {
                    push_allowed_suggestion(
                        &mut suggested_prefixes,
                        p,
                        true,
                        allowed_sources,
                        &cfg.sources,
                    );
                }
            }
            for list_key in ["suggested_prefixes", "candidates", "prefixes"] {
                if let Some(arr) = obj.get(list_key).and_then(Value::as_array) {
                    for item in arr.iter().filter_map(Value::as_str) {
                        push_allowed_suggestion(
                            &mut suggested_prefixes,
                            item,
                            true,
                            allowed_sources,
                            &cfg.sources,
                        );
                    }
                }
            }
        }
        _ => {}
    }

    // 2) Top-level `zero_hits_hint` (verified rc.105 companion string).
    if let Some(hint_str) = raw_resp.get("zero_hits_hint").and_then(Value::as_str) {
        let (sanitized, sugg) = sanitize_diagnostic_text(hint_str, allowed_sources, &cfg.sources);
        for p in sugg {
            push_allowed_suggestion(
                &mut suggested_prefixes,
                &p,
                true,
                allowed_sources,
                &cfg.sources,
            );
        }
        if let Some(clean) = sanitized {
            push_detail(&mut detail_parts, clean);
        }
    }

    // 3) Live HTTP `/_search` `_xerj.hints[]` array (verified rc.105 HTTP format).
    if let Some(hints) = raw_resp.pointer("/_xerj/hints").and_then(Value::as_array) {
        for hint in hints {
            let Some(obj) = hint.as_object() else {
                continue;
            };
            let code = obj.get("code").and_then(Value::as_str);
            let reason = obj.get("reason").and_then(Value::as_str);
            if !is_zero_hits_hint_entry(code, reason)
                || is_suppressed_ax_format_unknown_value(code, reason, scope)
            {
                continue;
            }
            let mut hint_had_sanitized_text = false;
            if let Some(r_str) = reason {
                let (sanitized, sugg) =
                    sanitize_diagnostic_text(r_str, allowed_sources, &cfg.sources);
                for p in sugg {
                    push_allowed_suggestion(
                        &mut suggested_prefixes,
                        &p,
                        true,
                        allowed_sources,
                        &cfg.sources,
                    );
                }
                if let Some(clean) = sanitized {
                    hint_had_sanitized_text = true;
                    push_detail(&mut detail_parts, clean);
                }
            }
            if let Some(cands) = obj.get("candidates").and_then(Value::as_array) {
                for item in cands.iter().filter_map(Value::as_str) {
                    push_allowed_suggestion(
                        &mut suggested_prefixes,
                        item,
                        false,
                        allowed_sources,
                        &cfg.sources,
                    );
                }
            }
            // Only adopt the hint's code if the hint survived sanitization (or had allowed suggestions),
            // so a hint targeting a disallowed index cannot leak even its code metadata.
            if reason_code.is_none() && (hint_had_sanitized_text || !suggested_prefixes.is_empty())
            {
                if let Some(c) = code {
                    let norm_code = normalize_single_line(c).to_ascii_lowercase();
                    if is_known_zero_hits_code(&norm_code) {
                        reason_code = Some(norm_code);
                    }
                } else {
                    reason_code = Some("no_index".to_string());
                }
            }
        }
    }

    let combined_detail = if detail_parts.is_empty() {
        None
    } else {
        Some(truncate_chars(
            &detail_parts.join("; "),
            MAX_ZERO_HITS_DETAIL_CHARS,
        ))
    };

    if reason_code.is_none() && combined_detail.is_none() && suggested_prefixes.is_empty() {
        return None;
    }

    let final_reason = reason_code.unwrap_or_else(|| "zero_hits".to_string());
    Some(ZeroHitsDiagnostic {
        reason: final_reason,
        detail: combined_detail,
        suggested_prefixes,
    })
}

const INDEX_ROUTER_TTL_SECS: u64 = 120;
const INDEX_ROUTER_CACHE_VERSION: u32 = 3;

static CACHE_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn next_cache_tmp_seq() -> u64 {
    CACHE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn hash_symbol_lower(sym: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in sym.bytes() {
        h ^= u64::from(b.to_ascii_lowercase());
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Select concrete indices owned by `prefix`.
/// - When `code_only` is `true` (`kb_def`, `scope="code"`, AST symbol scans) and either
///   `{prefix}-docs` or `{prefix}-code` exists, narrow strictly to those primary indices so
///   tabular CSV/sidecar indices are skipped.
/// - For general `kb_search` (`scope="all"`/`"docs"`), retain EVERY owned index except `-rows`
///   so tabular sidecars (e.g. `jiali-kb-works`) keep full recall.
pub(crate) fn select_concrete_indices_for_prefix(
    prefix: &str,
    owned: &[String],
    code_only: bool,
) -> Vec<String> {
    let docs_idx = format!("{prefix}-docs");
    let code_idx = format!("{prefix}-code");
    let has_primary = owned.iter().any(|idx| idx == &docs_idx || idx == &code_idx);
    let mut kept: Vec<String> = if code_only && has_primary {
        owned
            .iter()
            .filter(|idx| *idx == &docs_idx || *idx == &code_idx)
            .cloned()
            .collect()
    } else {
        owned
            .iter()
            .filter(|idx| !idx.ends_with("-rows"))
            .cloned()
            .collect()
    };
    kept.sort();
    kept.dedup();
    kept
}

/// Build `{prefix}-*` wildcard fallback patterns for `fallback_sources`, appending ES-style
/// `-<longer_peer>-*` exclusions for every configured peer whose prefix extends a fallback
/// prefix (`{prefix}-...`) and is NOT part of `all_allowed_sources`.
fn wildcard_patterns_for_sources(
    cfg: &KbConfig,
    fallback_sources: &[&SourceConfig],
    all_allowed_sources: &[&SourceConfig],
) -> Vec<String> {
    let mut patterns: Vec<String> = Vec::with_capacity(fallback_sources.len());
    for src in fallback_sources {
        let pat = format!("{}-*", src.prefix);
        if !patterns.contains(&pat) {
            patterns.push(pat);
        }
    }
    for src in fallback_sources {
        let prefix_dash = format!("{}-", src.prefix);
        for peer in &cfg.sources {
            if peer.key == src.key {
                continue;
            }
            if peer.prefix.starts_with(&prefix_dash)
                && !all_allowed_sources.iter().any(|a| a.key == peer.key)
            {
                let excl = format!("-{}-*", peer.prefix);
                if !patterns.contains(&excl) {
                    patterns.push(excl);
                }
            }
        }
    }
    patterns
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum MappingProbeState {
    #[default]
    Unknown,
    Verified,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct SourceRouteEntry {
    pub(crate) key: String,
    pub(crate) prefix: String,
    pub(crate) concrete_indices: Vec<String>,
    pub(crate) index_fingerprints: Vec<(String, String, u64, u64)>,
    pub(crate) has_ast_or_code: bool,
    pub(crate) has_semantic_body: bool,
    /// Per-index subset of `concrete_indices` confirmed to map `body` as `semantic_text`.
    #[serde(default)]
    pub(crate) semantic_indices: Vec<String>,
    /// Per-index subset of `concrete_indices` confirmed to have no analyzed `text`/`semantic_text`
    /// field among `body`/`text`/`code`/`title` (pure tabular keyword sidecars such as CSV indices).
    #[serde(default)]
    pub(crate) keyword_only_indices: Vec<String>,
    /// `Verified` once `/_mapping` succeeded for all `concrete_indices` (or `concrete_indices` is empty).
    #[serde(default)]
    pub(crate) mapping_state: MappingProbeState,
    pub(crate) symbols_scanned: bool,
    pub(crate) symbol_hashes: Vec<u64>,
}

impl SourceRouteEntry {
    pub(crate) fn is_mapping_verified(&self) -> bool {
        self.mapping_state == MappingProbeState::Verified
    }

    pub(crate) fn is_index_semantic(&self, idx_name: &str) -> bool {
        if self.semantic_indices.is_empty() {
            self.has_semantic_body
        } else {
            self.semantic_indices.iter().any(|s| s == idx_name)
        }
    }

    pub(crate) fn is_index_keyword_only(&self, idx_name: &str) -> bool {
        self.keyword_only_indices.iter().any(|s| s == idx_name)
    }
}

/// Remove any cached index whose current `cfg.match_index_owner(idx)` is missing or belongs to
/// another source key. Returns `true` if any mismatched index was stripped.
fn sanitize_entry_ownership(cfg: &KbConfig, entry: &mut SourceRouteEntry) -> bool {
    let mut stripped = false;
    let orig_concrete = entry.concrete_indices.len();
    entry.concrete_indices.retain(|idx| {
        cfg.match_index_owner(idx)
            .is_some_and(|owner| owner.key == entry.key)
    });
    if entry.concrete_indices.len() != orig_concrete {
        stripped = true;
    }

    let orig_sem = entry.semantic_indices.len();
    entry.semantic_indices.retain(|idx| {
        cfg.match_index_owner(idx)
            .is_some_and(|owner| owner.key == entry.key)
            && entry.concrete_indices.contains(idx)
    });
    if entry.semantic_indices.len() != orig_sem {
        stripped = true;
    }

    let orig_kw = entry.keyword_only_indices.len();
    entry.keyword_only_indices.retain(|idx| {
        cfg.match_index_owner(idx)
            .is_some_and(|owner| owner.key == entry.key)
            && entry.concrete_indices.contains(idx)
    });
    if entry.keyword_only_indices.len() != orig_kw {
        stripped = true;
    }

    let orig_fps = entry.index_fingerprints.len();
    entry.index_fingerprints.retain(|(idx, _, _, _)| {
        cfg.match_index_owner(idx)
            .is_some_and(|owner| owner.key == entry.key)
            && entry.concrete_indices.contains(idx)
    });
    if entry.index_fingerprints.len() != orig_fps {
        stripped = true;
    }

    if stripped {
        entry.mapping_state = MappingProbeState::Unknown;
        entry.has_semantic_body = !entry.semantic_indices.is_empty();
    }
    stripped
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedIndexRouterDisk {
    version: u32,
    endpoint_url: String,
    built_at_epoch_secs: u64,
    symbols_populated: bool,
    entries: Vec<SourceRouteEntry>,
}

#[derive(Debug, Deserialize)]
struct CachedIndexRouterHeader {
    version: u32,
    endpoint_url: String,
    built_at_epoch_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DiskCacheStamp {
    modified: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    ino: u64,
}

impl DiskCacheStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                modified: meta.modified().ok(),
                len: meta.len(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                modified: meta.modified().ok(),
                len: meta.len(),
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct IndexRouter {
    pub(crate) endpoint_url: String,
    pub(crate) built_at_epoch_secs: u64,
    pub(crate) populated: bool,
    pub(crate) symbols_populated: bool,
    pub(crate) entries: Vec<SourceRouteEntry>,
    pub(crate) has_ast_or_code_mask: u128,
    pub(crate) extra_ast_or_code: HashSet<usize>,
    pub(crate) symbol_owners: HashMap<u64, u128>,
    pub(crate) extra_symbol_owners: HashMap<u64, Vec<usize>>,
    disk_stamp: Option<DiskCacheStamp>,
}

impl IndexRouter {
    pub(crate) fn cache_file_path(cfg: &KbConfig) -> PathBuf {
        let safe_host: String = cfg
            .endpoint
            .host
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        home_dir().join(".cache").join("kbwall").join(format!(
            "index_route_{safe_host}_{}.json",
            cfg.endpoint.port
        ))
    }

    pub(crate) fn from_entries(
        endpoint_url: String,
        built_at_epoch_secs: u64,
        symbols_populated: bool,
        entries: Vec<SourceRouteEntry>,
    ) -> Self {
        let mut has_ast_or_code_mask: u128 = 0;
        let mut extra_ast_or_code = HashSet::new();
        let mut symbol_owners: HashMap<u64, u128> = HashMap::new();
        let mut extra_symbol_owners: HashMap<u64, Vec<usize>> = HashMap::new();

        for (idx, entry) in entries.iter().enumerate() {
            if entry.has_ast_or_code {
                if idx < 128 {
                    has_ast_or_code_mask |= 1u128 << idx;
                } else {
                    extra_ast_or_code.insert(idx);
                }
            }
            for &sym_hash in &entry.symbol_hashes {
                if idx < 128 {
                    *symbol_owners.entry(sym_hash).or_insert(0) |= 1u128 << idx;
                } else {
                    let list = extra_symbol_owners.entry(sym_hash).or_default();
                    if !list.contains(&idx) {
                        list.push(idx);
                    }
                }
            }
        }

        Self {
            endpoint_url,
            built_at_epoch_secs,
            populated: true,
            symbols_populated,
            entries,
            has_ast_or_code_mask,
            extra_ast_or_code,
            symbol_owners,
            extra_symbol_owners,
            disk_stamp: None,
        }
    }

    pub(crate) fn all_mappings_verified(&self) -> bool {
        self.entries
            .iter()
            .all(SourceRouteEntry::is_mapping_verified)
    }

    fn read_disk_built_at(path: &Path, expected_endpoint_url: &str) -> Option<u64> {
        let raw = fs::read_to_string(path).ok()?;
        let hdr: CachedIndexRouterHeader = serde_json::from_str(&raw).ok()?;
        (hdr.version == INDEX_ROUTER_CACHE_VERSION && hdr.endpoint_url == expected_endpoint_url)
            .then_some(hdr.built_at_epoch_secs)
    }

    fn disk_cache_is_still_matching(&self, cfg: &KbConfig) -> bool {
        let path = Self::cache_file_path(cfg);
        match (self.disk_stamp, fs::metadata(&path)) {
            (Some(expected), Ok(meta)) => {
                if DiskCacheStamp::from_metadata(&meta) != expected {
                    return false;
                }
                Self::read_disk_built_at(&path, &cfg.endpoint.raw_url)
                    .is_some_and(|disk_ts| disk_ts != 0 && disk_ts == self.built_at_epoch_secs)
            }
            (Some(_), Err(_)) => false,
            (None, Ok(_)) => match Self::read_disk_built_at(&path, &cfg.endpoint.raw_url) {
                Some(0) => false,
                Some(disk_ts) if disk_ts > self.built_at_epoch_secs => false,
                _ => true,
            },
            (None, Err(_)) => true,
        }
    }

    pub(crate) fn is_fresh_for(&self, cfg: &KbConfig, need_symbols: bool) -> bool {
        if !self.populated
            || !self.all_mappings_verified()
            || self.endpoint_url != cfg.endpoint.raw_url
            || self.entries.len() != cfg.sources.len()
            || (need_symbols && !self.symbols_populated)
        {
            return false;
        }
        let now = current_epoch_secs();
        if now.saturating_sub(self.built_at_epoch_secs) > INDEX_ROUTER_TTL_SECS {
            return false;
        }
        if !self
            .entries
            .iter()
            .zip(&cfg.sources)
            .all(|(e, s)| e.key == s.key && e.prefix == s.prefix)
        {
            return false;
        }
        self.disk_cache_is_still_matching(cfg)
    }

    pub(crate) fn source_has_code(&self, src_idx: usize) -> bool {
        if src_idx < 128 {
            (self.has_ast_or_code_mask & (1u128 << src_idx)) != 0
        } else {
            self.extra_ast_or_code.contains(&src_idx)
        }
    }

    pub(crate) fn symbol_matching_sources(&self, symbol_member: &str) -> Vec<usize> {
        let h = hash_symbol_lower(symbol_member);
        let mut out = Vec::new();
        if let Some(&mask) = self.symbol_owners.get(&h) {
            let mut rem = mask;
            while rem != 0 {
                let bit = rem.trailing_zeros() as usize;
                out.push(bit);
                rem &= rem - 1;
            }
        }
        if let Some(extra) = self.extra_symbol_owners.get(&h) {
            out.extend(extra.iter().copied());
        }
        out
    }

    fn read_disk_cache(path: &Path) -> Option<CachedIndexRouterDisk> {
        let raw = fs::read_to_string(path).ok()?;
        let parsed: CachedIndexRouterDisk = serde_json::from_str(&raw).ok()?;
        (parsed.version == INDEX_ROUTER_CACHE_VERSION).then_some(parsed)
    }

    fn write_disk_cache(&self, path: &Path) -> Option<DiskCacheStamp> {
        let parent = path.parent()?;
        if fs::create_dir_all(parent).is_err() {
            return None;
        }
        let payload = CachedIndexRouterDisk {
            version: INDEX_ROUTER_CACHE_VERSION,
            endpoint_url: self.endpoint_url.clone(),
            built_at_epoch_secs: self.built_at_epoch_secs,
            symbols_populated: self.symbols_populated,
            entries: self.entries.clone(),
        };
        let encoded = serde_json::to_string(&payload).ok()?;
        let tmp_path = parent.join(format!(
            ".index_route_tmp_{}_{}_{}",
            std::process::id(),
            current_epoch_secs(),
            next_cache_tmp_seq()
        ));
        if fs::write(&tmp_path, encoded).is_err() {
            return None;
        }
        if fs::rename(&tmp_path, path).is_err() {
            drop(fs::remove_file(&tmp_path));
            return None;
        }
        fs::metadata(path)
            .ok()
            .map(|m| DiskCacheStamp::from_metadata(&m))
    }

    /// Expire the disk cache TTL while preserving per-source fingerprints so the next query
    /// refreshes ONLY modified indices in `<10 ms` instead of rescanning unchanged sources.
    pub(crate) fn invalidate_disk_cache(cfg: &KbConfig) {
        let path = Self::cache_file_path(cfg);
        if let Some(mut disk) = Self::read_disk_cache(&path) {
            disk.built_at_epoch_secs = 0;
            if let Ok(encoded) = serde_json::to_string(&disk) {
                if let Some(parent) = path.parent() {
                    let tmp = parent.join(format!(
                        ".index_route_inv_{}_{}",
                        std::process::id(),
                        next_cache_tmp_seq()
                    ));
                    if fs::write(&tmp, encoded).is_ok() {
                        if fs::rename(&tmp, &path).is_err() {
                            drop(fs::remove_file(&tmp));
                            drop(fs::remove_file(&path));
                        }
                        return;
                    }
                }
            }
        }
        drop(fs::remove_file(&path));
    }

    pub(crate) fn load_or_build(
        cfg: &KbConfig,
        client: &ReadOnlyHttpClient,
        need_symbols: bool,
    ) -> Option<Self> {
        let cache_path = Self::cache_file_path(cfg);
        Self::load_or_build_at(cfg, client, need_symbols, &cache_path)
    }

    fn load_or_build_at(
        cfg: &KbConfig,
        client: &ReadOnlyHttpClient,
        need_symbols: bool,
        cache_path: &Path,
    ) -> Option<Self> {
        let mut prev_disk =
            Self::read_disk_cache(cache_path).filter(|d| d.endpoint_url == cfg.endpoint.raw_url);
        let mut any_ownership_tampered = false;
        if let Some(ref mut disk) = prev_disk {
            for entry in &mut disk.entries {
                if sanitize_entry_ownership(cfg, entry) {
                    any_ownership_tampered = true;
                }
            }
        }

        if let Some(ref disk) = prev_disk {
            let now = current_epoch_secs();
            let sources_align = disk.entries.len() == cfg.sources.len()
                && disk
                    .entries
                    .iter()
                    .zip(&cfg.sources)
                    .all(|(e, s)| e.key == s.key && e.prefix == s.prefix);
            let all_verified = disk
                .entries
                .iter()
                .all(SourceRouteEntry::is_mapping_verified);
            if !any_ownership_tampered
                && all_verified
                && sources_align
                && disk.built_at_epoch_secs != 0
                && now.saturating_sub(disk.built_at_epoch_secs) <= INDEX_ROUTER_TTL_SECS
                && (!need_symbols || disk.symbols_populated)
            {
                let mut router = Self::from_entries(
                    disk.endpoint_url.clone(),
                    disk.built_at_epoch_secs,
                    disk.symbols_populated,
                    disk.entries.clone(),
                );
                router.disk_stamp = fs::metadata(cache_path)
                    .ok()
                    .map(|m| DiskCacheStamp::from_metadata(&m));
                return Some(router);
            }
        }

        let mut built = Self::build_from_engine(cfg, client, need_symbols, prev_disk.as_ref())?;
        // P1-2: never persist a router containing unverified `/_mapping` entries so transient
        // engine errors cannot lock `has_semantic_body = false` across future refreshes.
        if built.all_mappings_verified() {
            built.disk_stamp = built.write_disk_cache(cache_path);
        }
        Some(built)
    }

    fn build_from_engine(
        cfg: &KbConfig,
        client: &ReadOnlyHttpClient,
        need_symbols: bool,
        prev_disk: Option<&CachedIndexRouterDisk>,
    ) -> Option<Self> {
        let Value::Array(cat_rows) = client
            .get_json("/_cat/indices?format=json", Duration::from_secs(3))
            .ok()?
        else {
            return None;
        };

        let mut owned_by_key: HashMap<&str, Vec<(String, String, u64, u64)>> =
            HashMap::with_capacity(cfg.sources.len());
        for row in &cat_rows {
            let Some(idx_name) = row.get("index").and_then(Value::as_str) else {
                continue;
            };
            if idx_name.starts_with('_')
                || idx_name.starts_with('.')
                || idx_name.eq_ignore_ascii_case("autoindex-catalog")
            {
                continue;
            }
            let Some(owner) = cfg.match_index_owner(idx_name) else {
                continue;
            };
            let uuid = row
                .get("uuid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let docs_count = row
                .get("docs.count")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0);
            let docs_del = row
                .get("docs.deleted")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0);
            owned_by_key.entry(owner.key.as_str()).or_default().push((
                idx_name.to_string(),
                uuid,
                docs_count,
                docs_del,
            ));
        }

        let prev_by_key: HashMap<(&str, &str), &SourceRouteEntry> = prev_disk
            .map(|d| {
                d.entries
                    .iter()
                    .map(|e| ((e.key.as_str(), e.prefix.as_str()), e))
                    .collect()
            })
            .unwrap_or_default();

        let mut entries: Vec<SourceRouteEntry> = Vec::with_capacity(cfg.sources.len());
        let mut need_mapping_indices: Vec<String> = Vec::new();
        let mut need_mapping_positions: HashSet<usize> = HashSet::new();
        let mut need_symbol_scan_positions: Vec<usize> = Vec::new();

        for (pos, src) in cfg.sources.iter().enumerate() {
            let mut fps = owned_by_key.remove(src.key.as_str()).unwrap_or_default();
            fps.sort_by(|a, b| a.0.cmp(&b.0));
            let owned_names: Vec<String> = fps.iter().map(|t| t.0.clone()).collect();
            let concrete = select_concrete_indices_for_prefix(&src.prefix, &owned_names, false);
            let concrete_fps: Vec<(String, String, u64, u64)> = fps
                .into_iter()
                .filter(|(n, _, _, _)| concrete.contains(n))
                .collect();

            if let Some(prev) = prev_by_key.get(&(src.key.as_str(), src.prefix.as_str())) {
                if prev.is_mapping_verified()
                    && prev.concrete_indices == concrete
                    && prev.index_fingerprints == concrete_fps
                {
                    let reused = (*prev).clone();
                    if need_symbols
                        && src.default_included
                        && !reused.concrete_indices.is_empty()
                        && !reused.symbols_scanned
                    {
                        need_symbol_scan_positions.push(pos);
                    }
                    entries.push(reused);
                    continue;
                }
            }

            let is_empty = concrete.is_empty();
            if !is_empty {
                need_mapping_positions.insert(pos);
                for idx_name in &concrete {
                    if !need_mapping_indices.contains(idx_name) {
                        need_mapping_indices.push(idx_name.clone());
                    }
                }
                if need_symbols && src.default_included {
                    need_symbol_scan_positions.push(pos);
                }
            }
            entries.push(SourceRouteEntry {
                key: src.key.clone(),
                prefix: src.prefix.clone(),
                concrete_indices: concrete,
                index_fingerprints: concrete_fps,
                has_ast_or_code: true,
                has_semantic_body: false,
                semantic_indices: Vec::new(),
                keyword_only_indices: Vec::new(),
                mapping_state: if is_empty {
                    MappingProbeState::Verified
                } else {
                    MappingProbeState::Unknown
                },
                symbols_scanned: false,
                symbol_hashes: Vec::new(),
            });
        }

        // Query `/_mapping` in batches of 32 concrete indices so request path length stays compact.
        // Any failed batch (or index missing from the response) stays `mapping_verified = false`
        // so transient failures never lock `has_semantic_body = false`.
        if !need_mapping_indices.is_empty() {
            let mut sem_set: HashSet<String> = HashSet::new();
            let mut kw_only_set: HashSet<String> = HashSet::new();
            let mut failed_mapping_indices: HashSet<String> = HashSet::new();
            for chunk in need_mapping_indices.chunks(32) {
                let path = format!("/{}/_mapping", chunk.join(","));
                match client.get_json(&path, Duration::from_secs(4)) {
                    Ok(Value::Object(map)) => {
                        for idx_name in chunk {
                            match map.get(idx_name) {
                                Some(idx_val) => {
                                    let is_sem = idx_val
                                        .pointer("/mappings/properties/body/type")
                                        .and_then(Value::as_str)
                                        == Some("semantic_text");
                                    if is_sem {
                                        sem_set.insert(idx_name.clone());
                                    }
                                    let has_fts_text =
                                        ["body", "text", "code", "title"].iter().any(|field| {
                                            idx_val
                                                .pointer(&format!(
                                                    "/mappings/properties/{field}/type"
                                                ))
                                                .and_then(Value::as_str)
                                                .is_some_and(|t| {
                                                    t == "text" || t == "semantic_text"
                                                })
                                        });
                                    if !has_fts_text {
                                        kw_only_set.insert(idx_name.clone());
                                    }
                                }
                                None => {
                                    failed_mapping_indices.insert(idx_name.clone());
                                }
                            }
                        }
                    }
                    _ => {
                        for idx_name in chunk {
                            failed_mapping_indices.insert(idx_name.clone());
                        }
                    }
                }
            }
            for pos in need_mapping_positions {
                if let Some(entry) = entries.get_mut(pos) {
                    let any_failed = entry
                        .concrete_indices
                        .iter()
                        .any(|idx| failed_mapping_indices.contains(idx));
                    entry.semantic_indices = entry
                        .concrete_indices
                        .iter()
                        .filter(|idx| sem_set.contains(*idx))
                        .cloned()
                        .collect();
                    entry.keyword_only_indices = entry
                        .concrete_indices
                        .iter()
                        .filter(|idx| kw_only_set.contains(*idx))
                        .cloned()
                        .collect();
                    entry.has_semantic_body = !entry.semantic_indices.is_empty();
                    entry.mapping_state = if any_failed {
                        MappingProbeState::Unknown
                    } else {
                        MappingProbeState::Verified
                    };
                }
            }
        }

        // Parallel 4-thread AST symbol + code capability scan on default sources (narrowed to
        // primary `-docs`/`-code` indices to keep tabular sidecars and opt-in SDK segments out of
        // XERJ's 128 MiB segment hydration cache).
        if need_symbols && !need_symbol_scan_positions.is_empty() {
            let tasks: Vec<(usize, Vec<String>, bool)> = need_symbol_scan_positions
                .iter()
                .filter_map(|&pos| {
                    let e = entries.get(pos)?;
                    let uses_code = cfg
                        .sources
                        .get(pos)
                        .is_some_and(SourceConfig::uses_code_analyzer);
                    let code_indices =
                        select_concrete_indices_for_prefix(&e.prefix, &e.concrete_indices, true);
                    Some((pos, code_indices, uses_code))
                })
                .collect();

            let scan_results = scan_sources_symbols_parallel(client, &tasks);
            for (pos, hashes, has_code) in scan_results {
                if let Some(entry) = entries.get_mut(pos) {
                    entry.symbol_hashes = hashes;
                    entry.has_ast_or_code = has_code;
                    entry.symbols_scanned = true;
                }
            }
        }

        let all_default_symbols_ready = cfg.sources.iter().zip(&entries).all(|(s, e)| {
            !s.default_included || e.concrete_indices.is_empty() || e.symbols_scanned
        });

        Some(Self::from_entries(
            cfg.endpoint.raw_url.clone(),
            current_epoch_secs(),
            all_default_symbols_ready,
            entries,
        ))
    }
}

fn scan_single_source_symbols(
    client: &ReadOnlyHttpClient,
    concrete_indices: &[String],
    uses_code_analyzer: bool,
) -> (Vec<u64>, bool) {
    if concrete_indices.is_empty() {
        return (Vec::new(), uses_code_analyzer);
    }
    let joined = concrete_indices.join(",");
    let path = format!("/{joined}/_search?strict_unknown_fields=false&ignore_unavailable=true");
    let sym_body = json!({
        "size": 10000,
        "_source": ["name"],
        "query": {
            "prefix": { "ax_locator": "code:" }
        }
    });
    let mut hashes = Vec::new();
    if let Ok(resp) = client.post_search_json(&path, &sym_body, Duration::from_secs(6)) {
        if let Some(arr) = resp.pointer("/hits/hits").and_then(Value::as_array) {
            for item in arr {
                if let Some(name) = item
                    .pointer("/_source/name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    hashes.push(hash_symbol_lower(name));
                }
            }
        }
    }
    hashes.sort_unstable();
    hashes.dedup();
    if !hashes.is_empty() || uses_code_analyzer {
        return (hashes, true);
    }
    // Check whether the source holds any `CODE_FORMATS` document (e.g. `.toml`, `.yaml`, `.sh`, `.sql`).
    let probe_body = json!({
        "size": 1,
        "_source": false,
        "query": {
            "bool": {
                "filter": [fts_terms_disjunction("ax_format", CODE_FORMATS)]
            }
        }
    });
    let has_code_doc = client
        .post_search_json(&path, &probe_body, Duration::from_secs(3))
        .ok()
        .and_then(|v| {
            v.pointer("/hits/hits")
                .and_then(Value::as_array)
                .map(|a| !a.is_empty())
        })
        .unwrap_or(true);
    (hashes, has_code_doc)
}

fn scan_sources_symbols_parallel(
    client: &ReadOnlyHttpClient,
    tasks: &[(usize, Vec<String>, bool)],
) -> Vec<(usize, Vec<u64>, bool)> {
    let worker_count = tasks.len().clamp(1, 4);
    if worker_count <= 1 {
        return tasks
            .iter()
            .map(|(pos, idxs, uses_code)| {
                let (h, c) = scan_single_source_symbols(client, idxs, *uses_code);
                (*pos, h, c)
            })
            .collect();
    }
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let results_mutex = std::sync::Mutex::new(Vec::with_capacity(tasks.len()));
    std::thread::scope(|s| {
        for _ in 0..worker_count {
            s.spawn(|| loop {
                let cur = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((pos, idxs, uses_code)) = tasks.get(cur) else {
                    break;
                };
                let (hashes, has_code) = scan_single_source_symbols(client, idxs, *uses_code);
                if let Ok(mut guard) = results_mutex.lock() {
                    guard.push((*pos, hashes, has_code));
                }
            });
        }
    });
    results_mutex.into_inner().unwrap_or_default()
}

fn hit_dedup_key(hit: &SearchHit) -> (String, String) {
    if hit.lines.is_empty() {
        (
            hit.abs_path.clone(),
            format!("doc:{}:{:?}", hit.doc_id, hit.page),
        )
    } else {
        (hit.abs_path.clone(), hit.lines.clone())
    }
}

/// Deterministic `<20 µs` in-process Rust reranker and `(abs_path, lines)` deduplicator.
/// Scores exact/case-insensitive query and token matches in `title`, `ax_path` filename, and
/// path components without index-wide FST `*wildcard*` scans.
pub(crate) fn rerank_and_dedup_hits(
    hits: Vec<SearchHit>,
    query: &str,
    info: &QueryAnalysis,
    limit: usize,
) -> Vec<SearchHit> {
    if hits.is_empty() {
        return hits;
    }
    let q_low = query.trim().to_lowercase();
    let q_has_text = q_low.chars().count() >= 2;
    let uni_low: Vec<String> = info
        .unicode_terms
        .iter()
        .take(8)
        .map(|t| t.to_lowercase())
        .collect();

    let mut scored: Vec<SearchHit> = hits
        .into_iter()
        .map(|mut h| {
            let mut bonus = 0.0_f64;
            let title_low = h.title.to_lowercase();
            let snippet_low = h.snippet.to_lowercase();
            let path_low = h.rel_path.replace('\\', "/").to_lowercase();
            let fname_low = path_low.rsplit('/').next().unwrap_or(&path_low);
            let stem_low = fname_low
                .rsplit_once('.')
                .map_or(fname_low, |(stem, _)| stem);

            if q_has_text {
                if title_low == q_low || stem_low == q_low || fname_low == q_low {
                    bonus += 6.0;
                } else {
                    if title_low.contains(&q_low) {
                        bonus += 3.5;
                    }
                    if fname_low.contains(&q_low) {
                        bonus += 3.0;
                    } else if path_low.contains(&q_low) {
                        bonus += 1.5;
                    }
                }
            }

            let mut covered_concepts = 0usize;
            let mut title_concept_hits = 0usize;
            let mut path_concept_hits = 0usize;

            for tok in &uni_low {
                let mut matched_here = false;
                let mut hit_title = false;
                let mut hit_path = false;
                if title_low == *tok || stem_low == *tok {
                    bonus += 2.5;
                    matched_here = true;
                    hit_title = true;
                } else if title_low.contains(tok.as_str()) {
                    bonus += 1.5;
                    matched_here = true;
                    hit_title = true;
                }
                if fname_low.contains(tok.as_str()) {
                    bonus += 1.5;
                    matched_here = true;
                    hit_path = true;
                } else if path_low.contains(tok.as_str()) {
                    bonus += 0.75;
                    matched_here = true;
                    hit_path = true;
                }
                if snippet_low.contains(tok.as_str()) {
                    matched_here = true;
                }
                if !matched_here || (!hit_title && !hit_path) {
                    if let Some((_, syns)) = info
                        .unicode_synonyms
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(tok))
                    {
                        for s in syns {
                            let sl = s.to_lowercase();
                            if !hit_title && title_low.contains(&sl) {
                                hit_title = true;
                                matched_here = true;
                            }
                            if !hit_path && path_low.contains(&sl) {
                                hit_path = true;
                                matched_here = true;
                            }
                            if !matched_here && snippet_low.contains(&sl) {
                                matched_here = true;
                            }
                        }
                    }
                }
                if hit_title {
                    title_concept_hits += 1;
                }
                if hit_path {
                    path_concept_hits += 1;
                }
                if matched_here {
                    covered_concepts += 1;
                }
            }

            for cg in info.clause_groups.iter().take(4) {
                if cg.iter().any(|v| h.title.contains(v.as_str())) {
                    bonus += 2.5;
                    title_concept_hits += 1;
                    covered_concepts += 1;
                } else if cg.iter().any(|v| h.snippet.contains(v.as_str())) {
                    bonus += 1.5;
                    covered_concepts += 1;
                }
            }

            if info.cjk_concept_groups.is_empty() {
                for cw in info.cjk_words.iter().take(6) {
                    let mut hit_cw = false;
                    for v in cjk_variants(cw) {
                        if h.title.contains(v.as_str()) {
                            bonus += 1.5;
                            title_concept_hits += 1;
                            hit_cw = true;
                            break;
                        }
                    }
                    for v in cjk_variants(cw) {
                        if h.rel_path.contains(v.as_str()) {
                            bonus += 1.5;
                            path_concept_hits += 1;
                            hit_cw = true;
                            break;
                        }
                    }
                    if hit_cw {
                        covered_concepts += 1;
                    }
                }
            } else {
                for cg in info.cjk_concept_groups.iter().take(6) {
                    let mut in_title = false;
                    let mut in_path = false;
                    let mut in_snippet = false;
                    for v in cg {
                        let vl = v.to_lowercase();
                        if !in_title && title_low.contains(&vl) {
                            in_title = true;
                        }
                        if !in_path && path_low.contains(&vl) {
                            in_path = true;
                        }
                        if !in_snippet && snippet_low.contains(&vl) {
                            in_snippet = true;
                        }
                    }
                    if in_title {
                        bonus += 2.5;
                        title_concept_hits += 1;
                    }
                    if in_path {
                        bonus += 2.0;
                        path_concept_hits += 1;
                    }
                    if in_title || in_path || in_snippet {
                        covered_concepts += 1;
                    }
                }
            }

            if covered_concepts >= 2 {
                bonus += (covered_concepts as f64) * 3.0;
            }
            let scale_mult = (title_concept_hits.min(3) as f64) * 0.22
                + (path_concept_hits.min(2) as f64) * 0.12
                + (covered_concepts.saturating_sub(1).min(3) as f64) * 0.10;
            bonus += h.score.abs() * scale_mult;

            h.score = ((h.score + bonus) * 1000.0).round() / 1000.0;
            h
        })
        .collect();

    scored.sort_by(|a, b| b.score.total_cmp(&a.score));

    let mut seen: HashSet<(String, String)> = HashSet::with_capacity(scored.len());
    let mut out = Vec::with_capacity(scored.len().min(limit));
    for h in scored {
        if out.len() >= limit {
            break;
        }
        if seen.insert(hit_dedup_key(&h)) {
            out.push(h);
        }
    }
    out
}

/// Fuse multiple ranked `SearchHit` lists using Reciprocal Rank Fusion
/// (`score = sum(1.0 / (60.0 + rank))`, 1-based rank) and deduplicate by `(abs_path, lines, doc_id)`.
pub(crate) fn fuse_rrf_hit_lists(lists: &[Vec<SearchHit>], limit: usize) -> Vec<SearchHit> {
    let mut acc: HashMap<(String, String), (f64, usize, SearchHit)> = HashMap::new();
    let mut insertion_seq = 0usize;
    for list in lists {
        for (idx, hit) in list.iter().enumerate() {
            let rrf = 1.0 / (60.0 + (idx + 1) as f64);
            let key = hit_dedup_key(hit);
            if let Some((score_sum, _, existing)) = acc.get_mut(&key) {
                *score_sum += rrf;
                if existing.cite.is_none() && hit.cite.is_some() {
                    existing.cite.clone_from(&hit.cite);
                }
            } else {
                acc.insert(key, (rrf, insertion_seq, hit.clone()));
                insertion_seq += 1;
            }
        }
    }
    let mut merged: Vec<(f64, usize, SearchHit)> = acc.into_values().collect();
    merged.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    merged
        .into_iter()
        .take(limit)
        .map(|(rrf_score, _, mut h)| {
            h.score = (rrf_score * 1000.0).round() / 1000.0;
            h
        })
        .collect()
}

pub(crate) fn parse_line_range(lines: &str) -> Option<(usize, usize)> {
    let trimmed = lines.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((a, b)) = trimmed.split_once('-') {
        let start = a.trim().parse::<usize>().ok().filter(|&n| n > 0)?;
        let end = b.trim().parse::<usize>().ok().filter(|&n| n > 0)?;
        Some((start, end.max(start)))
    } else {
        let line = trimmed.parse::<usize>().ok().filter(|&n| n > 0)?;
        Some((line, line))
    }
}

fn extract_passage_code_block(rendered: &str) -> Option<String> {
    let (_, after_header) = rendered.split_once("\n```\n")?;
    let body = after_header
        .strip_suffix("\n```\n")
        .or_else(|| after_header.strip_suffix("```\n"))
        .unwrap_or(after_header)
        .trim_end_matches('\n');
    (!body.is_empty()).then(|| body.to_string())
}

/// Attach bounded surrounding lines `[start - context_lines ..= end + context_lines]` to each
/// surviving hit strictly through `cfg.read_passage` (enforcing `allow_passage_read`, canonical
/// root confinement, `O_NOFOLLOW | O_NONBLOCK`, `BUILTIN_SECRET_EXCLUDES`, and overlapping-source
/// deny-wins rules — never raw `fs::read_to_string`).
pub(crate) fn attach_hit_contexts(hits: &mut [SearchHit], cfg: &KbConfig, context_lines: usize) {
    let radius = context_lines.min(25);
    if radius == 0 || !cfg.allow_passage_read {
        return;
    }
    for hit in hits.iter_mut() {
        if hit.abs_path.is_empty()
            || cfg
                .match_index_owner(&hit.index)
                .is_none_or(|o| o.key != hit.target_key)
        {
            continue;
        }
        let Some((start, end)) = parse_line_range(&hit.lines) else {
            continue;
        };
        let ctx_start = start.saturating_sub(radius).max(1);
        let ctx_end = end.saturating_add(radius);
        if let Ok(passage) = cfg.read_passage(Path::new(&hit.abs_path), ctx_start, Some(ctx_end)) {
            hit.context = extract_passage_code_block(&passage);
        }
    }
}

pub(crate) fn format_hit_location(hit: &SearchHit) -> String {
    let base = if hit.abs_path.is_empty() {
        &hit.rel_path
    } else {
        &hit.abs_path
    };
    if let Some(p) = hit.page {
        let mut parts = vec![match hit.pdf_pages_total {
            Some(tot) => format!("p.{p}/{tot}"),
            None => format!("p.{p}"),
        }];
        if !hit.lines.is_empty() {
            parts.push(format!("L{}", hit.lines));
        }
        format!("{base} ({})", parts.join(" · "))
    } else if !hit.lines.is_empty() {
        format!("{base}:{}", hit.lines)
    } else {
        base.clone()
    }
}

struct RoutedSearchTargets {
    all_indices: Vec<String>,
    sem_indices: Vec<String>,
    non_sem_indices: Vec<String>,
    /// Non-primary tabular sidecar indices (neither `{prefix}-docs` nor `{prefix}-code`)
    /// owned by `allowed_sources` when `scope != "code"`.
    sidecar_indices: Vec<String>,
    used_concrete: bool,
}

fn resolve_routed_search_targets(
    cfg: &KbConfig,
    allowed_sources: &[&SourceConfig],
    scope: &str,
    router: Option<&IndexRouter>,
) -> RoutedSearchTargets {
    let Some(rt) = router.filter(|r| {
        r.populated
            && r.endpoint_url == cfg.endpoint.raw_url
            && r.entries.len() == cfg.sources.len()
    }) else {
        let patterns = wildcard_patterns_for_sources(cfg, allowed_sources, allowed_sources);
        return RoutedSearchTargets {
            all_indices: patterns,
            sem_indices: Vec::new(),
            non_sem_indices: Vec::new(),
            sidecar_indices: Vec::new(),
            used_concrete: false,
        };
    };

    let code_only = scope == "code";
    let mut all_indices = Vec::new();
    let mut sem_indices = Vec::new();
    let mut non_sem_indices = Vec::new();
    let mut sidecar_indices = Vec::new();
    let mut fallback_sources: Vec<&SourceConfig> = Vec::new();
    let mut has_any_concrete = false;

    for allowed in allowed_sources {
        let Some(src_idx) = cfg.sources.iter().position(|s| s.key == allowed.key) else {
            continue;
        };
        let Some(entry) = rt.entries.get(src_idx) else {
            fallback_sources.push(allowed);
            continue;
        };
        if code_only && entry.symbols_scanned && !rt.source_has_code(src_idx) {
            continue;
        }
        let owned_concrete: Vec<String> = entry
            .concrete_indices
            .iter()
            .filter(|idx| {
                cfg.match_index_owner(idx)
                    .is_some_and(|owner| owner.key == allowed.key)
            })
            .cloned()
            .collect();
        let selected =
            select_concrete_indices_for_prefix(&entry.prefix, &owned_concrete, code_only);
        if selected.is_empty() {
            // P2-5: an allowed source with no known concrete indices yet falls back to its own
            // `{prefix}-*` wildcard instead of being skipped for up to 120s.
            fallback_sources.push(allowed);
            continue;
        }
        has_any_concrete = true;
        let docs_idx = format!("{}-docs", entry.prefix);
        let code_idx = format!("{}-code", entry.prefix);
        for idx_name in selected {
            if !all_indices.contains(&idx_name) {
                all_indices.push(idx_name.clone());
            }
            if !code_only
                && idx_name != docs_idx
                && idx_name != code_idx
                && (!entry.is_mapping_verified() || entry.is_index_keyword_only(&idx_name))
                && !sidecar_indices.contains(&idx_name)
            {
                sidecar_indices.push(idx_name.clone());
            }
            // P1-2: if `/_mapping` failed for this source (`MappingProbeState::Unknown`), keep it in
            // `sem_indices` so `hybrid` can still be attempted with existing HTTP 400 fallback.
            let try_sem = !entry.is_mapping_verified() || entry.is_index_semantic(&idx_name);
            if try_sem {
                if !sem_indices.contains(&idx_name) {
                    sem_indices.push(idx_name);
                }
            } else if !non_sem_indices.contains(&idx_name) {
                non_sem_indices.push(idx_name);
            }
        }
    }

    if !fallback_sources.is_empty() {
        let fb_patterns = wildcard_patterns_for_sources(cfg, &fallback_sources, allowed_sources);
        for pat in fb_patterns {
            if !all_indices.contains(&pat) {
                all_indices.push(pat.clone());
            }
            if has_any_concrete && !non_sem_indices.contains(&pat) {
                non_sem_indices.push(pat);
            }
        }
    }

    if all_indices.is_empty() {
        let patterns = wildcard_patterns_for_sources(cfg, allowed_sources, allowed_sources);
        return RoutedSearchTargets {
            all_indices: patterns,
            sem_indices: Vec::new(),
            non_sem_indices: Vec::new(),
            sidecar_indices: Vec::new(),
            used_concrete: false,
        };
    }

    RoutedSearchTargets {
        all_indices,
        sem_indices,
        non_sem_indices,
        sidecar_indices,
        used_concrete: has_any_concrete,
    }
}

/// Query keyword-mapped tabular sidecars (e.g. CSV indices whose `title`/`text` are `keyword`
/// rather than analyzed `text`) in batches of 32 when `scope == "all"`. Every returned hit still
/// passes through `normalize_hits` (P0-1 owner check + P0-2 secret/traversal firewall).
fn query_sidecar_wildcard_hits(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    sidecar_indices: &[String],
    allowed_sources: &[&SourceConfig],
    info: &QueryAnalysis,
    req: &SearchRequest<'_>,
) -> (Vec<SearchHit>, u64, u64) {
    if sidecar_indices.is_empty() {
        return (Vec::new(), 0, 0);
    }
    let Some(body) = build_sidecar_wildcard_body(req.query.trim(), info, req.limit, "all") else {
        return (Vec::new(), 0, 0);
    };
    let timeout = Duration::from_secs(10);
    let mut hits = Vec::new();
    let mut total_acc = 0u64;
    let mut max_took = 0u64;
    for chunk in sidecar_indices.chunks(32) {
        let path = format!(
            "/{}/_search?strict_unknown_fields=false&ignore_unavailable=true",
            chunk.join(",")
        );
        if let Ok(raw) = client.post_search_json(&path, &body, timeout) {
            max_took = max_took.max(raw.get("took").and_then(Value::as_u64).unwrap_or(0));
            let chunk_hits = normalize_hits(&raw, cfg, allowed_sources, req.max_chars);
            if !chunk_hits.is_empty() {
                let raw_tot = raw
                    .pointer("/hits/total/value")
                    .and_then(Value::as_u64)
                    .unwrap_or(chunk_hits.len() as u64);
                total_acc = total_acc.saturating_add(raw_tot.max(chunk_hits.len() as u64));
                hits.extend(chunk_hits);
            }
        }
    }
    (hits, total_acc, max_took)
}

fn merge_unique_hits(primary: &mut Vec<SearchHit>, extra: Vec<SearchHit>) {
    if extra.is_empty() {
        return;
    }
    let mut seen: HashSet<(String, String)> = primary.iter().map(hit_dedup_key).collect();
    for hit in extra {
        if seen.insert(hit_dedup_key(&hit)) {
            primary.push(hit);
        }
    }
}

struct SearchLegParams<'a> {
    q: &'a str,
    scope: &'a str,
    info: &'a QueryAnalysis,
    allowed_sources: &'a [&'a SourceConfig],
    search_path: &'a str,
    initial_mode: &'a str,
    allow_wildcard_fallback: bool,
}

struct SearchLegOutcome {
    raw: Value,
    initial_raw_fallback: Option<Value>,
    hits: Vec<SearchHit>,
    mode_used: String,
    fuzzy_used: bool,
    anchor_relaxed: bool,
}

fn execute_search_leg_on_path(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    req: &SearchRequest<'_>,
    params: &SearchLegParams<'_>,
) -> Result<SearchLegOutcome, String> {
    let timeout = Duration::from_secs(30);
    let mut mode_used = params.initial_mode.to_string();

    let run = |use_mode: &str, require_anchors: bool, fuzzy: bool| {
        let body = build_search_body(
            params.q,
            params.info,
            req.limit,
            use_mode,
            params.scope,
            require_anchors,
            fuzzy,
        );
        client.post_search_json(params.search_path, &body, timeout)
    };

    let active_start_mode = if mode_used == "bm25_fallback" {
        "bm25"
    } else {
        mode_used.as_str()
    };
    let mut raw = match run(active_start_mode, true, false) {
        Ok(v) => v,
        Err(e) if active_start_mode == "hybrid" && e.status == 400 => {
            mode_used = "bm25_fallback".to_string();
            run("bm25", true, false).map_err(|err| err.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };

    let mut hits = normalize_hits(&raw, cfg, params.allowed_sources, req.max_chars);
    let anchor_count = params.info.unicode_terms.len() + params.info.clause_groups.len();
    let has_cjk_units = !params.info.cjk_words.is_empty() || !params.info.bigram_groups.is_empty();
    let can_relax = anchor_count >= 2
        || (anchor_count >= 1 && has_cjk_units)
        || params.info.cjk_words.len() >= 2;
    let has_fuzzy_eligible =
        cfg.enable_fuzzy_fallback
            && params.info.unicode_terms.iter().any(|t| {
                t.chars().count() >= 4 && t.chars().all(|c| c.is_alphanumeric() || c == '_')
            });
    let active_mode = if mode_used == "bm25_fallback" {
        "bm25"
    } else {
        mode_used.as_str()
    };

    let has_structural = params
        .info
        .unicode_terms
        .iter()
        .any(|t| is_structural_identifier_anchor(t))
        || !params.info.clause_groups.is_empty();
    let mut anchor_relaxed = false;
    let mut fuzzy_used = false;
    let mut initial_raw_fallback: Option<Value> = None;
    if hits.is_empty() && can_relax {
        anchor_relaxed = true;
        fuzzy_used = has_fuzzy_eligible;
        if let Ok(r2) = run(active_mode, false, has_fuzzy_eligible) {
            initial_raw_fallback = Some(std::mem::replace(&mut raw, r2));
            hits = normalize_hits(&raw, cfg, params.allowed_sources, req.max_chars);
        }
    } else if hits.is_empty() && has_fuzzy_eligible {
        fuzzy_used = true;
        if let Ok(r2) = run(active_mode, true, true) {
            initial_raw_fallback = Some(std::mem::replace(&mut raw, r2));
            hits = normalize_hits(&raw, cfg, params.allowed_sources, req.max_chars);
        }
    } else if !hits.is_empty()
        && hits.len() < req.limit.min(3)
        && !has_structural
        && params.info.cjk_concept_groups.len() >= 2
    {
        let bf_body = build_cjk_sparse_backfill_body(
            params.q,
            params.info,
            req.limit,
            active_mode,
            params.scope,
        );
        if let Ok(r_bf) = client.post_search_json(params.search_path, &bf_body, timeout) {
            let bf_hits = normalize_hits(&r_bf, cfg, params.allowed_sources, req.max_chars);
            if !bf_hits.is_empty() {
                let max_bf = bf_hits.iter().map(|h| h.score).fold(0.0_f64, f64::max);
                let strict_floor = max_bf * 1.45 + 30.0;
                for sh in &mut hits {
                    if sh.score < strict_floor {
                        sh.score = strict_floor + sh.score * 0.01;
                    }
                }
                let mut seen: HashSet<(String, String)> = hits.iter().map(hit_dedup_key).collect();
                let mut added = false;
                for bh in bf_hits {
                    if seen.insert(hit_dedup_key(&bh)) {
                        hits.push(bh);
                        added = true;
                    }
                }
                if added {
                    anchor_relaxed = true;
                    if let Some(bf_tot) = r_bf.pointer("/hits/total/value").and_then(Value::as_u64)
                    {
                        let cur_tot = raw
                            .pointer("/hits/total/value")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        if bf_tot > cur_tot {
                            if let Some(tot_obj) = raw
                                .pointer_mut("/hits/total")
                                .and_then(Value::as_object_mut)
                            {
                                tot_obj.insert("value".to_string(), json!(bf_tot));
                            }
                        }
                    }
                }
            }
        }
    }

    // Lightweight filename/title wildcard fallback ONLY when primary FTS returns 0 hits,
    // `enable_fuzzy_fallback` is active, and query is a compact filename/path token.
    if hits.is_empty()
        && params.allow_wildcard_fallback
        && cfg.enable_fuzzy_fallback
        && !has_cjk_units
        && (1..=2).contains(&params.info.unicode_terms.len())
        && (params.q.contains('/') || params.q.contains('.'))
    {
        let wc_body = build_wildcard_fallback_body(params.q, params.info, req.limit, params.scope);
        if let Ok(r3) = client.post_search_json(params.search_path, &wc_body, timeout) {
            let wc_hits = normalize_hits(&r3, cfg, params.allowed_sources, req.max_chars);
            if !wc_hits.is_empty() {
                raw = r3;
                hits = wc_hits;
            }
        }
    }

    Ok(SearchLegOutcome {
        raw,
        initial_raw_fallback,
        hits,
        mode_used,
        fuzzy_used,
        anchor_relaxed,
    })
}

#[cfg(test)]
pub(crate) fn execute_search(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    req: &SearchRequest<'_>,
) -> Result<SearchResponse, String> {
    execute_search_routed(cfg, client, req, None)
}

pub(crate) fn execute_search_routed(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    req: &SearchRequest<'_>,
    router: Option<&IndexRouter>,
) -> Result<SearchResponse, String> {
    let q = req.query.trim();
    if q.is_empty() {
        return Err("Query must not be empty".to_string());
    }
    if q.chars().count() > MAX_QUERY_CHARS || q.len() > MAX_QUERY_BYTES {
        return Err(format!(
            "Query exceeds safety limit (max {MAX_QUERY_CHARS} chars / {MAX_QUERY_BYTES} bytes)"
        ));
    }
    let scope = match req.scope {
        "docs" | "code" | "all" => req.scope,
        _ => cfg.default_scope.as_str(),
    };
    let sources = resolve_prefixes(cfg, req.target, req.group, req.include_non_default)?;
    if sources.is_empty() {
        return Ok(SearchResponse {
            query: q.to_string(),
            scope: scope.to_string(),
            group: req.group.unwrap_or("all").to_string(),
            mode_used: req.mode.to_string(),
            took_ms: 0,
            total: 0,
            fuzzy_used: false,
            anchor_relaxed: false,
            pinyin_corrections: Vec::new(),
            hits: Vec::new(),
            zero_hits_reason: None,
        });
    }

    let info = analyze_query(q, cfg);
    let targets = resolve_routed_search_targets(cfg, &sources, scope, router);

    // Heterogeneous `hybrid` split: when `IndexRouter` knows some concrete indices have
    // `semantic_text` and others have pure `text`, split into concurrent `hybrid` (semantic
    // indices) + `bm25` (pure-text indices) legs and fuse via RRF so neither HTTP 400s nor
    // starves pure-text knowledge bases. When 0 target indices have `semantic_text`, skip the
    // guaranteed-400 `hybrid` round-trip and execute `bm25` directly (`mode_used = "bm25_fallback"`).
    if req.mode == "hybrid"
        && targets.used_concrete
        && !targets.sem_indices.is_empty()
        && !targets.non_sem_indices.is_empty()
    {
        let sem_path = format!(
            "/{}/_search?strict_unknown_fields=false&ignore_unavailable=true",
            targets.sem_indices.join(",")
        );
        let text_path = format!(
            "/{}/_search?strict_unknown_fields=false&ignore_unavailable=true",
            targets.non_sem_indices.join(",")
        );
        let over_limit = req.limit.saturating_mul(2).clamp(8, 30);
        let leg_req = SearchRequest {
            limit: over_limit,
            ..*req
        };
        let (sem_res, text_res, sidecar_res) = std::thread::scope(|s| {
            let h_sem = s.spawn(|| {
                execute_search_leg_on_path(
                    cfg,
                    client,
                    &leg_req,
                    &SearchLegParams {
                        q,
                        scope,
                        info: &info,
                        allowed_sources: &sources,
                        search_path: &sem_path,
                        initial_mode: "hybrid",
                        allow_wildcard_fallback: true,
                    },
                )
            });
            let h_txt = s.spawn(|| {
                execute_search_leg_on_path(
                    cfg,
                    client,
                    &leg_req,
                    &SearchLegParams {
                        q,
                        scope,
                        info: &info,
                        allowed_sources: &sources,
                        search_path: &text_path,
                        initial_mode: "bm25",
                        allow_wildcard_fallback: true,
                    },
                )
            });
            let h_sidecar = (scope == "all" && !targets.sidecar_indices.is_empty()).then(|| {
                s.spawn(|| {
                    query_sidecar_wildcard_hits(
                        cfg,
                        client,
                        &targets.sidecar_indices,
                        &sources,
                        &info,
                        &leg_req,
                    )
                })
            });
            let r_sem = h_sem
                .join()
                .unwrap_or_else(|_| Err("hybrid semantic worker panicked".to_string()));
            let r_txt = h_txt
                .join()
                .unwrap_or_else(|_| Err("hybrid text worker panicked".to_string()));
            let r_sc = h_sidecar
                .and_then(|h| h.join().ok())
                .unwrap_or_else(|| (Vec::new(), 0, 0));
            (r_sem, r_txt, r_sc)
        });
        let sem_out = sem_res?;
        let mut txt_out = text_res?;
        let (sc_hits, sc_total, sc_took) = sidecar_res;
        merge_unique_hits(&mut txt_out.hits, sc_hits);
        let reranked_sem = rerank_and_dedup_hits(sem_out.hits, q, &info, over_limit);
        let reranked_txt = rerank_and_dedup_hits(txt_out.hits, q, &info, over_limit);
        let fused = fuse_rrf_hit_lists(&[reranked_sem, reranked_txt], req.limit);
        let took_sem = sem_out.raw.get("took").and_then(Value::as_u64).unwrap_or(0);
        let took_txt = txt_out.raw.get("took").and_then(Value::as_u64).unwrap_or(0);
        let tot_sem = sem_out
            .raw
            .pointer("/hits/total/value")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let tot_txt = txt_out
            .raw
            .pointer("/hits/total/value")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let total = if fused.is_empty() {
            0
        } else {
            tot_sem
                .saturating_add(tot_txt)
                .saturating_add(sc_total)
                .max(fused.len() as u64)
        };
        let mode_used = if sem_out.mode_used == "bm25_fallback" {
            "bm25_fallback".to_string()
        } else {
            "hybrid".to_string()
        };
        return Ok(SearchResponse {
            query: q.to_string(),
            scope: scope.to_string(),
            group: req.group.unwrap_or("all").to_string(),
            mode_used,
            took_ms: took_sem.max(took_txt).max(sc_took),
            total,
            fuzzy_used: sem_out.fuzzy_used || txt_out.fuzzy_used,
            anchor_relaxed: sem_out.anchor_relaxed || txt_out.anchor_relaxed,
            pinyin_corrections: info.pinyin_corrections,
            hits: fused,
            zero_hits_reason: None,
        });
    }

    let initial_mode =
        if req.mode == "hybrid" && targets.used_concrete && targets.sem_indices.is_empty() {
            "bm25_fallback"
        } else {
            req.mode
        };
    let index_pattern = targets.all_indices.join(",");
    let search_path =
        format!("/{index_pattern}/_search?strict_unknown_fields=false&ignore_unavailable=true");

    let (mut leg_out, (sc_hits, sc_total, sc_took)) =
        if scope == "all" && targets.used_concrete && !targets.sidecar_indices.is_empty() {
            let (leg_res, sc_res) = std::thread::scope(|s| {
                let h_leg = s.spawn(|| {
                    execute_search_leg_on_path(
                        cfg,
                        client,
                        req,
                        &SearchLegParams {
                            q,
                            scope,
                            info: &info,
                            allowed_sources: &sources,
                            search_path: &search_path,
                            initial_mode,
                            allow_wildcard_fallback: targets.used_concrete,
                        },
                    )
                });
                let h_sc = s.spawn(|| {
                    query_sidecar_wildcard_hits(
                        cfg,
                        client,
                        &targets.sidecar_indices,
                        &sources,
                        &info,
                        req,
                    )
                });
                let r_leg = h_leg
                    .join()
                    .unwrap_or_else(|_| Err("search worker panicked".to_string()));
                let r_sc = h_sc.join().unwrap_or_else(|_| (Vec::new(), 0, 0));
                (r_leg, r_sc)
            });
            (leg_res?, sc_res)
        } else {
            let leg = execute_search_leg_on_path(
                cfg,
                client,
                req,
                &SearchLegParams {
                    q,
                    scope,
                    info: &info,
                    allowed_sources: &sources,
                    search_path: &search_path,
                    initial_mode,
                    allow_wildcard_fallback: targets.used_concrete,
                },
            )?;
            (leg, (Vec::new(), 0, 0))
        };

    merge_unique_hits(&mut leg_out.hits, sc_hits);
    let hits = rerank_and_dedup_hits(leg_out.hits, q, &info, req.limit);
    let took_ms = leg_out
        .raw
        .get("took")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .max(sc_took);
    let raw_total = leg_out
        .raw
        .pointer("/hits/total/value")
        .and_then(Value::as_u64)
        .unwrap_or(0)
        .saturating_add(sc_total);
    let total = if hits.is_empty() {
        0
    } else {
        raw_total.max(hits.len() as u64)
    };
    let zero_hits_reason = if hits.is_empty() && raw_total == 0 {
        extract_zero_hits_diagnostic(&leg_out.raw, cfg, &sources, scope).or_else(|| {
            leg_out
                .initial_raw_fallback
                .as_ref()
                .and_then(|r1| extract_zero_hits_diagnostic(r1, cfg, &sources, scope))
        })
    } else {
        None
    };

    Ok(SearchResponse {
        query: q.to_string(),
        scope: scope.to_string(),
        group: req.group.unwrap_or("all").to_string(),
        mode_used: leg_out.mode_used,
        took_ms,
        total,
        fuzzy_used: leg_out.fuzzy_used,
        anchor_relaxed: leg_out.anchor_relaxed,
        pinyin_corrections: info.pinyin_corrections,
        hits,
        zero_hits_reason,
    })
}

pub(crate) const MAX_BATCH_QUERIES: usize = 6;
pub(crate) const MAX_BATCH_SYMBOLS: usize = 8;

/// Execute 1..=6 search queries concurrently over the Keep-Alive client pool, fuse results via
/// Reciprocal Rank Fusion (`score = sum(1.0 / (60.0 + rank))`), and optionally attach bounded
/// `context_lines` (`0..=25`) strictly through `cfg.read_passage`.
pub(crate) fn execute_search_batch(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    queries: &[String],
    base_req: &SearchRequest<'_>,
    context_lines: usize,
    router: Option<&IndexRouter>,
) -> Result<SearchResponse, String> {
    let cleaned: Vec<&str> = queries
        .iter()
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Err("Query must not be empty".to_string());
    }
    if cleaned.len() > MAX_BATCH_QUERIES {
        return Err(format!(
            "Too many queries in batch (got {}, max {MAX_BATCH_QUERIES})",
            cleaned.len()
        ));
    }
    if let Some(&only) = cleaned.first().filter(|_| cleaned.len() == 1) {
        let single_req = SearchRequest {
            query: only,
            ..*base_req
        };
        let mut resp = execute_search_routed(cfg, client, &single_req, router)?;
        attach_hit_contexts(&mut resp.hits, cfg, context_lines);
        return Ok(resp);
    }

    let started = Instant::now();
    let per_leg_limit = base_req.limit.saturating_mul(2).clamp(8, 30);
    let results: Vec<Result<SearchResponse, String>> = std::thread::scope(|s| {
        let handles: Vec<_> = cleaned
            .iter()
            .map(|&q_str| {
                s.spawn(move || {
                    let leg_req = SearchRequest {
                        query: q_str,
                        limit: per_leg_limit,
                        ..*base_req
                    };
                    execute_search_routed(cfg, client, &leg_req, router)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("batch search worker panicked".to_string()))
            })
            .collect()
    });

    let mut hit_lists: Vec<Vec<SearchHit>> = Vec::with_capacity(results.len());
    let mut pinyin_corrections: Vec<PinyinCorrection> = Vec::new();
    let mut fuzzy_used = false;
    let mut anchor_relaxed = false;
    let mut total_sum = 0u64;
    let mut mode_used = base_req.mode.to_string();
    let mut first_diag: Option<ZeroHitsDiagnostic> = None;
    let mut scope_out = base_req.scope.to_string();
    let mut group_out = base_req.group.unwrap_or("all").to_string();

    for res in results {
        let sub = res?;
        scope_out = sub.scope;
        group_out = sub.group;
        if sub.mode_used == "bm25_fallback" {
            mode_used = "bm25_fallback".to_string();
        }
        fuzzy_used |= sub.fuzzy_used;
        anchor_relaxed |= sub.anchor_relaxed;
        total_sum = total_sum.saturating_add(sub.total);
        for c in sub.pinyin_corrections {
            if !pinyin_corrections.contains(&c) {
                pinyin_corrections.push(c);
            }
        }
        if first_diag.is_none() {
            first_diag = sub.zero_hits_reason;
        }
        hit_lists.push(sub.hits);
    }

    let mut fused = fuse_rrf_hit_lists(&hit_lists, base_req.limit);
    attach_hit_contexts(&mut fused, cfg, context_lines);
    let zero_hits_reason = if fused.is_empty() { first_diag } else { None };
    let total = if fused.is_empty() {
        0
    } else {
        total_sum.max(fused.len() as u64)
    };

    Ok(SearchResponse {
        query: cleaned.join(" | "),
        scope: scope_out,
        group: group_out,
        mode_used,
        took_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        total,
        fuzzy_used,
        anchor_relaxed,
        pinyin_corrections,
        hits: fused,
        zero_hits_reason,
    })
}

pub(crate) fn fetch_status(cfg: &KbConfig, client: &ReadOnlyHttpClient) -> EngineStatus {
    fetch_status_with_timeouts(cfg, client, STATUS_HEALTH_TIMEOUT, STATUS_INDICES_TIMEOUT)
}

/// Fast single-round-trip status fetch for persistent MCP server state (tries `/_cat/indices`
/// directly over Keep-Alive, falling back to `health_check` only on error so fail-closed
/// `indices_error` reporting stays identical to `fetch_status_with_timeouts`).
pub(crate) fn fetch_status_fast(cfg: &KbConfig, client: &ReadOnlyHttpClient) -> EngineStatus {
    let (ok, indices, indices_error): (bool, Vec<Value>, Option<String>) =
        match client.get_json("/_cat/indices?format=json", STATUS_INDICES_TIMEOUT) {
            Ok(Value::Array(arr)) => (true, arr, None),
            Ok(_) => (
                true,
                Vec::new(),
                Some("unexpected non-array /_cat/indices payload".to_string()),
            ),
            Err(err) => {
                if client.health_check(STATUS_HEALTH_TIMEOUT) {
                    (true, Vec::new(), Some(err))
                } else {
                    (false, Vec::new(), None)
                }
            }
        };
    build_engine_status_from_rows(cfg, client, ok, &indices, indices_error)
}

fn fetch_status_with_timeouts(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    health_timeout: Duration,
    indices_timeout: Duration,
) -> EngineStatus {
    let ok = client.health_check(health_timeout);
    let (indices, indices_error): (Vec<Value>, Option<String>) = if ok {
        match client.get_json("/_cat/indices?format=json", indices_timeout) {
            Ok(Value::Array(arr)) => (arr, None),
            Ok(_) => (
                Vec::new(),
                Some("unexpected non-array /_cat/indices payload".to_string()),
            ),
            Err(err) => (Vec::new(), Some(err)),
        }
    } else {
        (Vec::new(), None)
    };
    build_engine_status_from_rows(cfg, client, ok, &indices, indices_error)
}

fn build_engine_status_from_rows(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    ok: bool,
    indices: &[Value],
    indices_error: Option<String>,
) -> EngineStatus {
    let mut docs_by_owner: HashMap<&str, u64> = HashMap::with_capacity(cfg.sources.len());
    for row in indices {
        let Some(idx_name) = row.get("index").and_then(Value::as_str) else {
            continue;
        };
        let Some(owner) = cfg.match_index_owner(idx_name) else {
            continue;
        };
        let count = row
            .get("docs.count")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .unwrap_or(0);
        let entry = docs_by_owner.entry(owner.key.as_str()).or_insert(0);
        *entry = entry.saturating_add(count);
    }

    let mut total_docs = 0u64;
    let mut sources = Vec::with_capacity(cfg.sources.len());
    for src in &cfg.sources {
        let docs = docs_by_owner.get(src.key.as_str()).copied().unwrap_or(0);
        total_docs = total_docs.saturating_add(docs);
        sources.push(SourceStatus {
            key: src.key.clone(),
            name: src.name.clone(),
            prefix: src.prefix.clone(),
            group: src.group.clone(),
            group_label: cfg.group_label(&src.group).to_string(),
            path: src.path.clone(),
            exists: src.path.is_dir(),
            default_included: src.default_included,
            docs,
        });
    }

    EngineStatus {
        ok,
        url: client.url().to_string(),
        total_docs,
        indices_error,
        sources,
    }
}

pub(crate) fn search_response_to_json(resp: &SearchResponse) -> Value {
    let hits_json: Vec<_> = resp
        .hits
        .iter()
        .map(|h| {
            let mut obj = json!({
                "index": h.index,
                "doc_id": h.doc_id,
                "cite": h.cite,
                "target": h.target_key,
                "target_name": h.target_name,
                "group": h.group,
                "format": h.format,
                "path": h.rel_path,
                "abs_path": h.abs_path,
                "title": h.title,
                "lines": h.lines,
                "page": h.page,
                "pdf_pages_total": h.pdf_pages_total,
                "score": h.score,
                "snippet": h.snippet,
            });
            if let Some(ref ctx) = h.context {
                if let Some(map) = obj.as_object_mut() {
                    map.insert("context".to_string(), json!(ctx));
                }
            }
            obj
        })
        .collect();
    let mut payload = json!({
        "ok": true,
        "query": resp.query,
        "scope": resp.scope,
        "group": resp.group,
        "mode_used": resp.mode_used,
        "took_ms": resp.took_ms,
        "total": resp.total,
        "fuzzy_used": resp.fuzzy_used,
        "anchor_relaxed": resp.anchor_relaxed,
        "pinyin_corrections": resp
            .pinyin_corrections
            .iter()
            .map(|c| json!({"from": c.from, "to": c.to}))
            .collect::<Vec<_>>(),
        "hits": hits_json,
    });
    if let Some(ref diag) = resp.zero_hits_reason {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("zero_hits_reason".to_string(), json!(diag.reason));
            if let Some(ref detail) = diag.detail {
                obj.insert("zero_hits_hint".to_string(), json!(detail));
            }
            if !diag.suggested_prefixes.is_empty() {
                obj.insert(
                    "suggested_prefixes".to_string(),
                    json!(diag.suggested_prefixes),
                );
            }
        }
    }
    payload
}

pub(crate) fn format_search_text(resp: &SearchResponse) -> String {
    if resp.hits.is_empty() {
        let mut out = format!(
            "No matches found for '{}' (scope={}, group={}). Try broadening keywords or scope='all'.",
            resp.query, resp.scope, resp.group
        );
        if let Some(ref diag) = resp.zero_hits_reason {
            out.push_str("\nzero_hits_reason: ");
            out.push_str(&diag.reason);
            if let Some(ref detail) = diag.detail {
                out.push_str(" — ");
                out.push_str(detail);
            }
            if !diag.suggested_prefixes.is_empty() {
                out.push_str("\nsuggested_prefixes: ");
                out.push_str(&diag.suggested_prefixes.join(", "));
            }
        }
        return out;
    }
    let mut notes = Vec::new();
    if !resp.pinyin_corrections.is_empty() {
        let pairs: Vec<String> = resp
            .pinyin_corrections
            .iter()
            .take(3)
            .map(|c| format!("{}→{}", c.from, c.to))
            .collect();
        notes.push(format!("CJK homophone: {}", pairs.join(", ")));
    }
    if resp.fuzzy_used {
        notes.push("fuzzy fallback".to_string());
    }
    if resp.anchor_relaxed {
        notes.push("relaxed anchors".to_string());
    }
    let note_str = if notes.is_empty() {
        String::new()
    } else {
        format!(" [{}]", notes.join("; "))
    };

    let mut lines = vec![format!(
        "Matched {} total (showing {}, {} ms){}:",
        resp.total,
        resp.hits.len(),
        resp.took_ms,
        note_str
    )];
    for (idx, h) in resp.hits.iter().enumerate() {
        let loc = format_hit_location(h);
        let fmt = if h.format.is_empty() {
            String::new()
        } else {
            format!(" [{}]", h.format)
        };
        lines.push(format!(
            "{}. [{}] {}{} (score={:.3})",
            idx + 1,
            h.target_name,
            h.title,
            fmt,
            h.score
        ));
        lines.push(format!("   path: {loc}"));
        if let Some(ref cite) = h.cite {
            lines.push(format!("   cite: {cite}"));
        }
        lines.push(format!("   snippet: {}", h.snippet));
        if let Some(ref ctx) = h.context {
            lines.push("   context:".to_string());
            for ctx_line in ctx.lines() {
                lines.push(format!("   {ctx_line}"));
            }
        }
    }
    lines.join("\n")
}

pub(crate) fn format_status_text(st: &EngineStatus) -> String {
    let header = if !st.ok {
        format!(
            "Engine: {} (offline) · Total indexed passages: {}",
            st.url, st.total_docs
        )
    } else if let Some(ref err) = st.indices_error {
        format!(
            "Engine: {} (online, index stats unavailable: {err})",
            st.url
        )
    } else {
        format!(
            "Engine: {} (online) · Total indexed passages: {}",
            st.url, st.total_docs
        )
    };
    let stats_unavailable = st.ok && st.indices_error.is_some();
    let mut lines = vec![header];
    for s in &st.sources {
        if !s.exists && s.docs == 0 {
            continue;
        }
        let flag = if s.default_included { "" } else { " (opt-in)" };
        let docs_label = if stats_unavailable {
            "unknown docs".to_string()
        } else {
            format!("{} docs", s.docs)
        };
        lines.push(format!(
            "- {} | {} [{}]{} | {} | {}",
            s.key,
            s.name,
            s.group_label,
            flag,
            docs_label,
            s.path.display()
        ));
    }
    lines.join("\n")
}

fn sanitize_filter_token(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '+' | '#'))
    {
        Some(trimmed)
    } else {
        None
    }
}

pub(crate) fn normalize_def_kinds(raw: &str) -> Vec<String> {
    let Some(tok) = sanitize_filter_token(raw) else {
        return Vec::new();
    };
    match tok.as_str() {
        "fn" | "func" | "function" | "def" => {
            vec!["function".to_string(), "method".to_string()]
        }
        "method" => vec!["method".to_string()],
        "struct" | "record" => vec!["struct".to_string()],
        "class" => vec!["class".to_string()],
        "enum" => vec!["enum".to_string()],
        "trait" | "interface" | "protocol" => {
            vec!["trait".to_string(), "interface".to_string()]
        }
        "type" | "typedef" | "alias" | "type_alias" => {
            vec!["type".to_string(), "type_alias".to_string()]
        }
        "const" | "constant" | "static" => vec![
            "const".to_string(),
            "constant".to_string(),
            "static".to_string(),
        ],
        "mod" | "module" | "namespace" => {
            vec!["module".to_string(), "namespace".to_string()]
        }
        _ => vec![tok],
    }
}

pub(crate) fn normalize_def_lang_and_formats(raw: &str) -> Option<(Vec<String>, Vec<String>)> {
    let tok = sanitize_filter_token(raw)?;
    let (langs, fmts): (&[&str], &[&str]) = match tok.as_str() {
        "rs" | "rust" => (&["rust"], &["rs"]),
        "py" | "python" => (&["python"], &["py"]),
        "ts" | "tsx" | "typescript" => (&["typescript", "tsx"], &["ts", "tsx"]),
        "js" | "jsx" | "mjs" | "cjs" | "javascript" => {
            (&["javascript", "jsx"], &["js", "jsx", "mjs", "cjs"])
        }
        "go" | "golang" => (&["go"], &["go"]),
        "c" => (&["c"], &["c", "h"]),
        "cpp" | "c++" | "cxx" | "cc" | "hpp" => (&["cpp", "c++"], &["cpp", "h"]),
        "java" => (&["java"], &["java"]),
        "kt" | "kotlin" => (&["kotlin"], &["kt"]),
        "swift" => (&["swift"], &["swift"]),
        "rb" | "ruby" => (&["ruby"], &["rb"]),
        "php" => (&["php"], &["php"]),
        "cs" | "csharp" | "c#" | "c_sharp" => (&["csharp", "c_sharp"], &["cs"]),
        "sh" | "bash" | "zsh" | "shell" => (&["bash", "sh", "shell"], &["sh", "bash", "zsh"]),
        _ => {
            return Some((vec![tok.clone()], vec![tok]));
        }
    };
    Some((
        langs.iter().map(|s| (*s).to_string()).collect(),
        fmts.iter().map(|s| (*s).to_string()).collect(),
    ))
}

pub(crate) fn clean_symbol_input(raw: &str) -> &str {
    raw.trim()
        .trim_matches('`')
        .trim()
        .trim_end_matches("()")
        .trim()
}

pub(crate) fn split_qualified_symbol(raw: &str) -> (Option<&str>, &str) {
    let cleaned = clean_symbol_input(raw);
    if cleaned.is_empty() || cleaned.chars().any(char::is_whitespace) {
        return (None, cleaned);
    }
    if let Some((qual, mem)) = cleaned.rsplit_once("::") {
        let q = qual.trim();
        let m = mem.trim();
        if !q.is_empty() && !m.is_empty() {
            return (Some(q), m);
        }
    }
    if let Some((qual, mem)) = cleaned.rsplit_once('.') {
        let q = qual.trim();
        let m = mem.trim();
        if !q.is_empty() && !m.is_empty() {
            return (Some(q), m);
        }
    }
    (None, cleaned)
}

fn build_def_filters(kind: Option<&str>, lang: Option<&str>) -> Vec<Value> {
    let mut filters: Vec<Value> = vec![fts_terms_disjunction("ax_format", CODE_FORMATS)];
    if let Some(k) = kind.map(str::trim).filter(|s| !s.is_empty()) {
        let kinds = normalize_def_kinds(k);
        if !kinds.is_empty() {
            filters.push(fts_string_terms_disjunction("kind", &kinds));
        }
    }
    if let Some(l) = lang.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((langs, fmts)) = normalize_def_lang_and_formats(l) {
            filters.push(json!({
                "bool": {
                    "should": [
                        fts_string_terms_disjunction("language", &langs),
                        fts_string_terms_disjunction("ax_format", &fmts)
                    ],
                    "minimum_should_match": 1
                }
            }));
        }
    }
    filters
}

/// Pure FTS exact AST symbol definition query (`term(name) + prefix(ax_locator="code:")`)
/// with zero `QueryNode::Terms` and zero `*wildcard*` clauses (`~2 ms` on 1–2 symbol-routed
/// concrete `-docs` indices, `~25 ms` across 41 code-bearing `-docs` indices).
fn build_def_exact_ast_body(
    symbol: &str,
    kind: Option<&str>,
    lang: Option<&str>,
    fetch_size: usize,
) -> Value {
    let cleaned = clean_symbol_input(symbol);
    let (qualifier, member) = split_qualified_symbol(cleaned);
    let mut name_should = vec![json!({
        "term": { "name": { "value": member, "case_insensitive": true, "boost": 24.0 } }
    })];
    if member != cleaned {
        name_should.push(json!({
            "term": { "name": { "value": cleaned, "case_insensitive": true, "boost": 20.0 } }
        }));
    }
    let mut bonus_should: Vec<Value> = Vec::new();
    if let Some(qual) = qualifier {
        bonus_should.push(json!({
            "match_phrase": { "code": { "query": qual, "boost": 6.0 } }
        }));
        bonus_should.push(json!({
            "match_phrase": { "impl": { "query": qual, "boost": 5.0 } }
        }));
    }

    json!({
        "size": fetch_size,
        "_source": [
            "ax_path",
            "path",
            "ax_format",
            "ax_locator",
            "name",
            "title",
            "kind",
            "language",
            "start_line",
            "end_line",
            "line",
            "code",
            "defs"
        ],
        "query": {
            "bool": {
                "must": [
                    {
                        "bool": {
                            "should": name_should,
                            "minimum_should_match": 1
                        }
                    },
                    {
                        "prefix": { "ax_locator": "code:" }
                    }
                ],
                "should": bonus_should,
                "filter": build_def_filters(kind, lang),
                "must_not": [{ "prefix": { "ax_format": "bak-" } }]
            }
        }
    })
}

pub(crate) fn build_def_body(
    symbol: &str,
    kind: Option<&str>,
    lang: Option<&str>,
    fetch_size: usize,
) -> Value {
    let cleaned = clean_symbol_input(symbol);
    let (qualifier, member) = split_qualified_symbol(cleaned);
    let is_single_ident = !cleaned.chars().any(char::is_whitespace);

    let mut primary_should: Vec<Value> = Vec::new();
    if is_single_ident {
        primary_should.push(json!({
            "term": { "name": { "value": member, "case_insensitive": true, "boost": 24.0 } }
        }));
        if member != cleaned {
            primary_should.push(json!({
                "term": { "name": { "value": cleaned, "case_insensitive": true, "boost": 20.0 } }
            }));
        }
        primary_should.push(json!({
            "match_phrase": { "code": { "query": member, "boost": 10.0 } }
        }));
        primary_should.push(json!({
            "match_phrase": { "defs": { "query": member, "boost": 6.0 } }
        }));
        primary_should.push(json!({
            "multi_match": {
                "query": member,
                "fields": ["code^5", "defs^4", "symbols.name^4", "impl^1.5"],
                "type": "most_fields",
                "operator": "and",
                "lenient": true,
                "boost": 2.5
            }
        }));
    } else {
        primary_should.push(json!({
            "match_phrase": { "code": { "query": cleaned, "boost": 12.0 } }
        }));
        primary_should.push(json!({
            "match_phrase": { "description": { "query": cleaned, "boost": 8.0 } }
        }));
        primary_should.push(json!({
            "match_phrase": { "impl": { "query": cleaned, "boost": 5.0 } }
        }));
        primary_should.push(json!({
            "multi_match": {
                "query": cleaned,
                "fields": ["code^6", "defs^4", "symbols.name^4", "description^3", "impl^2", "body"],
                "type": "most_fields",
                "operator": "and",
                "lenient": true,
                "boost": 3.0
            }
        }));
    }

    let mut bonus_should: Vec<Value> = vec![json!({
        "prefix": { "ax_locator": { "value": "code:", "boost": 8.0 } }
    })];
    if let Some(qual) = qualifier {
        bonus_should.push(json!({
            "match_phrase": { "code": { "query": qual, "boost": 5.0 } }
        }));
        bonus_should.push(json!({
            "match_phrase": { "impl": { "query": qual, "boost": 4.0 } }
        }));
    }

    let filters = build_def_filters(kind, lang);

    json!({
        "size": fetch_size,
        "_source": [
            "ax_path",
            "path",
            "ax_format",
            "ax_locator",
            "name",
            "title",
            "kind",
            "language",
            "start_line",
            "end_line",
            "line",
            "code",
            "defs"
        ],
        "fields": ["_passage"],
        "query": {
            "bool": {
                "must": [{
                    "bool": {
                        "should": primary_should,
                        "minimum_should_match": 1
                    }
                }],
                "should": bonus_should,
                "filter": filters,
                "must_not": [{ "prefix": { "ax_format": "bak-" } }]
            }
        }
    })
}

fn format_code_signature(raw: &str, max_lines: usize, max_chars: usize) -> String {
    let trimmed = raw.trim_matches(|c: char| c == '\n' || c == '\r');
    if trimmed.is_empty() {
        return String::new();
    }
    let mut kept_lines: Vec<&str> = Vec::with_capacity(max_lines);
    let mut total_chars = 0usize;
    let mut truncated = false;
    for (idx, line) in trimmed.lines().enumerate() {
        if idx >= max_lines {
            truncated = true;
            break;
        }
        let clean_line = line.trim_end();
        let next_chars = total_chars + clean_line.chars().count() + usize::from(idx > 0);
        if next_chars > max_chars {
            if kept_lines.is_empty() {
                let cut: String = clean_line
                    .chars()
                    .take(max_chars.saturating_sub(1))
                    .collect();
                return format!("{cut}…");
            }
            truncated = true;
            break;
        }
        kept_lines.push(clean_line);
        total_chars = next_chars;
    }
    let mut out = kept_lines.join("\n");
    if truncated {
        out.push_str("\n...");
    }
    out
}

pub(crate) fn normalize_def_hits(
    raw_resp: &Value,
    cfg: &KbConfig,
    allowed_sources: &[&SourceConfig],
    limit: usize,
) -> Vec<DefHit> {
    let Some(arr) = raw_resp.pointer("/hits/hits").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out: Vec<DefHit> = Vec::with_capacity(arr.len().min(limit));
    let mut seen_locs: HashSet<(String, u64)> = HashSet::with_capacity(arr.len());

    for item in arr {
        if out.len() >= limit {
            break;
        }
        let idx_name = item
            .get("_index")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let doc_id = item
            .get("_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let src = item.get("_source").unwrap_or(&Value::Null);

        let rel_path = src
            .get("ax_path")
            .or_else(|| src.get("path"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        // P0-1 Fail-Closed scope guard: drop definitions from unconfigured or out-of-scope sources.
        let Some(owner) = cfg.match_index_owner(&idx_name) else {
            continue;
        };
        if !allowed_sources.iter().any(|s| s.key == owner.key) {
            continue;
        }
        // P0-2 firewall guard: never leak excluded secret files or traversal paths via definitions.
        if cfg.is_hit_path_blocked(Some(owner), &rel_path) {
            continue;
        }
        let abs_path = if rel_path.is_empty() {
            owner.path.display().to_string()
        } else {
            owner.path.join(&rel_path).display().to_string()
        };
        let target_key = owner.key.clone();
        let target_name = owner.name.clone();
        let group = owner.group.clone();

        let start = src
            .get("start_line")
            .or_else(|| src.get("line"))
            .and_then(Value::as_u64);
        let end = src.get("end_line").and_then(Value::as_u64).or(start);
        let dedup_line = start.unwrap_or(0);
        let dedup_key = (abs_path.clone(), dedup_line);
        if dedup_line > 0 && !seen_locs.insert(dedup_key) {
            continue;
        }

        let lines = match (start, end) {
            (Some(s), Some(e)) if s > 0 && e > 0 && s != e => format!("{s}-{e}"),
            (Some(s), _) if s > 0 => s.to_string(),
            _ => String::new(),
        };

        let passage_val = item.pointer("/fields/_passage/0").filter(|v| {
            !v.get("field")
                .and_then(Value::as_str)
                .is_some_and(is_metadata_only_passage_field)
        });
        let passage_field = passage_val
            .and_then(|v| v.get("field"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let passage_start = passage_val
            .and_then(|v| v.get("start_offset"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
        let passage_end = passage_val
            .and_then(|v| v.get("end_offset"))
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok());
        let passage_text = passage_val
            .and_then(|v| v.as_str().or_else(|| v.get("text").and_then(Value::as_str)))
            .filter(|s| !s.is_empty());

        let src_code = src
            .get("code")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());
        let src_defs = src
            .get("defs")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty());

        let (raw_sig, cite) = if let Some(c) = src_code {
            let formatted = format_code_signature(c, 24, 1400);
            let uri_excerpt = formatted.trim_end_matches("\n...");
            let uri = build_xerj_evidence_uri(&idx_name, &doc_id, "code", c, uri_excerpt);
            (formatted, uri)
        } else if let Some(pt) = passage_text {
            let formatted = format_code_signature(pt, 24, 1400);
            let uri = match (passage_start, passage_end) {
                (Some(so), Some(eo)) if so < eo && eo.saturating_sub(so) == pt.len() => {
                    format_xerj_uri(&idx_name, &doc_id, passage_field, so, Some(eo))
                }
                _ => src_defs.and_then(|d| {
                    build_xerj_evidence_uri(
                        &idx_name,
                        &doc_id,
                        "defs",
                        d,
                        formatted.trim_end_matches("\n..."),
                    )
                }),
            };
            (formatted, uri)
        } else if let Some(d) = src_defs {
            let formatted = format_code_signature(d, 24, 1400);
            let uri = build_xerj_evidence_uri(
                &idx_name,
                &doc_id,
                "defs",
                d,
                formatted.trim_end_matches("\n..."),
            );
            (formatted, uri)
        } else {
            (String::new(), None)
        };

        let name = src
            .get("name")
            .or_else(|| src.get("title"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let kind = src
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let language = src
            .get("language")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let fmt = src
            .get("ax_format")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let score =
            (item.get("_score").and_then(Value::as_f64).unwrap_or(0.0) * 1000.0).round() / 1000.0;

        out.push(DefHit {
            index: idx_name,
            doc_id,
            cite,
            target_key,
            target_name,
            group,
            format: fmt,
            rel_path,
            abs_path,
            name,
            kind,
            language,
            lines,
            score,
            code: raw_sig,
        });
    }
    out
}

fn split_camel_and_snake_tokens(ident: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in ident.chars() {
        if !ch.is_alphanumeric() {
            if cur.len() >= 2 {
                push_unique(&mut out, cur.to_ascii_lowercase());
            }
            cur.clear();
            continue;
        }
        if ch.is_ascii_uppercase()
            && !cur.is_empty()
            && cur.chars().last().is_some_and(|c| c.is_ascii_lowercase())
        {
            if cur.len() >= 2 {
                push_unique(&mut out, cur.to_ascii_lowercase());
            }
            cur.clear();
        }
        cur.push(ch);
    }
    if cur.len() >= 2 {
        push_unique(&mut out, cur.to_ascii_lowercase());
    }
    out
}

fn rerank_def_hits(
    mut hits: Vec<DefHit>,
    qualifier: Option<&str>,
    member: &str,
    limit: usize,
) -> Vec<DefHit> {
    if hits.is_empty() {
        return hits;
    }
    let member_low = member.to_ascii_lowercase();
    let qual_low = qualifier.map(str::to_ascii_lowercase);
    let qual_parts = qualifier
        .map(split_camel_and_snake_tokens)
        .unwrap_or_default();

    for h in &mut hits {
        let mut bonus = 0.0_f64;
        if h.name.eq_ignore_ascii_case(member) {
            bonus += 15.0;
        } else if h.name.to_ascii_lowercase().contains(&member_low) {
            bonus += 4.0;
        }
        if let Some(ref ql) = qual_low {
            let path_low = h.rel_path.to_ascii_lowercase();
            let code_low = h.code.to_ascii_lowercase();
            let key_low = h.target_key.to_ascii_lowercase();
            if code_low.contains(ql.as_str()) || path_low.contains(ql.as_str()) {
                bonus += 25.0;
            } else if !qual_parts.is_empty() {
                for part in &qual_parts {
                    if path_low.contains(part.as_str()) || key_low.contains(part.as_str()) {
                        bonus += 8.0;
                    }
                }
            }
        }
        h.score = ((h.score + bonus) * 1000.0).round() / 1000.0;
    }
    hits.sort_by(|a, b| b.score.total_cmp(&a.score));
    hits.truncate(limit);
    hits
}

#[cfg(test)]
pub(crate) fn execute_def(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    req: &DefRequest<'_>,
) -> Result<DefResponse, String> {
    execute_def_routed(cfg, client, req, None)
}

pub(crate) fn execute_def_routed(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    req: &DefRequest<'_>,
    router: Option<&IndexRouter>,
) -> Result<DefResponse, String> {
    let cleaned = clean_symbol_input(req.symbol);
    if cleaned.is_empty() {
        return Err("Symbol must not be empty".to_string());
    }
    if cleaned.chars().count() > MAX_QUERY_CHARS || cleaned.len() > MAX_QUERY_BYTES {
        return Err(format!(
            "Symbol exceeds safety limit (max {MAX_QUERY_CHARS} chars / {MAX_QUERY_BYTES} bytes)"
        ));
    }
    let kind_clean = req.kind.map(str::trim).filter(|s| !s.is_empty());
    let lang_clean = req.lang.map(str::trim).filter(|s| !s.is_empty());
    let sources = resolve_prefixes(cfg, req.target, req.group, req.include_non_default)?;
    if sources.is_empty() {
        return Ok(DefResponse {
            symbol: cleaned.to_string(),
            kind_filter: kind_clean.map(ToString::to_string),
            lang_filter: lang_clean.map(ToString::to_string),
            group: req.group.unwrap_or("all").to_string(),
            took_ms: 0,
            total: 0,
            hits: Vec::new(),
            zero_hits_reason: None,
        });
    }

    let (qualifier, member) = split_qualified_symbol(cleaned);
    let is_single_ident = !cleaned.chars().any(char::is_whitespace);
    let fetch_size = (req.limit.saturating_mul(4)).clamp(12, 80);
    let timeout = Duration::from_secs(15);

    let valid_router = router.filter(|r| {
        r.populated
            && r.endpoint_url == cfg.endpoint.raw_url
            && r.entries.len() == cfg.sources.len()
    });

    if let Some(rt) = valid_router {
        let mut allowed_indices_by_pos: Vec<(usize, Vec<String>)> = Vec::new();
        let mut all_code_concrete: Vec<String> = Vec::new();
        let mut fallback_sources: Vec<&SourceConfig> = Vec::new();
        let mut has_any_concrete = false;
        for allowed in &sources {
            let Some(pos) = cfg.sources.iter().position(|s| s.key == allowed.key) else {
                continue;
            };
            let Some(entry) = rt.entries.get(pos) else {
                fallback_sources.push(allowed);
                continue;
            };
            if entry.symbols_scanned && !rt.source_has_code(pos) {
                continue;
            }
            let owned_concrete: Vec<String> = entry
                .concrete_indices
                .iter()
                .filter(|idx| {
                    cfg.match_index_owner(idx)
                        .is_some_and(|owner| owner.key == allowed.key)
                })
                .cloned()
                .collect();
            let code_indices =
                select_concrete_indices_for_prefix(&entry.prefix, &owned_concrete, true);
            if code_indices.is_empty() {
                fallback_sources.push(allowed);
            } else {
                has_any_concrete = true;
                for idx_name in &code_indices {
                    if !all_code_concrete.contains(idx_name) {
                        all_code_concrete.push(idx_name.clone());
                    }
                }
                allowed_indices_by_pos.push((pos, code_indices));
            }
        }
        if !fallback_sources.is_empty() {
            for pat in wildcard_patterns_for_sources(cfg, &fallback_sources, &sources) {
                if !all_code_concrete.contains(&pat) {
                    all_code_concrete.push(pat);
                }
            }
        }

        if has_any_concrete && !all_code_concrete.is_empty() {
            // Fast Pass 1 (~2 ms): route single-identifier lookups directly to the 1–2 concrete
            // `-docs` indices matched in `IndexRouter`'s `u128` AST symbol bitmask!
            if is_single_ident && rt.symbols_populated {
                let matched_positions = rt.symbol_matching_sources(member);
                let mut direct_concrete: Vec<String> = Vec::new();
                for (pos, c_idxs) in &allowed_indices_by_pos {
                    if matched_positions.contains(pos) {
                        for idx_name in c_idxs {
                            if !direct_concrete.contains(idx_name) {
                                direct_concrete.push(idx_name.clone());
                            }
                        }
                    }
                }
                if !direct_concrete.is_empty() {
                    let direct_path = format!(
                        "/{}/_search?strict_unknown_fields=false&ignore_unavailable=true",
                        direct_concrete.join(",")
                    );
                    let exact_body =
                        build_def_exact_ast_body(cleaned, kind_clean, lang_clean, fetch_size);
                    if let Ok(raw_direct) =
                        client.post_search_json(&direct_path, &exact_body, timeout)
                    {
                        let direct_hits =
                            normalize_def_hits(&raw_direct, cfg, &sources, fetch_size);
                        let ranked = rerank_def_hits(direct_hits, qualifier, member, req.limit);
                        if !ranked.is_empty() {
                            let took_ms =
                                raw_direct.get("took").and_then(Value::as_u64).unwrap_or(0);
                            let total = raw_direct
                                .pointer("/hits/total/value")
                                .and_then(Value::as_u64)
                                .unwrap_or(ranked.len() as u64)
                                .max(ranked.len() as u64);
                            return Ok(DefResponse {
                                symbol: cleaned.to_string(),
                                kind_filter: kind_clean.map(ToString::to_string),
                                lang_filter: lang_clean.map(ToString::to_string),
                                group: req.group.unwrap_or("all").to_string(),
                                took_ms,
                                total,
                                hits: ranked,
                                zero_hits_reason: None,
                            });
                        }
                    }
                }
            }

            // Pass 2 (~10–30 ms): search all code-bearing concrete `-docs` indices in `allowed_sources`
            // (eliminating all 62 tabular sidecars and 16 pure-prose doc indices).
            let code_path = format!(
                "/{}/_search?strict_unknown_fields=false&ignore_unavailable=true",
                all_code_concrete.join(",")
            );
            if is_single_ident {
                let exact_body =
                    build_def_exact_ast_body(cleaned, kind_clean, lang_clean, fetch_size);
                if let Ok(raw_exact) = client.post_search_json(&code_path, &exact_body, timeout) {
                    let exact_hits = normalize_def_hits(&raw_exact, cfg, &sources, fetch_size);
                    let ranked = rerank_def_hits(exact_hits, qualifier, member, req.limit);
                    if !ranked.is_empty() {
                        let took_ms = raw_exact.get("took").and_then(Value::as_u64).unwrap_or(0);
                        let total = raw_exact
                            .pointer("/hits/total/value")
                            .and_then(Value::as_u64)
                            .unwrap_or(ranked.len() as u64)
                            .max(ranked.len() as u64);
                        return Ok(DefResponse {
                            symbol: cleaned.to_string(),
                            kind_filter: kind_clean.map(ToString::to_string),
                            lang_filter: lang_clean.map(ToString::to_string),
                            group: req.group.unwrap_or("all").to_string(),
                            took_ms,
                            total,
                            hits: ranked,
                            zero_hits_reason: None,
                        });
                    }
                }
            }

            let broad_body = build_def_body(cleaned, kind_clean, lang_clean, fetch_size);
            let raw = client
                .post_search_json(&code_path, &broad_body, timeout)
                .map_err(|e| e.to_string())?;
            let raw_hits = normalize_def_hits(&raw, cfg, &sources, fetch_size);
            let hits = rerank_def_hits(raw_hits, qualifier, member, req.limit);
            let took_ms = raw.get("took").and_then(Value::as_u64).unwrap_or(0);
            let raw_total = raw
                .pointer("/hits/total/value")
                .and_then(Value::as_u64)
                .unwrap_or(hits.len() as u64);
            let total = if hits.is_empty() {
                0
            } else {
                raw_total.max(hits.len() as u64)
            };
            let zero_hits_reason = if hits.is_empty() && raw_total == 0 {
                extract_zero_hits_diagnostic(&raw, cfg, &sources, "code")
            } else {
                None
            };
            return Ok(DefResponse {
                symbol: cleaned.to_string(),
                kind_filter: kind_clean.map(ToString::to_string),
                lang_filter: lang_clean.map(ToString::to_string),
                group: req.group.unwrap_or("all").to_string(),
                took_ms,
                total,
                hits,
                zero_hits_reason,
            });
        }
    }

    // Unrouted / unpopulated pass-through (`{prefix}-*` with `-<longer_peer>-*` defense-in-depth),
    // preserving 1-shot mock test compatibility.
    let index_pattern = wildcard_patterns_for_sources(cfg, &sources, &sources).join(",");
    let search_path =
        format!("/{index_pattern}/_search?strict_unknown_fields=false&ignore_unavailable=true");
    let body = build_def_body(cleaned, kind_clean, lang_clean, fetch_size);
    let raw = client
        .post_search_json(&search_path, &body, timeout)
        .map_err(|e| e.to_string())?;

    let raw_hits = normalize_def_hits(&raw, cfg, &sources, fetch_size);
    let hits = rerank_def_hits(raw_hits, qualifier, member, req.limit);
    let took_ms = raw.get("took").and_then(Value::as_u64).unwrap_or(0);
    let raw_total = raw
        .pointer("/hits/total/value")
        .and_then(Value::as_u64)
        .unwrap_or(hits.len() as u64);
    let total = if hits.is_empty() {
        0
    } else {
        raw_total.max(hits.len() as u64)
    };
    let zero_hits_reason = if hits.is_empty() && raw_total == 0 {
        extract_zero_hits_diagnostic(&raw, cfg, &sources, "code")
    } else {
        None
    };

    Ok(DefResponse {
        symbol: cleaned.to_string(),
        kind_filter: kind_clean.map(ToString::to_string),
        lang_filter: lang_clean.map(ToString::to_string),
        group: req.group.unwrap_or("all").to_string(),
        took_ms,
        total,
        hits,
        zero_hits_reason,
    })
}

/// Resolve 1..=8 symbols concurrently via `std::thread::scope`.
pub(crate) fn execute_def_batch(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    symbols: &[String],
    base_req: &DefRequest<'_>,
    router: Option<&IndexRouter>,
) -> Result<Vec<DefResponse>, String> {
    let cleaned: Vec<&str> = symbols
        .iter()
        .map(String::as_str)
        .map(clean_symbol_input)
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.is_empty() {
        return Err("Symbol must not be empty".to_string());
    }
    if cleaned.len() > MAX_BATCH_SYMBOLS {
        return Err(format!(
            "Too many symbols in batch (got {}, max {MAX_BATCH_SYMBOLS})",
            cleaned.len()
        ));
    }
    if let Some(&only) = cleaned.first().filter(|_| cleaned.len() == 1) {
        let single = DefRequest {
            symbol: only,
            ..*base_req
        };
        return Ok(vec![execute_def_routed(cfg, client, &single, router)?]);
    }

    let results: Vec<Result<DefResponse, String>> = std::thread::scope(|s| {
        let handles: Vec<_> = cleaned
            .iter()
            .map(|&sym| {
                s.spawn(move || {
                    let leg_req = DefRequest {
                        symbol: sym,
                        ..*base_req
                    };
                    execute_def_routed(cfg, client, &leg_req, router)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("batch def worker panicked".to_string()))
            })
            .collect()
    });

    let mut out = Vec::with_capacity(results.len());
    for res in results {
        out.push(res?);
    }
    Ok(out)
}

pub(crate) fn format_def_batch_text(resps: &[DefResponse]) -> String {
    if let Some(only) = resps.first().filter(|_| resps.len() == 1) {
        return format_def_text(only);
    }
    let mut blocks = Vec::with_capacity(resps.len());
    for resp in resps {
        blocks.push(format!(
            "=== Symbol: {} ===\n{}",
            resp.symbol,
            format_def_text(resp)
        ));
    }
    blocks.join("\n\n")
}

pub(crate) fn def_batch_response_to_json(resps: &[DefResponse]) -> Value {
    if let Some(only) = resps.first().filter(|_| resps.len() == 1) {
        return def_response_to_json(only);
    }
    let items: Vec<Value> = resps.iter().map(def_response_to_json).collect();
    json!({
        "ok": true,
        "count": items.len(),
        "results": items,
    })
}

pub(crate) fn def_response_to_json(resp: &DefResponse) -> Value {
    let hits_json: Vec<_> = resp
        .hits
        .iter()
        .map(|h| {
            json!({
                "index": h.index,
                "doc_id": h.doc_id,
                "cite": h.cite,
                "target": h.target_key,
                "target_name": h.target_name,
                "group": h.group,
                "format": h.format,
                "path": h.rel_path,
                "abs_path": h.abs_path,
                "name": h.name,
                "kind": h.kind,
                "language": h.language,
                "lines": h.lines,
                "score": h.score,
                "code": h.code,
            })
        })
        .collect();
    let mut payload = json!({
        "ok": true,
        "symbol": resp.symbol,
        "kind": resp.kind_filter,
        "lang": resp.lang_filter,
        "group": resp.group,
        "took_ms": resp.took_ms,
        "total": resp.total,
        "hits": hits_json,
    });
    if let Some(ref diag) = resp.zero_hits_reason {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("zero_hits_reason".to_string(), json!(diag.reason));
            if let Some(ref detail) = diag.detail {
                obj.insert("zero_hits_hint".to_string(), json!(detail));
            }
            if !diag.suggested_prefixes.is_empty() {
                obj.insert(
                    "suggested_prefixes".to_string(),
                    json!(diag.suggested_prefixes),
                );
            }
        }
    }
    payload
}

pub(crate) fn format_def_text(resp: &DefResponse) -> String {
    if resp.hits.is_empty() {
        let mut filters = vec![format!("group={}", resp.group)];
        if let Some(ref k) = resp.kind_filter {
            filters.push(format!("kind={k}"));
        }
        if let Some(ref l) = resp.lang_filter {
            filters.push(format!("lang={l}"));
        }
        let mut out = format!(
            "No definitions found for '{}' ({}). Try dropping kind/lang filters, passing group='deps' for opt-in SDKs, or using kb_search with scope='code'.",
            resp.symbol,
            filters.join(", ")
        );
        if let Some(ref diag) = resp.zero_hits_reason {
            out.push_str("\nzero_hits_reason: ");
            out.push_str(&diag.reason);
            if let Some(ref detail) = diag.detail {
                out.push_str(" — ");
                out.push_str(detail);
            }
            if !diag.suggested_prefixes.is_empty() {
                out.push_str("\nsuggested_prefixes: ");
                out.push_str(&diag.suggested_prefixes.join(", "));
            }
        }
        return out;
    }

    let mut lines = vec![format!(
        "Found {} definition(s) ({} total matches, {} ms) — cite path:lines when relying on a signature:",
        resp.hits.len(),
        resp.total,
        resp.took_ms
    )];
    for (idx, h) in resp.hits.iter().enumerate() {
        let base = if h.abs_path.is_empty() {
            &h.rel_path
        } else {
            &h.abs_path
        };
        let loc = if h.lines.is_empty() {
            base.clone()
        } else {
            format!("{base}:{}", h.lines)
        };
        let meta = match (
            h.kind.is_empty(),
            h.language.is_empty(),
            h.format.is_empty(),
        ) {
            (false, false, _) => format!(" [{} · {}]", h.kind, h.language),
            (false, true, false) => format!(" [{} · {}]", h.kind, h.format),
            (false, true, true) => format!(" [{}]", h.kind),
            (true, false, _) => format!(" [{}]", h.language),
            (true, true, false) => format!(" [{}]", h.format),
            (true, true, true) => String::new(),
        };
        let display_name = if h.name.is_empty() {
            &resp.symbol
        } else {
            &h.name
        };
        lines.push(format!(
            "{}. [{}] {}{} (score={:.3})",
            idx + 1,
            h.target_name,
            display_name,
            meta,
            h.score
        ));
        lines.push(format!("   path: {loc}"));
        if let Some(ref cite) = h.cite {
            lines.push(format!("   cite: {cite}"));
        }
        if !h.code.is_empty() {
            lines.push("   code:".to_string());
            for sig_line in h.code.lines() {
                lines.push(format!("     {sig_line}"));
            }
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn test_config() -> KbConfig {
        KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[query]
pinyin_seeds = ["商誉减值", "归母净利润"]
synonyms = [["revenue", "营业收入", "营收"]]

[[sources]]
key = "docs"
name = "Docs"
path = "/tmp"
prefix = "kb-docs"
group = "notes"
"#,
            Path::new("test.toml"),
        )
        .unwrap()
    }

    #[test]
    fn analyzes_multilingual_unicode_and_cjk_mixed_queries() {
        let cfg = test_config();

        // European Unicode words (French/German accents) + English preserved natively.
        let eu = analyze_query("München résumé Architecture", &cfg);
        assert!(eu.unicode_terms.contains(&"München".to_string()));
        assert!(eu.unicode_terms.contains(&"résumé".to_string()));
        assert!(eu.unicode_terms.contains(&"Architecture".to_string()));
        assert_eq!(eu.bigram_groups.len(), 0);

        // CJK homophone + clause + bilingual synonym expansion.
        let zh = analyze_query("第3条 商誉减直 revenue", &cfg);
        assert_eq!(zh.clause_groups.len(), 1);
        assert!(zh
            .clause_groups
            .first()
            .is_some_and(|g| g.contains(&"第三条".to_string())));
        assert_eq!(zh.pinyin_corrections.len(), 1);
        assert_eq!(
            zh.pinyin_corrections.first().map(|c| c.to.as_str()),
            Some("商誉减值")
        );
        assert!(zh.synonym_terms.contains(&"营业收入".to_string()));
    }

    #[test]
    fn builds_docs_and_code_scope_filters_distinctly() {
        let cfg = test_config();
        let info = analyze_query("handle_jsonrpc_message", &cfg);
        let docs_dsl = build_search_body(
            "handle_jsonrpc_message",
            &info,
            6,
            "bm25",
            "docs",
            true,
            false,
        );
        let code_dsl = build_search_body(
            "handle_jsonrpc_message",
            &info,
            6,
            "bm25",
            "code",
            true,
            false,
        );

        assert!(docs_dsl.to_string().contains("\"md\""));
        assert!(code_dsl.to_string().contains("\"rs\""));
        assert!(code_dsl.to_string().contains("defs^4"));

        // 2-term code query requires both terms strictly before fallback relaxation.
        let two_info = analyze_query("def sync_target", &cfg);
        let strict_code =
            build_search_body("def sync_target", &two_info, 5, "bm25", "code", true, false);
        let relaxed_code =
            build_search_body("def sync_target", &two_info, 5, "bm25", "code", false, true);
        assert_eq!(
            strict_code
                .pointer("/query/bool/must/0/bool/minimum_should_match")
                .and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(
            relaxed_code
                .pointer("/query/bool/must/0/bool/minimum_should_match")
                .and_then(Value::as_u64),
            Some(1)
        );
    }

    #[test]
    fn escapes_es_wildcard_metacharacters() {
        assert_eq!(escape_es_wildcard(r"a*b?c\d"), r"a\*b\?c\\d");
        let cfg = test_config();
        let info = analyze_query("foo*bar?baz", &cfg);
        let dsl = build_search_body("foo*bar?baz", &info, 5, "bm25", "docs", true, false);
        let s = dsl.to_string();
        assert!(!s.contains("\"*foo*bar?baz*\""));
        assert!(!s.contains("\"*"));

        let fallback = build_wildcard_fallback_body(
            r"a*b?c\d.rs",
            &analyze_query(r"a*b?c\d.rs", &cfg),
            5,
            "code",
        );
        let wc_val = fallback
            .pointer("/query/bool/must/0/bool/should/0/wildcard/title/value")
            .and_then(Value::as_str);
        assert_eq!(wc_val, Some(r"*a\*b\?c\\d.rs*"));
    }

    #[test]
    fn normalize_hits_drops_secret_and_traversal_paths() {
        let cfg = test_config();
        let raw = json!({
            "hits": {
                "hits": [
                    {
                        "_index": "kb-docs-v1",
                        "_score": 10.0,
                        "_source": { "ax_path": ".env.production", "ax_format": "txt", "title": "env" },
                        "fields": { "_passage": ["API_KEY=leaked"] }
                    },
                    {
                        "_index": "kb-docs-v1",
                        "_score": 9.0,
                        "_source": { "ax_path": "../../etc/passwd", "ax_format": "txt", "title": "passwd" },
                        "fields": { "_passage": ["root:x:0:0"] }
                    },
                    {
                        "_index": "kb-docs-v1",
                        "_score": 8.0,
                        "_source": { "ax_path": "notes/readme.md", "ax_format": "md", "title": "Readme" },
                        "fields": { "_passage": ["Safe content"] }
                    }
                ]
            }
        });
        let allowed: Vec<&SourceConfig> = cfg.sources.iter().collect();
        let hits = normalize_hits(&raw, &cfg, &allowed, 200);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits.first().map(|h| h.rel_path.as_str()),
            Some("notes/readme.md")
        );
    }

    #[test]
    fn execute_search_rejects_oversized_query() {
        let cfg = test_config();
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        let huge = "a".repeat(MAX_QUERY_CHARS + 1);
        let err = execute_search(
            &cfg,
            &client,
            &SearchRequest {
                query: &huge,
                target: None,
                group: None,
                scope: "docs",
                include_non_default: false,
                limit: 5,
                mode: "bm25",
                max_chars: 200,
            },
        )
        .unwrap_err();
        assert!(err.contains("safety limit"));
        let def_oversized = execute_def(
            &cfg,
            &client,
            &DefRequest {
                symbol: &huge,
                kind: None,
                lang: None,
                target: None,
                group: None,
                include_non_default: false,
                limit: 5,
            },
        )
        .unwrap_err();
        assert!(def_oversized.contains("safety limit"));
    }

    #[test]
    fn build_xerj_evidence_uri_emits_exact_utf8_byte_spans_and_percent_encodes() {
        let full_text = "# Rust 能力武器库（活台账）\n\n- 核心原则：优先复用已验证原语。\n- 第二行：避免重复造轮子。";
        let excerpt = "核心原则：优先复用已验证原语。";
        let uri = build_xerj_evidence_uri(
            "aikb-docs",
            "doc/2026#1?v=2 空间",
            "body",
            full_text,
            excerpt,
        )
        .unwrap();

        let expected_start = full_text.find(excerpt).unwrap();
        let expected_end = expected_start + excerpt.len();
        assert_eq!(
            uri,
            format!(
                "xerj://aikb-docs/doc%2F2026%231%3Fv%3D2%20%E7%A9%BA%E9%97%B4#b={expected_start}-{expected_end}&f=body"
            )
        );
        // Byte-for-byte UTF-8 verification matching `claimcite`'s `verify_xerj_span`.
        let sliced = std::str::from_utf8(
            full_text
                .as_bytes()
                .get(expected_start..expected_end)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sliced, excerpt);

        // Whitespace-collapsed snippet with trailing ellipsis maps back to exact multi-line bytes.
        let collapsed = "# Rust 能力武器库（活台账） - 核心原则：优先复用已验证原语。…";
        let uri2 =
            build_xerj_evidence_uri("aikb-docs", "id1", "body", full_text, collapsed).unwrap();
        let end2 = full_text.find(excerpt).unwrap() + excerpt.len();
        assert_eq!(uri2, format!("xerj://aikb-docs/id1#b=0-{end2}&f=body"));

        // Ellipsis-joined non-contiguous snippet selects the longest matching chunk (>= 12 bytes).
        let joined = "短词 ... 优先复用已验证原语。 ... 另一段未命中文本";
        let uri3 = build_xerj_evidence_uri("aikb-docs", "id2", "text", full_text, joined).unwrap();
        let c_start = full_text.find("优先复用已验证原语。").unwrap();
        let c_end = c_start + "优先复用已验证原语。".len();
        assert_eq!(
            uri3,
            format!("xerj://aikb-docs/id2#b={c_start}-{c_end}&f=text")
        );

        // Empty or unmatched excerpt falls back to [0, <=240] snapped cleanly to a UTF-8 boundary.
        let boundary_text = format!("{}中文边界测试", "a".repeat(239));
        let uri4 = build_xerj_evidence_uri(
            "aikb-docs",
            "id3",
            "body",
            &boundary_text,
            "totally missing",
        )
        .unwrap();
        // Byte 240 falls inside the 3-byte '中' (239..242), so floor_char_boundary snaps to 239.
        assert_eq!(uri4, "xerj://aikb-docs/id3#b=0-239&f=body");
        assert!(boundary_text.is_char_boundary(239));

        // Empty field omits `&f=`, allowing `claimcite` default field probing.
        let uri_no_field =
            build_xerj_evidence_uri("aikb-docs", "id4", "", full_text, excerpt).unwrap();
        assert_eq!(
            uri_no_field,
            format!("xerj://aikb-docs/id4#b={expected_start}-{expected_end}")
        );
    }

    #[test]
    fn build_xerj_evidence_uri_rejects_invalid_indices_doc_ids_fields_and_host_port() {
        let valid_text = "Sample document body text.";
        for bad_index in [
            "",
            "_all",
            "_security",
            "a/b",
            "a\\b",
            "a..b",
            "aikb-*",
            "aikb?",
            "aikb#frag",
            "127.0.0.1:9200",
            "aikb docs",
            "aikb\ndocs",
            "aikb\0docs",
        ] {
            assert!(
                build_xerj_evidence_uri(bad_index, "doc1", "body", valid_text, "Sample").is_none(),
                "expected index '{bad_index:?}' to be rejected"
            );
        }

        for bad_id in ["", "bad\nid", "bad\rid", "bad\0id", "bad\tid"] {
            assert!(
                build_xerj_evidence_uri("aikb-docs", bad_id, "body", valid_text, "Sample")
                    .is_none(),
                "expected doc_id '{bad_id:?}' to be rejected"
            );
        }

        for bad_field in ["a&b", "a=b", "a b", "a#b", "../body", "body\n"] {
            assert!(
                build_xerj_evidence_uri("aikb-docs", "doc1", bad_field, valid_text, "Sample")
                    .is_none(),
                "expected field '{bad_field:?}' to be rejected"
            );
        }

        assert!(build_xerj_evidence_uri("aikb-docs", "doc1", "body", "", "Sample").is_none());
    }

    #[test]
    fn normalize_hits_emits_verified_cite_uris_and_formats_text() {
        let cfg = test_config();
        let body = "重复句子。中间填充内容。重复句子。结束。";
        let second_start = body.rfind("重复句子。").unwrap();
        let second_end = second_start + "重复句子。".len();
        let raw = json!({
            "hits": {
                "hits": [
                    {
                        "_index": "kb-docs-v1",
                        "_id": "abc123",
                        "_score": 9.5,
                        "_source": {
                            "ax_path": "guide.md",
                            "ax_format": "md",
                            "title": "Guide",
                            "body": body
                        },
                        "fields": {
                            "_passage": [{
                                "field": "body",
                                "ordinal": 1,
                                "start_offset": second_start,
                                "end_offset": second_end,
                                "text": "重复句子。"
                            }]
                        }
                    },
                    {
                        "_index": "kb-docs-v1",
                        "_id": "hybrid-hit/1",
                        "_score": 7.2,
                        "_source": {
                            "ax_path": "hybrid.md",
                            "ax_format": "md",
                            "title": "Hybrid Doc",
                            "text": "Hybrid retrieval excerpt without _passage field."
                        }
                    },
                    {
                        "_index": "_system-hidden",
                        "_id": "sys1",
                        "_score": 5.0,
                        "_source": {
                            "ax_path": "ok.md",
                            "ax_format": "md",
                            "title": "System",
                            "body": "System index should never emit a xerj:// URI."
                        }
                    }
                ]
            }
        });

        let allowed: Vec<&SourceConfig> = cfg.sources.iter().collect();
        let hits = normalize_hits(&raw, &cfg, &allowed, 200);
        // Hit 2 (`_system-hidden`, unowned system index) is dropped Fail-Closed by P0-1 owner guard.
        assert_eq!(hits.len(), 2);
        // Hit 0 preserves XERJ's verified second-occurrence offset (disambiguating duplicate text).
        assert_eq!(
            hits.first().and_then(|h| h.cite.as_deref()),
            Some(format!("xerj://kb-docs-v1/abc123#b={second_start}-{second_end}&f=body").as_str())
        );
        // Hit 1 (hybrid-style, no `_passage`, `_source.text` field) percent-encodes doc_id and bounds exact span.
        assert_eq!(
            hits.get(1).and_then(|h| h.cite.as_deref()),
            Some("xerj://kb-docs-v1/hybrid-hit%2F1#b=0-48&f=text")
        );
        assert_eq!(
            hits.get(1).map(|h| h.snippet.as_str()),
            Some("Hybrid retrieval excerpt without _passage field.")
        );

        let rendered = format_search_text(&SearchResponse {
            query: "重复".to_string(),
            scope: "docs".to_string(),
            group: "all".to_string(),
            mode_used: "bm25".to_string(),
            took_ms: 4,
            total: 3,
            fuzzy_used: false,
            anchor_relaxed: false,
            pinyin_corrections: Vec::new(),
            hits,
            zero_hits_reason: None,
        });
        assert!(rendered.contains(&format!(
            "   cite: xerj://kb-docs-v1/abc123#b={second_start}-{second_end}&f=body"
        )));
        assert!(rendered.contains("   cite: xerj://kb-docs-v1/hybrid-hit%2F1#b=0-48&f=text"));
        assert!(!rendered.contains("xerj://_system-hidden"));
    }

    #[test]
    fn hybrid_query_keeps_hybrid_at_top_level_and_pushes_filters_into_every_leg() {
        let cfg = test_config();
        let info = analyze_query("Rust 能力武器库", &cfg);

        for scope in ["docs", "code", "all"] {
            let body = build_search_body("Rust 能力武器库", &info, 6, "hybrid", scope, true, false);

            // Top-level query MUST be `hybrid`, NEVER wrapped under `bool.must` alongside `bool.filter`,
            // and NEVER rely on `post_filter` (which XERJ ignores / breaks with `hybrid`).
            assert!(
                body.pointer("/query/hybrid/queries").is_some(),
                "scope={scope}: expected top-level query.hybrid.queries"
            );
            assert!(
                body.pointer("/query/bool").is_none(),
                "scope={scope}: hybrid must not be wrapped inside outer query.bool"
            );
            assert!(
                body.get("post_filter").is_none(),
                "scope={scope}: hybrid must not use post_filter"
            );
            // XERJ rc.105 rejects `fields: ["_passage"]` on hybrid queries (HTTP 400).
            assert!(
                body.get("fields").is_none(),
                "scope={scope}: hybrid must omit fields._passage"
            );

            // Both legs must carry the pushed-down `bak-` exclusion and scope `ax_format` filter.
            let bool_leg = body.pointer("/query/hybrid/queries/0/query/bool").unwrap();
            let sem_filter = body
                .pointer("/query/hybrid/queries/1/query/semantic/filter/bool")
                .unwrap();

            assert_eq!(
                bool_leg.pointer("/must_not/0/prefix/ax_format"),
                Some(&json!("bak-"))
            );
            assert_eq!(
                sem_filter.pointer("/must_not/0/prefix/ax_format"),
                Some(&json!("bak-"))
            );

            match scope {
                "docs" => {
                    assert_eq!(
                        bool_leg.pointer("/filter/0"),
                        Some(&fts_terms_disjunction("ax_format", DOC_FORMATS))
                    );
                    assert_eq!(
                        sem_filter.pointer("/filter/0"),
                        Some(&fts_terms_disjunction("ax_format", DOC_FORMATS))
                    );
                }
                "code" => {
                    assert_eq!(
                        bool_leg.pointer("/filter/0"),
                        Some(&fts_terms_disjunction("ax_format", CODE_FORMATS))
                    );
                    assert_eq!(
                        sem_filter.pointer("/filter/0"),
                        Some(&fts_terms_disjunction("ax_format", CODE_FORMATS))
                    );
                }
                _ => {
                    assert!(bool_leg.get("filter").is_none());
                    assert!(sem_filter.get("filter").is_none());
                }
            }
            // Zero non-projectable `QueryNode::Terms` (`"terms"`) or star/question `*wildcard*`
            // metacharacters anywhere in primary DSL (`fts_terms_disjunction` uses exact
            // metacharacter-free `wildcard` so XERJ `_passage` never highlights `ax_format`).
            let body_str = body.to_string();
            assert!(
                !body_str.contains("\"terms\":"),
                "non-projectable terms node leaked: {body_str}"
            );
            assert!(
                !body_str.contains('*') && !body_str.contains('?'),
                "glob metacharacter leaked into primary DSL: {body_str}"
            );
            let hyb_src = body.get("_source").and_then(Value::as_array).unwrap();
            for required in ["body", "text", "content", "code", "impl"] {
                assert!(
                    hyb_src.contains(&json!(required)),
                    "hybrid _source must retain '{required}' since fields._passage is omitted"
                );
            }
        }

        // Non-hybrid BM25 search retains `fields: ["_passage"]`, top-level `query.bool`,
        // over-fetches `size >= 16`, and requests slim metadata-only `_source` (cutting payload ~10x).
        let bm25_body = build_search_body("Rust 能力武器库", &info, 6, "bm25", "docs", true, false);
        assert!(bm25_body.pointer("/query/bool").is_some());
        assert_eq!(bm25_body.get("fields"), Some(&json!(["_passage"])));
        assert_eq!(bm25_body.get("size").and_then(Value::as_u64), Some(24));
        let bm25_str = bm25_body.to_string();
        assert!(!bm25_str.contains("\"terms\":"));
        assert!(!bm25_str.contains('*') && !bm25_str.contains('?'));
        let src_fields = bm25_body.get("_source").and_then(Value::as_array).unwrap();
        for required in [
            "ax_path",
            "ax_format",
            "title",
            "name",
            "start_line",
            "end_line",
        ] {
            assert!(
                src_fields.contains(&json!(required)),
                "slim bm25 _source must request metadata field '{required}'"
            );
        }
        for bloated in ["body", "text", "content", "code", "impl"] {
            assert!(
                !src_fields.contains(&json!(bloated)),
                "slim bm25 _source must omit bloated full-text field '{bloated}'"
            );
        }
    }

    fn multi_source_firewall_config() -> KbConfig {
        KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[query]
enable_fuzzy_fallback = false

[[sources]]
key = "notes"
name = "Notes"
path = "/tmp"
prefix = "kb-notes"
group = "notes"
default_included = true

[[sources]]
key = "inbox"
name = "Private Inbox"
path = "/tmp"
prefix = "kb-inbox"
group = "inbox"
default_included = false

[[sources]]
key = "pub_root"
name = "Public Root"
path = "/tmp"
prefix = "kb"
group = "notes"
default_included = true

[[sources]]
key = "priv_nested"
name = "Private Nested"
path = "/tmp"
prefix = "kb-private"
group = "private"
default_included = false
"#,
            Path::new("fw.toml"),
        )
        .unwrap()
    }

    #[test]
    fn zero_hits_diagnostic_surfaces_verified_rc105_payloads_and_omits_non_zero_hits() {
        let cfg = multi_source_firewall_config();
        let allowed = resolve_prefixes(&cfg, Some("notes"), None, true).unwrap();

        // 1) Verified live rc.105 HTTP `/_search` `_xerj.hints` (`unknown_value` + ignored `lexical_on_semantic_text`)
        //    when sample formats (`html, md, txt`) genuinely contain NO code formats under `scope="code"`.
        let live_http_raw = json!({
            "_xerj": {
                "hints": [
                    {
                        "code": "unknown_value",
                        "reason": "no results: `ax_format` has no value `rs` in `kb-notes-*`. Values seen in a sample of this index include: html, md, txt. For the complete set, aggregate on the field.",
                        "try": {
                            "request": "POST /kb-notes-*/_search",
                            "body": { "query": { "term": { "ax_format": "html" } } }
                        }
                    },
                    {
                        "code": "lexical_on_semantic_text",
                        "reason": "`text` is `semantic_text`, but this query scored it with BM25 over the analysed text."
                    }
                ]
            },
            "took": 5,
            "hits": { "total": { "value": 0, "relation": "eq" }, "max_score": null, "hits": [] }
        });
        let diag = extract_zero_hits_diagnostic(&live_http_raw, &cfg, &allowed, "code").unwrap();
        assert_eq!(diag.reason, "unknown_value");
        let detail = diag.detail.as_deref().unwrap();
        assert!(detail.contains("`ax_format` has no value `rs` in `kb-notes-*`"));
        assert!(detail.contains("html, md, txt"));
        // Advisory lexical hint must not clutter zero-hit reason.
        assert!(!detail.contains("lexical_on_semantic_text"));
        assert!(!detail.contains("semantic_text"));

        // 2) Verified rc.105 top-level `zero_hits_reason: "no_match"` + `zero_hits_hint` + duplicate `_xerj.hints`.
        let no_match_raw = json!({
            "took": 1,
            "hits": { "total": { "value": 0, "relation": "eq" }, "max_score": null, "hits": [] },
            "zero_hits_reason": "no_match",
            "zero_hits_hint": "indices under kb-notes-* hold documents, but none matched; retry with a different spelling or a symbol name",
            "_xerj": {
                "hints": [
                    {
                        "code": "zero_hits",
                        "reason": "indices under kb-notes-* hold documents, but none matched; retry with a different spelling or a symbol name"
                    }
                ]
            }
        });
        let diag2 = extract_zero_hits_diagnostic(&no_match_raw, &cfg, &allowed, "all").unwrap();
        assert_eq!(diag2.reason, "no_match");
        assert_eq!(
            diag2.detail.as_deref(),
            Some("indices under kb-notes-* hold documents, but none matched; retry with a different spelling or a symbol name")
        );

        // 3) Formatting surfaces zero_hits_reason on 0 hits, and omits it completely on non-zero hits.
        let rendered_zero = format_search_text(&SearchResponse {
            query: "foo".to_string(),
            scope: "code".to_string(),
            group: "all".to_string(),
            mode_used: "bm25".to_string(),
            took_ms: 5,
            total: 0,
            fuzzy_used: false,
            anchor_relaxed: false,
            pinyin_corrections: Vec::new(),
            hits: Vec::new(),
            zero_hits_reason: Some(diag),
        });
        assert!(rendered_zero.contains("zero_hits_reason: unknown_value"));
        assert!(rendered_zero.contains("`ax_format` has no value `rs` in `kb-notes-*`"));

        let rendered_nonzero = format_search_text(&SearchResponse {
            query: "foo".to_string(),
            scope: "docs".to_string(),
            group: "all".to_string(),
            mode_used: "bm25".to_string(),
            took_ms: 2,
            total: 1,
            fuzzy_used: false,
            anchor_relaxed: false,
            pinyin_corrections: Vec::new(),
            hits: vec![SearchHit {
                index: "kb-notes-docs".to_string(),
                doc_id: "1".to_string(),
                cite: None,
                target_key: "notes".to_string(),
                target_name: "Notes".to_string(),
                group: "notes".to_string(),
                format: "md".to_string(),
                rel_path: "a.md".to_string(),
                abs_path: "/tmp/a.md".to_string(),
                title: "A".to_string(),
                lines: String::new(),
                page: None,
                pdf_pages_total: None,
                score: 1.0,
                snippet: "matched".to_string(),
                context: None,
            }],
            zero_hits_reason: None,
        });
        assert!(!rendered_nonzero.contains("zero_hits_reason"));
    }

    #[test]
    fn zero_hits_diagnostic_degrades_gracefully_on_missing_or_malformed_json() {
        let cfg = multi_source_firewall_config();
        let allowed = resolve_prefixes(&cfg, Some("notes"), None, true).unwrap();

        let malformed_payloads = [
            json!({ "hits": { "total": { "value": 0 }, "hits": [] } }),
            json!({ "zero_hits_reason": null, "zero_hits_hint": null }),
            json!({ "zero_hits_reason": 12345, "zero_hits_hint": true }),
            json!({ "zero_hits_reason": ["unexpected", "array"] }),
            json!({ "zero_hits_reason": {} }),
            json!({ "_xerj": "not-an-object" }),
            json!({ "_xerj": { "hints": "not-an-array" } }),
            json!({ "_xerj": { "hints": [null, 42, "str", { "code": 99, "reason": [] }] } }),
            json!({ "zero_hits_reason": "   \n\t  ", "zero_hits_hint": "   " }),
        ];

        for payload in malformed_payloads {
            assert_eq!(
                extract_zero_hits_diagnostic(&payload, &cfg, &allowed, "all"),
                None,
                "malformed/empty payload should degrade cleanly to None: {payload}"
            );
        }
    }

    #[test]
    fn ax_format_false_positive_suppressed_when_scope_formats_exist_in_sample() {
        let cfg = multi_source_firewall_config();
        let allowed = resolve_prefixes(&cfg, Some("notes"), None, true).unwrap();
        assert!(!CODE_FORMATS.contains(&"code"));

        // Pair 1 (false positive under scope="code"): index sample has `js`, so code docs DO exist.
        let js_sample_raw = json!({
            "_xerj": {
                "hints": [{
                    "code": "unknown_value",
                    "reason": "no results: `ax_format` has no value `py` in `kb-notes-*`. Values seen in a sample of this index include: html, js, md, txt. For the complete set, aggregate on the field."
                }]
            }
        });
        assert_eq!(
            extract_zero_hits_diagnostic(&js_sample_raw, &cfg, &allowed, "code"),
            None,
            "scope=code must suppress ax_format unknown_value when sample includes code format `js`"
        );
        // Same sample under scope="docs": `html, md, txt` belong to DOC_FORMATS, so also suppressed.
        assert_eq!(
            extract_zero_hits_diagnostic(&js_sample_raw, &cfg, &allowed, "docs"),
            None,
            "scope=docs must suppress ax_format unknown_value when sample includes doc formats"
        );

        // Pair 2 (genuine scope mismatch): index sample ONLY has `pdf` -> ZERO code formats.
        let pdf_only_raw = json!({
            "_xerj": {
                "hints": [{
                    "code": "unknown_value",
                    "reason": "no results: `ax_format` has no value `py` in `kb-notes-*`. Values seen in a sample of this index include: pdf. For the complete set, aggregate on the field."
                }]
            }
        });
        let diag_mismatch =
            extract_zero_hits_diagnostic(&pdf_only_raw, &cfg, &allowed, "code").unwrap();
        assert_eq!(diag_mismatch.reason, "unknown_value");
        assert!(diag_mismatch
            .detail
            .as_deref()
            .unwrap()
            .contains("include: pdf"));

        // Pair 3 (non-ax_format unknown_value): NEVER suppressed even under scope="code".
        let other_field_raw = json!({
            "_xerj": {
                "hints": [{
                    "code": "unknown_value",
                    "reason": "no results: `language` has no value `zig` in `kb-notes-*`. Values seen in a sample of this index include: js, python."
                }]
            }
        });
        let diag_other =
            extract_zero_hits_diagnostic(&other_field_raw, &cfg, &allowed, "code").unwrap();
        assert_eq!(diag_other.reason, "unknown_value");
        assert!(diag_other
            .detail
            .as_deref()
            .unwrap()
            .contains("`language` has no value `zig`"));
    }

    #[test]
    fn negative_control_zero_hits_firewall_blocks_disallowed_prefixes_and_secrets() {
        let cfg = multi_source_firewall_config();
        let allowed_notes_only = resolve_prefixes(&cfg, Some("notes"), None, true).unwrap();
        let allowed_with_inbox = resolve_prefixes(&cfg, None, None, true).unwrap();
        let allowed_pub_root = resolve_prefixes(&cfg, Some("pub_root"), None, true).unwrap();

        // Control pair 1: Verified rc.105 `no_index` node-wide prefix dump + `closest:` suggestion.
        // Disallowed unconfigured prefixes (`secret-vault`, `wechat-wasabi`, `inbox`) and count `(34 more)`
        // MUST be completely stripped, while an allowed `closest: kb-notes` passes through.
        let leaky_disallowed_closest = json!({
            "zero_hits_reason": "no_index",
            "zero_hits_hint": "no index matches kb-notes-* — this is not a search result; prefixes on this node: aikb, inbox, kb-notes, secret-vault, wechat-wasabi (34 more); closest: secret-vault (search it with prefix \"secret-vault\")"
        });
        let diag_blocked = extract_zero_hits_diagnostic(
            &leaky_disallowed_closest,
            &cfg,
            &allowed_notes_only,
            "all",
        )
        .unwrap();
        assert_eq!(diag_blocked.reason, "no_index");
        assert_eq!(diag_blocked.suggested_prefixes, Vec::<String>::new());
        let detail_blocked = diag_blocked.detail.as_deref().unwrap();
        assert!(detail_blocked.contains("kb-notes-*"));
        for forbidden in ["aikb", "inbox", "secret-vault", "wechat-wasabi", "34 more"] {
            assert!(
                !detail_blocked.contains(forbidden),
                "disallowed token '{forbidden}' leaked into detail: {detail_blocked}"
            );
        }

        // Paired positive control: same payload structure, but `closest` is an ALLOWED prefix `kb-notes`.
        let leaky_allowed_closest = json!({
            "zero_hits_reason": "no_index",
            "zero_hits_hint": "no index matches kb-notes-* — this is not a search result; prefixes on this node: aikb, kb-notes, secret-vault (34 more); closest: kb-notes (search it with prefix \"kb-notes\")"
        });
        let diag_allowed =
            extract_zero_hits_diagnostic(&leaky_allowed_closest, &cfg, &allowed_notes_only, "all")
                .unwrap();
        assert_eq!(
            diag_allowed.suggested_prefixes,
            vec!["kb-notes".to_string()]
        );
        let detail_allowed = diag_allowed.detail.as_deref().unwrap();
        assert!(!detail_allowed.contains("secret-vault"));
        assert!(!detail_allowed.contains("aikb"));
        assert!(!detail_allowed.contains("34 more"));

        // Control pair 2: Configured-but-disallowed opt-in source (`kb-inbox`) MUST be blocked when
        // active query targets `notes`, and ALLOWED when `kb-inbox` IS in active `allowed_sources`.
        let opt_in_hint = json!({
            "zero_hits_reason": "no_index",
            "zero_hits_hint": "no index matches kb-notes-* — this is not a search result; closest: kb-inbox (search it with prefix \"kb-inbox\")"
        });
        let blocked_inbox =
            extract_zero_hits_diagnostic(&opt_in_hint, &cfg, &allowed_notes_only, "all").unwrap();
        assert!(
            blocked_inbox.suggested_prefixes.is_empty(),
            "opt-in kb-inbox must be filtered out when target=notes"
        );
        let allowed_inbox =
            extract_zero_hits_diagnostic(&opt_in_hint, &cfg, &allowed_with_inbox, "all").unwrap();
        assert_eq!(
            allowed_inbox.suggested_prefixes,
            vec!["kb-inbox".to_string()],
            "control: kb-inbox must pass when active query includes it"
        );

        // Control pair 3: Overlapping prefix shadowing — `kb` allowed, `kb-private` disallowed.
        // Longest-prefix ownership MUST resolve `kb-private-docs` to `priv_nested` and block it,
        // while `kb-docs` (owned by `pub_root`) passes!
        let shadow_disallowed = json!({
            "_xerj": {
                "hints": [{
                    "code": "unknown_value",
                    "reason": "no results: `ax_format` has no value `rs` in `kb-private-docs`. Values seen in a sample of this index include: md."
                }]
            }
        });
        assert_eq!(
            extract_zero_hits_diagnostic(&shadow_disallowed, &cfg, &allowed_pub_root, "code"),
            None,
            "overlapping disallowed prefix kb-private-docs must not bypass firewall via shorter prefix kb"
        );
        let shadow_allowed = json!({
            "_xerj": {
                "hints": [{
                    "code": "unknown_value",
                    "reason": "no results: `ax_format` has no value `rs` in `kb-docs`. Values seen in a sample of this index include: md."
                }]
            }
        });
        assert!(
            extract_zero_hits_diagnostic(&shadow_allowed, &cfg, &allowed_pub_root, "code")
                .is_some(),
            "control: kb-docs owned by allowed pub_root must pass"
        );

        // Control pair 4: Secret-like patterns in hints or reason MUST be dropped fail-closed,
        // while benign sample values pass through.
        // Build synthetic credential fixtures at runtime so static secret scanners stay clean.
        let fake_sk = format!("{}-ant-api03-1234567890abcdef", "sk");
        let fake_ghp = format!("{}_1234567890abcdefghijklmnop", "ghp");
        let fake_aws = format!("{}IOSFODNN7EXAMPLE", "AKIA");
        let secret_payloads = [
            format!("no results: `body` has no value `x` in `kb-notes-*`. Values seen in a sample of this index include: {fake_sk}."),
            "no results: `body` has no value `x` in `kb-notes-*`. Values seen in a sample of this index include: API_KEY=topsecret_value_99.".to_string(),
            format!("no results: `body` has no value `x` in `kb-notes-*`. Values seen in a sample of this index include: {fake_ghp}."),
            format!("no results: `body` has no value `x` in `kb-notes-*`. Values seen in a sample of this index include: {fake_aws}."),
            "no results: `body` has no value `x` in `kb-notes-*`. Values seen in a sample of this index include: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig.".to_string(),
            "no results: `ax_path` has no value `x` in `kb-notes-*`. Values seen in a sample of this index include: prod.env, server.key.".to_string(),
            "no results: `body` has no value `x` in `kb-notes-*`. Contact http://127.0.0.1:9200/_cat/indices.".to_string(),
        ];
        for secret_reason in &secret_payloads {
            let raw = json!({
                "_xerj": {
                    "hints": [{ "code": "unknown_value", "reason": secret_reason }]
                }
            });
            assert_eq!(
                extract_zero_hits_diagnostic(&raw, &cfg, &allowed_notes_only, "all"),
                None,
                "secret-bearing hint must be dropped fail-closed: {secret_reason}"
            );
        }

        // Control pair 5: HTTP 404-style `_xerj.hints` with mixed allowed/disallowed `candidates`
        // and node-wide prefix dump keeps ONLY allowed candidate.
        let mixed_candidates = json!({
            "_xerj": {
                "hints": [{
                    "reason": "no index matches [kb-notes-doc]. Existing index name(s) close to that: kb-notes-docs, aikb-docs, kb-inbox-docs. Indices on this node use these prefixes: aikb-*, inbox-*, kb-*. `GET /_cat/indices?v` lists every index that actually exists.",
                    "candidates": ["kb-notes-docs", "aikb-docs", "kb-inbox-docs"]
                }]
            }
        });
        let diag_cand =
            extract_zero_hits_diagnostic(&mixed_candidates, &cfg, &allowed_notes_only, "all")
                .unwrap();
        assert_eq!(
            diag_cand.suggested_prefixes,
            vec!["kb-notes-docs".to_string()]
        );
        let detail_cand = diag_cand.detail.as_deref().unwrap_or("");
        for forbidden in ["aikb", "inbox", "_cat/indices"] {
            assert!(
                !detail_cand.contains(forbidden),
                "disallowed token '{forbidden}' leaked into detail: {detail_cand}"
            );
        }

        // Control pair 6: Multi-prefix comma expression (verified live rc.105 `/p11-*,p02-*/_search`
        // output) MUST pass when EVERY prefix is allowed, and fail closed if ANY prefix is disallowed.
        let allowed_default_two = resolve_prefixes(&cfg, None, None, false).unwrap();
        let multi_allowed = json!({
            "_xerj": {
                "hints": [{
                    "code": "unknown_value",
                    "reason": "no results: `ax_format` has no value `rs` in `kb-notes-*,kb-*`. Values seen in a sample of this index include: md, txt."
                }]
            }
        });
        let diag_multi_ok =
            extract_zero_hits_diagnostic(&multi_allowed, &cfg, &allowed_default_two, "code")
                .unwrap();
        assert_eq!(diag_multi_ok.reason, "unknown_value");
        assert!(diag_multi_ok
            .detail
            .as_deref()
            .unwrap()
            .contains("`kb-notes-*,kb-*`"));

        let multi_tainted_optin = json!({
            "_xerj": {
                "hints": [{
                    "code": "unknown_value",
                    "reason": "no results: `ax_format` has no value `rs` in `kb-notes-*,kb-inbox-*`. Values seen in a sample of this index include: md, txt."
                }]
            }
        });
        assert_eq!(
            extract_zero_hits_diagnostic(&multi_tainted_optin, &cfg, &allowed_default_two, "code"),
            None,
            "multi-prefix expression containing disallowed opt-in kb-inbox-* must fail closed"
        );

        let multi_tainted_unconfigured = json!({
            "_xerj": {
                "hints": [{
                    "code": "unknown_value",
                    "reason": "no results: `ax_format` has no value `rs` in `kb-notes-*,secret-vault-*`. Values seen in a sample of this index include: md, txt."
                }]
            }
        });
        assert_eq!(
            extract_zero_hits_diagnostic(
                &multi_tainted_unconfigured,
                &cfg,
                &allowed_default_two,
                "code"
            ),
            None,
            "multi-prefix expression containing unconfigured secret-vault-* must fail closed"
        );

        // Control pair 7: JSON serializer includes zero_hits_reason on 0-hit diagnostic and omits on non-zero.
        let json_with_diag = search_response_to_json(&SearchResponse {
            query: "foo".to_string(),
            scope: "code".to_string(),
            group: "all".to_string(),
            mode_used: "bm25".to_string(),
            took_ms: 4,
            total: 0,
            fuzzy_used: false,
            anchor_relaxed: false,
            pinyin_corrections: Vec::new(),
            hits: Vec::new(),
            zero_hits_reason: Some(diag_multi_ok),
        });
        assert_eq!(
            json_with_diag
                .get("zero_hits_reason")
                .and_then(Value::as_str),
            Some("unknown_value")
        );
        assert!(json_with_diag.get("zero_hits_hint").is_some());

        let json_without_diag = search_response_to_json(&SearchResponse {
            query: "foo".to_string(),
            scope: "docs".to_string(),
            group: "all".to_string(),
            mode_used: "bm25".to_string(),
            took_ms: 2,
            total: 1,
            fuzzy_used: false,
            anchor_relaxed: false,
            pinyin_corrections: Vec::new(),
            hits: Vec::new(),
            zero_hits_reason: None,
        });
        assert!(json_without_diag.get("zero_hits_reason").is_none());
        assert!(json_without_diag.get("zero_hits_hint").is_none());
        assert!(json_without_diag.get("suggested_prefixes").is_none());
    }

    #[test]
    fn code_search_boosts_top_level_ast_symbol_name_and_impl() {
        let cfg = test_config();
        let info = analyze_query("build_autoindex_cmd", &cfg);
        let dsl = build_search_body("build_autoindex_cmd", &info, 6, "bm25", "code", true, false);
        let dsl_str = dsl.to_string();
        assert!(
            dsl_str.contains("\"name\":{\"boost\"")
                || dsl_str.contains("\"name\":{\"case_insensitive\""),
            "expected top-level AST symbol `name` keyword boost in code search DSL, got: {dsl_str}"
        );
        assert!(
            dsl_str.contains("impl^"),
            "expected AST `impl` text field in code search DSL, got: {dsl_str}"
        );
        let src_fields = dsl.get("_source").and_then(Value::as_array).unwrap();
        for required in ["name", "kind", "language", "ax_locator"] {
            assert!(
                src_fields.contains(&json!(required)),
                "_source must request AST symbol metadata field '{required}'"
            );
        }
        assert!(
            !src_fields.contains(&json!("impl")),
            "bm25 slim _source should rely on fields._passage rather than full impl text"
        );

        // Verify `normalize_hits` resolves an AST symbol record (which has `code`/`impl` and no `body`)
        // with exact `start_line-end_line` and byte-exact `xerj://...&f=code` citation.
        let ast_raw = json!({
            "hits": {
                "total": { "value": 1, "relation": "eq" },
                "hits": [{
                    "_index": "kb-docs-v1",
                    "_id": "ast-sym-1",
                    "_score": 182.4,
                    "_source": {
                        "ax_path": "autoloop/xerj_hub.py",
                        "ax_format": "py",
                        "ax_locator": "code:1919:build_autoindex_cmd",
                        "title": "build_autoindex_cmd",
                        "name": "build_autoindex_cmd",
                        "kind": "function",
                        "language": "python",
                        "start_line": 1919,
                        "end_line": 1962,
                        "code": "def build_autoindex_cmd(binary: str) -> list[str]:",
                        "impl": "def build_autoindex_cmd(binary: str) -> list[str]:\n    return [binary]"
                    }
                }]
            }
        });
        let allowed: Vec<&SourceConfig> = cfg.sources.iter().collect();
        let hits = normalize_hits(&ast_raw, &cfg, &allowed, 240);
        assert_eq!(hits.len(), 1);
        let h0 = hits.first().unwrap();
        assert_eq!(h0.lines, "1919-1962");
        assert_eq!(
            h0.cite.as_deref(),
            Some("xerj://kb-docs-v1/ast-sym-1#b=0-50&f=code")
        );
    }

    #[test]
    fn def_query_handles_qualified_identifiers_kind_lang_dedup_and_firewall_negative_controls() {
        assert_eq!(
            split_qualified_symbol("`Sift::furnish()`"),
            (Some("Sift"), "furnish")
        );
        assert_eq!(
            split_qualified_symbol("pkg.Client.send"),
            (Some("pkg.Client"), "send")
        );
        assert_eq!(
            split_qualified_symbol("euler angles to rotation"),
            (None, "euler angles to rotation")
        );

        let dsl = build_def_body("`Sift::furnish()`", Some("fn"), Some("rs"), 20);
        let dsl_str = dsl.to_string();
        assert!(dsl_str.contains("\"value\":\"furnish\""));
        assert!(dsl_str.contains("\"query\":\"Sift\""));
        assert!(dsl_str.contains("\"code:\""));
        assert!(dsl_str.contains("\"function\""));
        assert!(dsl_str.contains("\"method\""));
        assert!(dsl_str.contains("\"rust\""));

        let cfg = KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[security]
exclude = []

[[groups]]
key = "code"
label = "Code"

[[groups]]
key = "deps"
label = "Reference SDKs"

[[sources]]
key = "core_code"
name = "Core Code"
path = "/tmp/core"
prefix = "kb-code"
group = "code"
default_included = true
exclude = ["payroll/**"]

[[sources]]
key = "deps_cf"
name = "Cloudflare SDK"
path = "/tmp/deps/cf"
prefix = "kb-deps-cf"
group = "deps"
default_included = false
"#,
            Path::new("def_ctrl.toml"),
        )
        .unwrap();

        // Negative-Control Pair 1: Opt-in `deps` source is excluded from default resolution,
        // and included ONLY when `group="deps"`, `target="deps_cf"`, or `include_non_default=true`.
        let default_srcs = resolve_prefixes(&cfg, None, None, false).unwrap();
        assert_eq!(default_srcs.len(), 1);
        assert_eq!(default_srcs.first().unwrap().key, "core_code");

        let deps_srcs = resolve_prefixes(&cfg, None, Some("deps"), true).unwrap();
        assert_eq!(deps_srcs.len(), 1);
        assert_eq!(deps_srcs.first().unwrap().key, "deps_cf");

        // Negative-Control Pair 2: Secret files (`prod.env`, `my_secret_helper.rs`), per-source
        // excluded paths (`payroll/bonus.rs`), and traversal paths (`../escape.rs`) MUST be dropped
        // by `normalize_def_hits`, while valid AST definitions preserve multi-line signatures & deduplicate!
        let sig = "pub fn furnish(\n    width: usize,\n    depth: usize,\n) -> Self";
        let raw_resp = json!({
            "took": 7,
            "hits": {
                "total": { "value": 7, "relation": "eq" },
                "hits": [
                    {
                        "_index": "kb-code-docs",
                        "_id": "blocked-env",
                        "_score": 300.0,
                        "_source": {
                            "ax_path": "prod.env",
                            "ax_format": "rs",
                            "name": "furnish",
                            "start_line": 1,
                            "code": "API_KEY=leaked"
                        }
                    },
                    {
                        "_index": "kb-code-docs",
                        "_id": "blocked-secret",
                        "_score": 290.0,
                        "_source": {
                            "ax_path": "src/my_secret_helper.rs",
                            "ax_format": "rs",
                            "name": "furnish",
                            "start_line": 5,
                            "code": "pub fn furnish_secret() {}"
                        }
                    },
                    {
                        "_index": "kb-code-docs",
                        "_id": "blocked-excl",
                        "_score": 280.0,
                        "_source": {
                            "ax_path": "payroll/bonus.rs",
                            "ax_format": "rs",
                            "name": "furnish",
                            "start_line": 10,
                            "code": "pub fn furnish_payroll() {}"
                        }
                    },
                    {
                        "_index": "kb-code-docs",
                        "_id": "blocked-traversal",
                        "_score": 270.0,
                        "_source": {
                            "ax_path": "../outside/escape.rs",
                            "ax_format": "rs",
                            "name": "furnish",
                            "start_line": 12,
                            "code": "pub fn furnish_escape() {}"
                        }
                    },
                    {
                        "_index": "kb-code-docs",
                        "_id": "good-ast-42",
                        "_score": 195.5,
                        "_source": {
                            "ax_path": "src/sift.rs",
                            "ax_format": "rs",
                            "ax_locator": "code:42:furnish",
                            "name": "furnish",
                            "kind": "function",
                            "language": "rust",
                            "start_line": 42,
                            "end_line": 58,
                            "code": sig
                        }
                    },
                    {
                        "_index": "kb-code-docs",
                        "_id": "dup-loc-42",
                        "_score": 92.0,
                        "_source": {
                            "ax_path": "src/sift.rs",
                            "ax_format": "rs",
                            "name": "furnish",
                            "start_line": 42,
                            "end_line": 42,
                            "defs": "pub fn furnish"
                        }
                    },
                    {
                        "_index": "kb-code-docs",
                        "_id": "distinct-loc-120",
                        "_score": 88.0,
                        "_source": {
                            "ax_path": "src/sift.rs",
                            "ax_format": "rs",
                            "ax_locator": "code:120:furnish_with_seed",
                            "name": "furnish_with_seed",
                            "kind": "method",
                            "language": "rust",
                            "start_line": 120,
                            "end_line": 131,
                            "code": "pub fn furnish_with_seed(seed: u64) -> Self"
                        }
                    }
                ]
            }
        });

        let allowed_defs: Vec<&SourceConfig> = cfg.sources.iter().collect();
        let defs = normalize_def_hits(&raw_resp, &cfg, &allowed_defs, 5);
        assert_eq!(
            defs.len(),
            2,
            "expected 4 blocked + 1 deduped, leaving 2 valid defs"
        );
        let d0 = defs.first().unwrap();
        assert_eq!(d0.name, "furnish");
        assert_eq!(d0.kind, "function");
        assert_eq!(d0.language, "rust");
        assert_eq!(d0.lines, "42-58");
        assert_eq!(d0.code, sig);
        assert_eq!(
            d0.cite.as_deref(),
            Some(format!("xerj://kb-code-docs/good-ast-42#b=0-{}&f=code", sig.len()).as_str())
        );
        let d1 = defs.get(1).unwrap();
        assert_eq!(d1.lines, "120-131");

        let formatted = format_def_text(&DefResponse {
            symbol: "Sift::furnish".to_string(),
            kind_filter: Some("fn".to_string()),
            lang_filter: Some("rs".to_string()),
            group: "all".to_string(),
            took_ms: 7,
            total: 7,
            hits: defs,
            zero_hits_reason: None,
        });
        let expected_sift = Path::new("/tmp/core").join("src/sift.rs");
        assert!(formatted.contains("[Core Code] furnish [function · rust]"));
        assert!(
            formatted.contains(&format!("path: {}:42-58", expected_sift.display())),
            "got:\n{formatted}"
        );
        assert!(formatted.contains("     pub fn furnish(\n         width: usize,"));
        assert!(!formatted.contains("API_KEY"));
        assert!(!formatted.contains("payroll"));
    }

    #[test]
    fn fetch_status_surfaces_indices_error_instead_of_false_zero_docs() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                if req.starts_with("GET /_cat/indices") {
                    let body = r#"{"error":"busy"}"#;
                    let resp = format!(
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    drop(stream.write_all(resp.as_bytes()));
                } else {
                    let body = r#"{"status":"ok"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    drop(stream.write_all(resp.as_bytes()));
                }
            }
        });

        let tmp_dir = std::env::temp_dir()
            .display()
            .to_string()
            .replace('\\', "\\\\");
        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"
[[sources]]
key = "notes"
name = "Notes"
path = "{tmp_dir}"
prefix = "kb-notes"
group = "default"
"#
            ),
            Path::new("test.toml"),
        )
        .expect("parse cfg");
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        let st = fetch_status(&cfg, &client);
        handle.join().expect("server thread");

        assert!(st.ok, "health check succeeded so engine should be online");
        let rendered = format_status_text(&st);
        assert!(
            rendered.contains("index stats unavailable"),
            "must surface indices fetch failure instead of silent 0 docs, got:\n{rendered}"
        );
        assert!(
            !rendered.contains("Total indexed passages: 0"),
            "must not claim 0 passages when /_cat/indices failed, got:\n{rendered}"
        );
        assert!(
            !rendered.contains("| 0 docs |"),
            "must not claim 0 docs per source when /_cat/indices failed, got:\n{rendered}"
        );
        assert!(
            rendered.contains("| unknown docs |"),
            "source line should show unknown docs when /_cat/indices failed, got:\n{rendered}"
        );
    }

    #[test]
    fn fetch_status_handles_timeout_non_array_and_healthy_counts() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;

        let tmp_dir = std::env::temp_dir()
            .display()
            .to_string()
            .replace('\\', "\\\\");

        // 1. Timeout on /_cat/indices -> surfaces error instead of false 0 docs
        let listener_slow = TcpListener::bind("127.0.0.1:0").expect("bind slow");
        let port_slow = listener_slow.local_addr().expect("addr").port();
        let h_slow = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener_slow.accept().expect("accept");
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                if req.starts_with("GET /_cat/indices") {
                    thread::sleep(Duration::from_millis(350));
                }
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                drop(stream.write_all(resp.as_bytes()));
            }
        });
        let cfg_slow = KbConfig::parse_toml(
            &format!(
                "[engine]\nurl = \"http://127.0.0.1:{port_slow}\"\n[[sources]]\nkey = \"notes\"\nname = \"Notes\"\npath = \"{tmp_dir}\"\nprefix = \"kb-notes\"\ngroup = \"default\"\n"
            ),
            Path::new("slow.toml"),
        )
        .expect("parse slow");
        let st_slow = fetch_status_with_timeouts(
            &cfg_slow,
            &ReadOnlyHttpClient::new(cfg_slow.endpoint.clone()),
            Duration::from_secs(1),
            Duration::from_millis(120),
        );
        h_slow.join().expect("join slow");
        assert!(st_slow.ok);
        assert!(st_slow.indices_error.is_some());
        let txt_slow = format_status_text(&st_slow);
        assert!(txt_slow.contains("index stats unavailable"));
        assert!(txt_slow.contains("| unknown docs |"));
        assert!(!txt_slow.contains("| 0 docs |"));

        // 2. Non-array JSON on /_cat/indices -> surfaces error
        let listener_obj = TcpListener::bind("127.0.0.1:0").expect("bind obj");
        let port_obj = listener_obj.local_addr().expect("addr").port();
        let h_obj = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener_obj.accept().expect("accept");
                let mut buf = [0u8; 1024];
                drop(stream.read(&mut buf));
                let body = r#"{"unexpected":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                drop(stream.write_all(resp.as_bytes()));
            }
        });
        let cfg_obj = KbConfig::parse_toml(
            &format!(
                "[engine]\nurl = \"http://127.0.0.1:{port_obj}\"\n[[sources]]\nkey = \"notes\"\nname = \"Notes\"\npath = \"{tmp_dir}\"\nprefix = \"kb-notes\"\ngroup = \"default\"\n"
            ),
            Path::new("obj.toml"),
        )
        .expect("parse obj");
        let st_obj = fetch_status(&cfg_obj, &ReadOnlyHttpClient::new(cfg_obj.endpoint.clone()));
        h_obj.join().expect("join obj");
        assert!(st_obj.ok);
        assert!(st_obj
            .indices_error
            .as_deref()
            .is_some_and(|e| e.contains("non-array")));

        // 3. Healthy array response -> aggregates docs accurately
        let listener_ok = TcpListener::bind("127.0.0.1:0").expect("bind ok");
        let port_ok = listener_ok.local_addr().expect("addr").port();
        let h_ok = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener_ok.accept().expect("accept");
                let mut buf = [0u8; 1024];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(buf.get(..n).unwrap_or(&[]));
                let body = if req.starts_with("GET /_cat/indices") {
                    r#"[{"index":"kb-notes-docs","docs.count":"42"}]"#
                } else {
                    r#"{"ok":true}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                drop(stream.write_all(resp.as_bytes()));
            }
        });
        let cfg_ok = KbConfig::parse_toml(
            &format!(
                "[engine]\nurl = \"http://127.0.0.1:{port_ok}\"\n[[sources]]\nkey = \"notes\"\nname = \"Notes\"\npath = \"{tmp_dir}\"\nprefix = \"kb-notes\"\ngroup = \"default\"\n"
            ),
            Path::new("ok.toml"),
        )
        .expect("parse ok");
        let st_ok = fetch_status(&cfg_ok, &ReadOnlyHttpClient::new(cfg_ok.endpoint.clone()));
        h_ok.join().expect("join ok");
        assert!(st_ok.ok);
        assert!(st_ok.indices_error.is_none());
        assert_eq!(st_ok.total_docs, 42);
        let txt_ok = format_status_text(&st_ok);
        assert!(txt_ok.contains("Total indexed passages: 42"));
        assert!(txt_ok.contains("| 42 docs |"));
    }

    #[test]
    fn hard_anchor_preserved_on_relaxation_preventing_false_positive_cjk_matches() {
        use std::io::Write;
        use std::net::{Shutdown, TcpListener};
        use std::thread;

        let cfg = test_config();
        let adv_q = "nonexistent_func_xyzzy 根本不存在的词条测试";
        let info = analyze_query(adv_q, &cfg);

        for scope in ["docs", "code", "all"] {
            let strict = build_search_body(adv_q, &info, 6, "bm25", scope, true, false);
            let relaxed = build_search_body(adv_q, &info, 6, "bm25", scope, false, true);

            // Both Pass 1 (`require_anchors=true`) and Pass 2 (`require_anchors=false`) MUST
            // keep the hard anchor `nonexistent_func_xyzzy` inside `query.bool.must` with
            // `minimum_should_match >= 1` and `operator: "and"`.
            let must_relaxed = relaxed
                .pointer("/query/bool/must")
                .and_then(Value::as_array)
                .expect("relaxed query must have must array");
            let anchor_must = must_relaxed
                .first()
                .expect("must[0] must be hard anchor bool");
            assert_eq!(
                anchor_must
                    .pointer("/bool/minimum_should_match")
                    .and_then(Value::as_u64),
                Some(1),
                "scope={scope}: hard anchor must never drop to 0 required matches on relaxation: {relaxed}"
            );
            let anchor_str = anchor_must.to_string();
            assert!(
                anchor_str.contains("nonexistent_func_xyzzy") && anchor_str.contains("\"operator\":\"and\""),
                "scope={scope}: hard anchor must enforce operator=and on identifier tokens: {anchor_str}"
            );
            assert!(!strict.to_string().contains("\"terms\":"));
            assert!(!relaxed.to_string().contains("\"terms\":"));
        }

        // End-to-end loopback check: Pass 1 & Pass 2 inspect sent DSL and verify hard anchor
        // stays mandatory in BOTH requests, returning 0 hits.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let srv = thread::spawn(move || {
            for pass in 0..2 {
                let (mut sock, _) = listener.accept().expect("accept");
                let req_bytes = crate::http_loopback::drain_http_request(&mut sock);
                let req_str = String::from_utf8_lossy(&req_bytes);
                let (_, json_body) = req_str.split_once("\r\n\r\n").expect("http body");
                let parsed: Value = serde_json::from_str(json_body).expect("valid dsl json");
                let must0_msm = parsed
                    .pointer("/query/bool/must/0/bool/minimum_should_match")
                    .and_then(Value::as_u64);
                assert_eq!(
                    must0_msm,
                    Some(1),
                    "pass {pass} dropped hard anchor quorum: {parsed}"
                );
                let must0_str = parsed
                    .pointer("/query/bool/must/0")
                    .map(Value::to_string)
                    .unwrap_or_default();
                assert!(must0_str.contains("nonexistent_func_xyzzy"));
                let empty_resp =
                    r#"{"took":2,"hits":{"total":{"value":0,"relation":"eq"},"hits":[]}}"#;
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{empty_resp}",
                    empty_resp.len()
                );
                sock.write_all(http.as_bytes()).expect("write");
                drop(sock.shutdown(Shutdown::Write));
            }
        });

        let cfg_live = KbConfig::parse_toml(
            &format!(
                "[engine]\nurl = \"http://127.0.0.1:{port}\"\n[[sources]]\nkey = \"docs\"\nname = \"Docs\"\npath = \"/tmp\"\nprefix = \"kb-docs\"\n"
            ),
            Path::new("d4.toml"),
        )
        .expect("cfg");
        let client = ReadOnlyHttpClient::new(cfg_live.endpoint.clone());
        let resp = execute_search(
            &cfg_live,
            &client,
            &SearchRequest {
                query: adv_q,
                target: None,
                group: None,
                scope: "docs",
                include_non_default: false,
                limit: 6,
                mode: "bm25",
                max_chars: 260,
            },
        )
        .expect("search ok");
        srv.join().expect("join");
        assert!(resp.hits.is_empty());
        assert_eq!(resp.total, 0);
    }

    #[test]
    fn overfetch_prevents_blocked_hit_starvation_and_slim_source_preserves_verified_cite() {
        let cfg = KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "docs"
name = "Docs"
path = "/tmp"
prefix = "kb-docs"
exclude = ["excluded_dir/**"]
"#,
            Path::new("d3.toml"),
        )
        .expect("cfg");

        let info = analyze_query("firewall", &cfg);
        let dsl = build_search_body("firewall", &info, 2, "bm25", "docs", true, false);
        // Bug D3 fix: limit=2 still over-fetches 16 candidates so top blocked hits cannot starve Top-K.
        assert_eq!(dsl.get("size").and_then(Value::as_u64), Some(16));

        // Simulate 4 top-ranked blocked hits above 2 valid slim-`_source` hits (no `_source.body`!).
        let excerpt_a = "Exact verified passage slice A.";
        let excerpt_b = "Exact verified passage slice B.";
        let raw = json!({
            "took": 3,
            "hits": {
                "total": { "value": 6, "relation": "eq" },
                "hits": [
                    {
                        "_index": "kb-docs-docs", "_id": "b1", "_score": 50.0,
                        "_source": { "ax_path": ".env", "ax_format": "txt", "title": "Env" },
                        "fields": { "_passage": [{ "field": "body", "start_offset": 0, "end_offset": 8, "text": "SECRET=1" }] }
                    },
                    {
                        "_index": "kb-docs-docs", "_id": "b2", "_score": 49.0,
                        "_source": { "ax_path": "excluded_dir/skip.md", "ax_format": "md", "title": "Skip" },
                        "fields": { "_passage": [{ "field": "body", "start_offset": 0, "end_offset": 4, "text": "skip" }] }
                    },
                    {
                        "_index": "kb-docs-docs", "_id": "b3", "_score": 48.0,
                        "_source": { "ax_path": "keys/server.pem", "ax_format": "txt", "title": "Pem" },
                        "fields": { "_passage": [{ "field": "body", "start_offset": 0, "end_offset": 4, "text": "cert" }] }
                    },
                    {
                        "_index": "kb-docs-docs", "_id": "v1", "_score": 10.0,
                        "_source": { "ax_path": "notes/general.md", "ax_format": "md", "title": "General Note", "start_line": 10, "end_line": 14 },
                        "fields": { "_passage": [{ "field": "body", "start_offset": 100, "end_offset": 100 + excerpt_a.len(), "text": excerpt_a }] }
                    },
                    {
                        "_index": "kb-docs-docs", "_id": "v1-dup", "_score": 9.8,
                        "_source": { "ax_path": "notes/general.md", "ax_format": "md", "title": "General Note", "start_line": 10, "end_line": 14 },
                        "fields": { "_passage": [{ "field": "body", "start_offset": 100, "end_offset": 100 + excerpt_a.len(), "text": excerpt_a }] }
                    },
                    {
                        "_index": "kb-docs-docs", "_id": "v2", "_score": 9.5,
                        "_source": { "ax_path": "docs/firewall.md", "ax_format": "md", "title": "Firewall Design", "start_line": 20, "end_line": 25 },
                        "fields": { "_passage": [{ "field": "body", "start_offset": 40, "end_offset": 40 + excerpt_b.len(), "text": excerpt_b }] }
                    }
                ]
            }
        });

        let allowed_norm: Vec<&SourceConfig> = cfg.sources.iter().collect();
        let norm = normalize_hits(&raw, &cfg, &allowed_norm, 260);
        assert_eq!(
            norm.len(),
            3,
            "3 blocked hits must be dropped, 3 valid remain before dedup"
        );
        let ranked = rerank_and_dedup_hits(norm, "firewall", &info, 2);
        assert_eq!(
            ranked.len(),
            2,
            "duplicate (abs_path, lines) hit must be deduped"
        );
        // In-process reranker promotes `docs/firewall.md` (`Firewall Design`) above `notes/general.md`!
        let top = ranked.first().expect("top hit");
        assert_eq!(top.rel_path, "docs/firewall.md");
        assert_eq!(
            top.cite.as_deref(),
            Some(
                format!(
                    "xerj://kb-docs-docs/v2#b=40-{}&f=body",
                    40 + excerpt_b.len()
                )
                .as_str()
            )
        );
    }

    #[test]
    fn index_router_filters_sidecars_routes_symbols_and_skips_guaranteed_400_hybrid() {
        use std::io::Write;
        use std::net::{Shutdown, TcpListener};
        use std::thread;

        let concrete_code = select_concrete_indices_for_prefix(
            "wechat-jiali",
            &[
                "wechat-jiali-docs".to_string(),
                "wechat-jiali-profiles-jiali".to_string(),
                "wechat-jiali-profiles-jiali-2".to_string(),
                "wechat-jiali-table-rows".to_string(),
            ],
            true,
        );
        assert_eq!(concrete_code, vec!["wechat-jiali-docs".to_string()]);
        let concrete_search = select_concrete_indices_for_prefix(
            "wechat-jiali",
            &[
                "wechat-jiali-docs".to_string(),
                "wechat-jiali-profiles-jiali".to_string(),
                "wechat-jiali-profiles-jiali-2".to_string(),
                "wechat-jiali-table-rows".to_string(),
            ],
            false,
        );
        assert_eq!(
            concrete_search,
            vec![
                "wechat-jiali-docs".to_string(),
                "wechat-jiali-profiles-jiali".to_string(),
                "wechat-jiali-profiles-jiali-2".to_string(),
            ]
        );

        // Verify `build_def_body` contains zero `"terms"` and zero `*`/`?` glob metacharacters.
        let def_dsl =
            build_def_body("KbConfig::parse_toml", Some("fn"), Some("rs"), 20).to_string();
        assert!(!def_dsl.contains("\"terms\":"));
        assert!(!def_dsl.contains('*') && !def_dsl.contains('?'));

        // Mock loopback testing:
        // 1) `kb_def("parse_toml")` with `IndexRouter` symbol bitmask routes directly to `/p-core-docs/_search` (skipping `p-other-docs` and sidecars!);
        // 2) `kb_search(mode="hybrid")` when `IndexRouter` knows `has_semantic_body == false` skips 400 `hybrid` and sends `bm25` directly in 1 request (`mode_used == "bm25_fallback"`).
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let srv = thread::spawn(move || {
            // Request 1: symbol-routed kb_def -> ONLY `/p-core-docs/_search`
            let (mut s1, _) = listener.accept().expect("accept 1");
            let r1 = crate::http_loopback::drain_http_request(&mut s1);
            let r1_str = String::from_utf8_lossy(&r1);
            assert!(
                r1_str.starts_with("POST /p-core-docs/_search"),
                "expected direct 1-index symbol route, got: {r1_str}"
            );
            let b1 = json!({
                "took": 1,
                "hits": {
                    "total": { "value": 1, "relation": "eq" },
                    "hits": [{
                        "_index": "p-core-docs",
                        "_id": "sym1",
                        "_score": 30.0,
                        "_source": {
                            "ax_path": "src/config.rs",
                            "ax_format": "rs",
                            "ax_locator": "code:400:parse_toml",
                            "name": "parse_toml",
                            "kind": "method",
                            "language": "rust",
                            "start_line": 400,
                            "end_line": 420,
                            "code": "pub(crate) fn parse_toml(raw: &str) -> Result<Self, String>"
                        }
                    }]
                }
            })
            .to_string();
            let h1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b1}",
                b1.len()
            );
            s1.write_all(h1.as_bytes()).expect("write 1");
            drop(s1.shutdown(Shutdown::Write));

            // Request 2: `mode="hybrid"` on pure-text target -> skips `hybrid` and sends 1 `bm25` request to `/p-law-docs/_search`!
            let (mut s2, _) = listener.accept().expect("accept 2");
            let r2 = crate::http_loopback::drain_http_request(&mut s2);
            let r2_str = String::from_utf8_lossy(&r2);
            assert!(
                r2_str.starts_with("POST /p-law-docs/_search"),
                "expected concrete -docs route without sidecars, got: {r2_str}"
            );
            assert!(
                !r2_str.contains("\"hybrid\""),
                "expected pure-text source to skip guaranteed-400 hybrid request: {r2_str}"
            );
            let b2 = json!({
                "took": 2,
                "hits": {
                    "total": { "value": 1, "relation": "eq" },
                    "hits": [{
                        "_index": "p-law-docs",
                        "_id": "law1",
                        "_score": 12.0,
                        "_source": { "ax_path": "civil.md", "ax_format": "md", "title": "第五百八十五条" },
                        "fields": { "_passage": [{ "field": "body", "start_offset": 0, "end_offset": 15, "text": "第五百八十五条" }] }
                    }]
                }
            })
            .to_string();
            let h2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b2}",
                b2.len()
            );
            s2.write_all(h2.as_bytes()).expect("write 2");
            drop(s2.shutdown(Shutdown::Write));
        });

        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"

[[sources]]
key = "core"
name = "Core"
path = "/tmp"
prefix = "p-core"
group = "code"

[[sources]]
key = "other_code"
name = "Other"
path = "/tmp"
prefix = "p-other"
group = "code"

[[sources]]
key = "law"
name = "Law"
path = "/tmp"
prefix = "p-law"
group = "law"
"#
            ),
            Path::new("rt.toml"),
        )
        .expect("cfg");

        let router = IndexRouter::from_entries(
            cfg.endpoint.raw_url.clone(),
            current_epoch_secs(),
            true,
            vec![
                SourceRouteEntry {
                    key: "core".to_string(),
                    prefix: "p-core".to_string(),
                    concrete_indices: vec!["p-core-docs".to_string()],
                    index_fingerprints: Vec::new(),
                    has_ast_or_code: true,
                    has_semantic_body: true,
                    semantic_indices: vec!["p-core-docs".to_string()],
                    keyword_only_indices: Vec::new(),
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: true,
                    symbol_hashes: vec![hash_symbol_lower("parse_toml")],
                },
                SourceRouteEntry {
                    key: "other_code".to_string(),
                    prefix: "p-other".to_string(),
                    concrete_indices: vec!["p-other-docs".to_string()],
                    index_fingerprints: Vec::new(),
                    has_ast_or_code: true,
                    has_semantic_body: true,
                    semantic_indices: vec!["p-other-docs".to_string()],
                    keyword_only_indices: Vec::new(),
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: true,
                    symbol_hashes: vec![hash_symbol_lower("other_fn")],
                },
                SourceRouteEntry {
                    key: "law".to_string(),
                    prefix: "p-law".to_string(),
                    concrete_indices: vec!["p-law-docs".to_string()],
                    index_fingerprints: Vec::new(),
                    has_ast_or_code: false,
                    has_semantic_body: false,
                    semantic_indices: Vec::new(),
                    keyword_only_indices: Vec::new(),
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: true,
                    symbol_hashes: Vec::new(),
                },
            ],
        );
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());

        let def_resp = execute_def_routed(
            &cfg,
            &client,
            &DefRequest {
                symbol: "KbConfig::parse_toml",
                kind: Some("fn"),
                lang: Some("rs"),
                target: None,
                group: None,
                include_non_default: false,
                limit: 5,
            },
            Some(&router),
        )
        .expect("def routed");
        assert_eq!(def_resp.hits.len(), 1);
        assert_eq!(
            def_resp.hits.first().map(|h| h.name.as_str()),
            Some("parse_toml")
        );

        let hyb_resp = execute_search_routed(
            &cfg,
            &client,
            &SearchRequest {
                query: "第五百八十五条",
                target: Some("law"),
                group: None,
                scope: "docs",
                include_non_default: true,
                limit: 5,
                mode: "hybrid",
                max_chars: 260,
            },
            Some(&router),
        )
        .expect("hybrid routed");
        assert_eq!(hyb_resp.mode_used, "bm25_fallback");
        assert_eq!(hyb_resp.hits.len(), 1);

        srv.join().expect("join");
    }

    #[test]
    fn context_lines_negative_controls_enforce_read_passage_confinement_and_preserve_cite() {
        let tmp = std::env::temp_dir().join(format!("kbwall_ctx_neg_{}", std::process::id()));
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&tmp).expect("mkdir");
        let safe_file = tmp.join("safe.rs");
        fs::write(
            &safe_file,
            "line 1\nline 2\npub fn target_fn() {\n    println!(\"ok\");\n}\nline 6\n",
        )
        .expect("write safe");
        let secret_file = tmp.join("prod.env");
        fs::write(&secret_file, "API_KEY=top_secret_never_leak\n").expect("write secret");

        let make_cfg = |allow_read: bool| {
            KbConfig::parse_toml(
                &format!(
                    r#"
[engine]
url = "http://127.0.0.1:9200"

[security]
allow_passage_read = {allow_read}

[[sources]]
key = "code"
name = "Code"
path = "{}"
prefix = "kb-code"
"#,
                    tmp.display().to_string().replace('\\', "\\\\")
                ),
                Path::new("ctx.toml"),
            )
            .expect("cfg")
        };

        let make_hits = || {
            vec![
                SearchHit {
                    index: "kb-code-docs".to_string(),
                    doc_id: "d1".to_string(),
                    cite: Some("xerj://kb-code-docs/d1#b=14-35&f=code".to_string()),
                    target_key: "code".to_string(),
                    target_name: "Code".to_string(),
                    group: "general".to_string(),
                    format: "rs".to_string(),
                    rel_path: "safe.rs".to_string(),
                    abs_path: safe_file.display().to_string(),
                    title: "target_fn".to_string(),
                    lines: "3-4".to_string(),
                    page: None,
                    pdf_pages_total: None,
                    score: 10.0,
                    snippet: "pub fn target_fn()".to_string(),
                    context: None,
                },
                SearchHit {
                    index: "kb-code-docs".to_string(),
                    doc_id: "d2".to_string(),
                    cite: None,
                    target_key: "code".to_string(),
                    target_name: "Code".to_string(),
                    group: "general".to_string(),
                    format: "txt".to_string(),
                    rel_path: "prod.env".to_string(),
                    abs_path: secret_file.display().to_string(),
                    title: "env".to_string(),
                    lines: "1".to_string(),
                    page: None,
                    pdf_pages_total: None,
                    score: 9.0,
                    snippet: "redacted".to_string(),
                    context: None,
                },
            ]
        };

        // Positive + Secret Negative Control: `allow_passage_read = true` attaches bounded lines
        // for `safe.rs` (preserving `cite: xerj://...`) while blocking `.env` completely!
        let cfg_on = make_cfg(true);
        let mut hits_on = make_hits();
        attach_hit_contexts(&mut hits_on, &cfg_on, 1);
        let h_safe = hits_on.first().expect("safe hit");
        assert_eq!(
            h_safe.cite.as_deref(),
            Some("xerj://kb-code-docs/d1#b=14-35&f=code")
        );
        let ctx_text = h_safe.context.as_deref().expect("safe context attached");
        assert!(ctx_text.contains("2 | line 2"));
        assert!(ctx_text.contains("3 | pub fn target_fn() {"));
        assert!(ctx_text.contains("5 | }"));
        assert!(!ctx_text.contains("1 | line 1"));
        assert_eq!(
            hits_on.get(1).and_then(|h| h.context.as_deref()),
            None,
            "secret .env file must NEVER expand context_lines"
        );

        // Policy Negative Control: `allow_passage_read = false` blocks ALL `context_lines` reads!
        let cfg_off = make_cfg(false);
        let mut hits_off = make_hits();
        attach_hit_contexts(&mut hits_off, &cfg_off, 2);
        assert_eq!(hits_off.first().and_then(|h| h.context.as_deref()), None);

        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn rrf_fusion_combines_multi_query_rankings_and_deduplicates_locations() {
        let mk = |id: &str, path: &str, lines: &str, score: f64| SearchHit {
            index: "kb-docs".to_string(),
            doc_id: id.to_string(),
            cite: Some(format!("xerj://kb-docs/{id}#b=0-10&f=body")),
            target_key: "docs".to_string(),
            target_name: "Docs".to_string(),
            group: "notes".to_string(),
            format: "md".to_string(),
            rel_path: path.to_string(),
            abs_path: format!("/tmp/{path}"),
            title: id.to_string(),
            lines: lines.to_string(),
            page: None,
            pdf_pages_total: None,
            score,
            snippet: "snippet".to_string(),
            context: None,
        };
        // `shared.md:10-20` ranks #2 in list A and #2 in list B (`2 / 62 = 0.0323`),
        // outranking `only_a.md:1-5` (#1 in list A only, `1 / 61 = 0.0164`)!
        let list_a = vec![
            mk("a1", "only_a.md", "1-5", 12.0),
            mk("sh", "shared.md", "10-20", 11.0),
        ];
        let list_b = vec![
            mk("b1", "only_b.md", "1-5", 14.0),
            mk("sh", "shared.md", "10-20", 10.5),
        ];
        let fused = fuse_rrf_hit_lists(&[list_a, list_b], 5);
        assert_eq!(
            fused.len(),
            3,
            "duplicate shared.md:10-20 must fuse into 1 hit"
        );
        assert_eq!(
            fused.first().map(|h| h.rel_path.as_str()),
            Some("shared.md"),
            "hit corroborated across multiple queries must rank #1 under RRF"
        );
    }

    #[test]
    fn q1_q2_q3_regressions_metadata_passage_concept_synonym_quorum_and_structural_identifiers() {
        let cfg = KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[query]
synonyms = [
    ["归母净利润", "股东应占溢利", "本公司权益持有人应占溢利", "net income attributable"],
    ["资本开支", "资本支出", "capex", "capital expenditure"],
    ["回购", "股份回购", "购回股份", "buyback"]
]

[[sources]]
key = "invest"
name = "Invest"
path = "/tmp"
prefix = "fintruth"
group = "invest"
"#,
            Path::new("q123.toml"),
        )
        .expect("cfg");

        // [Q1] `fts_terms_disjunction` emits metacharacter-free `wildcard` (`case_insensitive: false`)
        // so XERJ `_passage` never selects `ax_format`, AND `normalize_hits` strips any metadata `_passage`.
        let fmt_filter = fts_terms_disjunction("ax_format", DOC_FORMATS);
        let fmt_str = fmt_filter.to_string();
        assert!(fmt_str.contains("\"wildcard\""));
        assert!(!fmt_str.contains("\"term\":"));
        assert!(!fmt_str.contains('*') && !fmt_str.contains('?'));

        let raw_bad_passage = json!({
            "hits": {
                "hits": [{
                    "_index": "fintruth-docs",
                    "_id": "doc1",
                    "_score": 10.0,
                    "_source": {
                        "ax_path": "report.pdf",
                        "ax_format": "pdf",
                        "title": "Alibaba Buyback Report"
                    },
                    "fields": {
                        "_passage": [{
                            "field": "ax_format",
                            "start_offset": 0,
                            "end_offset": 3,
                            "text": "pdf"
                        }]
                    }
                }]
            }
        });
        let allowed_q1: Vec<&SourceConfig> = cfg.sources.iter().collect();
        let hits_q1 = normalize_hits(&raw_bad_passage, &cfg, &allowed_q1, 260);
        let h0 = hits_q1.first().expect("hit");
        assert_ne!(
            h0.snippet, "pdf",
            "ax_format metadata must never pollute snippet"
        );
        assert_eq!(h0.snippet, "Alibaba Buyback Report");
        assert!(
            !h0.cite.as_deref().unwrap_or("").contains("f=ax_format"),
            "ax_format metadata must never pollute cite URI"
        );

        // [Q2] Entity + Finance Synonym (`"英伟达 资本开支"` & `"腾讯 股东应占溢利"`):
        // synonyms expand INSIDE the metric concept unit (including ASCII `"capex"`), while
        // Pass 1 enforces `minimum_should_match: 2` across `[Entity, Metric_or_Synonyms]`.
        let nvda_info = analyze_query("英伟达 资本开支", &cfg);
        assert_eq!(nvda_info.cjk_concept_groups.len(), 2);
        assert!(
            nvda_info
                .cjk_concept_groups
                .get(1)
                .is_some_and(|g| g.iter().any(|s| s == "capex")),
            "metric concept group must retain ASCII synonym 'capex': {:?}",
            nvda_info.cjk_concept_groups
        );
        let nvda_dsl = build_search_body(
            "英伟达 资本开支",
            &nvda_info,
            6,
            "bm25",
            "docs",
            true,
            false,
        );
        assert_eq!(
            nvda_dsl
                .pointer("/query/bool/must/0/bool/minimum_should_match")
                .and_then(Value::as_u64),
            Some(2),
            "2-concept entity+metric query must require both concepts (Entity AND Metric_or_Synonym): {nvda_dsl}"
        );
        assert!(nvda_dsl.to_string().contains("\"capex\""));

        // Unspaced compound `"腾讯股东应占溢利"` also splits cleanly into 2 required concepts!
        let unspaced_info = analyze_query("腾讯股东应占溢利", &cfg);
        assert_eq!(unspaced_info.cjk_concept_groups.len(), 2);

        // Sparse-hit backfill on `"阿里巴巴 股份回购"` keeps entity Concept 0 strict (`operator=and`)
        // AND preserves `minimum_should_match: 2` across both concept units while relaxing metric bigrams.
        let baba_info = analyze_query("阿里巴巴 股份回购", &cfg);
        assert_eq!(baba_info.cjk_concept_groups.len(), 2);
        let baba_bf =
            build_cjk_sparse_backfill_body("阿里巴巴 股份回购", &baba_info, 6, "bm25", "docs");
        assert_eq!(
            baba_bf
                .pointer("/query/bool/must/0/bool/minimum_should_match")
                .and_then(Value::as_u64),
            Some(2),
            "sparse backfill must still require BOTH entity and relaxed metric concepts: {baba_bf}"
        );
        assert_eq!(
            baba_bf
                .pointer("/query/bool/must/0/bool/should/0/multi_match/operator")
                .and_then(Value::as_str),
            Some("and"),
            "entity concept 0 must stay strict operator=and during sparse backfill: {baba_bf}"
        );

        // [Q3] Structural code identifier (`no_such_method_x9182`) paired with a plain >=4-char
        // prose word (`Rust`) + CJK (`零分配性能优化`) MUST remain mandatory even on Pass 2 relaxation!
        let adv_n09 = "no_such_method_x9182 Rust零分配性能优化";
        let n09_info = analyze_query(adv_n09, &cfg);
        assert!(is_structural_identifier_anchor("no_such_method_x9182"));
        assert!(!is_structural_identifier_anchor("Rust"));
        for scope in ["docs", "code", "all"] {
            let relaxed = build_search_body(adv_n09, &n09_info, 6, "bm25", scope, false, true);
            let must_arr = relaxed
                .pointer("/query/bool/must")
                .and_then(Value::as_array)
                .expect("must array");
            let has_mandatory_structural = must_arr.iter().any(|clause| {
                let s = clause.to_string();
                s.contains("no_such_method_x9182")
                    && !s.contains("\"Rust\"")
                    && clause
                        .pointer("/bool/minimum_should_match")
                        .and_then(Value::as_u64)
                        == Some(1)
            });
            assert!(
                has_mandatory_structural,
                "scope={scope}: relaxed query must keep structural identifier mandatory in its own must clause: {relaxed}"
            );
        }
    }

    #[test]
    fn p0_1_overlapping_prefix_drops_out_of_scope_hits_and_blocks_context_lines_leak() {
        use std::io::Write;
        use std::net::{Shutdown, TcpListener};
        use std::sync::{Arc, Mutex};
        use std::thread;

        let tmp = std::env::temp_dir().join(format!("kbwall_p0_1_{}", std::process::id()));
        drop(fs::remove_dir_all(&tmp));
        let pub_dir = tmp.join("kb");
        let priv_dir = tmp.join("private");
        fs::create_dir_all(&pub_dir).expect("mkdir pub");
        fs::create_dir_all(&priv_dir).expect("mkdir priv");
        let priv_file = priv_dir.join("notes.md");
        fs::write(
            &priv_file,
            "PRIVATE_LINE_1 salary review confidential\nPRIVATE_LINE_2 alpha\n",
        )
        .expect("write priv");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let seen_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen_srv = Arc::clone(&seen_paths);

        // Mock engine mimics an engine that ignores `-peer-*` exclusion and returns `kb-notes-docs`
        // for `kb-*`, proving BOTH the `-kb-notes-*` wire exclusion AND Fail-Closed normalizer drop
        // across Pass 1 search, fuzzy fallback, and `kb_def` (3 requests total).
        let srv = thread::spawn(move || {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().expect("accept");
                let req = crate::http_loopback::drain_http_request(&mut sock);
                let head = String::from_utf8_lossy(&req)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                if let Ok(mut guard) = seen_srv.lock() {
                    guard.push(head);
                }
                let body = json!({
                    "took": 1,
                    "hits": {
                        "total": { "value": 1, "relation": "eq" },
                        "hits": [{
                            "_index": "kb-notes-docs",
                            "_id": "priv-1",
                            "_score": 10.0,
                            "_source": {
                                "ax_path": "notes.md",
                                "ax_format": "md",
                                "title": "Private Notes",
                                "name": "alpha",
                                "start_line": 1,
                                "end_line": 2,
                                "code": "PRIVATE_LINE_1 salary review"
                            },
                            "fields": {
                                "_passage": [{
                                    "field": "body",
                                    "start_offset": 0,
                                    "end_offset": 5,
                                    "text": "alpha"
                                }]
                            }
                        }]
                    }
                })
                .to_string();
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(http.as_bytes()).expect("write");
                drop(sock.shutdown(Shutdown::Write));
            }
        });

        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"

[security]
allow_passage_read = true

[[sources]]
key = "kb"
name = "Public KB"
path = "{}"
prefix = "kb"
group = "pub"

[[sources]]
key = "private"
name = "Private Notes"
path = "{}"
prefix = "kb-notes"
group = "priv"
default_included = false
"#,
                pub_dir.display().to_string().replace('\\', "\\\\"),
                priv_dir.display().to_string().replace('\\', "\\\\")
            ),
            Path::new("p0_1.toml"),
        )
        .expect("cfg");
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());

        let search_resp = execute_search_batch(
            &cfg,
            &client,
            &["alpha".to_string()],
            &SearchRequest {
                query: "alpha",
                target: Some("kb"),
                group: None,
                scope: "all",
                include_non_default: true,
                limit: 5,
                mode: "bm25",
                max_chars: 240,
            },
            2,
            None,
        )
        .expect("search");
        assert!(
            search_resp.hits.is_empty(),
            "out-of-scope kb-notes-docs hit must be dropped: {:?}",
            search_resp.hits
        );
        assert_eq!(search_resp.total, 0);

        let def_resp = execute_def_routed(
            &cfg,
            &client,
            &DefRequest {
                symbol: "alpha",
                kind: None,
                lang: None,
                target: Some("kb"),
                group: None,
                include_non_default: true,
                limit: 5,
            },
            None,
        )
        .expect("def");
        assert!(
            def_resp.hits.is_empty(),
            "out-of-scope kb-notes-docs def hit must be dropped: {:?}",
            def_resp.hits
        );
        assert_eq!(def_resp.total, 0);

        // Defense-in-depth: attach_hit_contexts also refuses forged owner mismatch.
        let mut forged = vec![SearchHit {
            index: "kb-notes-docs".to_string(),
            doc_id: "priv-1".to_string(),
            cite: None,
            target_key: "kb".to_string(),
            target_name: "Public KB".to_string(),
            group: "pub".to_string(),
            format: "md".to_string(),
            rel_path: "notes.md".to_string(),
            abs_path: priv_file.display().to_string(),
            title: "Forged".to_string(),
            lines: "1-2".to_string(),
            page: None,
            pdf_pages_total: None,
            score: 10.0,
            snippet: "alpha".to_string(),
            context: None,
        }];
        attach_hit_contexts(&mut forged, &cfg, 2);
        assert!(
            forged.first().and_then(|h| h.context.as_deref()).is_none(),
            "attach_hit_contexts must refuse mismatched index owner"
        );

        srv.join().expect("join");
        let paths = seen_paths.lock().expect("lock");
        assert_eq!(paths.len(), 3);
        for req_line in paths.iter() {
            assert!(
                req_line.starts_with("POST /kb-*,-kb-notes-*/_search"),
                "fallback pattern must exclude longer non-allowed peer: {req_line}"
            );
        }
        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn p1_1_router_retains_tabular_sidecars_for_search_and_splits_mixed_hybrid() {
        let cfg = KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "jiali_kb"
name = "JiaLi KB"
path = "/tmp"
prefix = "jiali-kb"
group = "kb"

[[sources]]
key = "wechat_jiali"
name = "WeChat JiaLi"
path = "/tmp"
prefix = "wechat-jiali"
group = "kb"
"#,
            Path::new("p1_1.toml"),
        )
        .expect("cfg");

        let jiali_owned = vec![
            "jiali-kb-docs".to_string(),
            "jiali-kb-raw".to_string(),
            "jiali-kb-works".to_string(),
            "jiali-kb-table-rows".to_string(),
        ];
        assert_eq!(
            select_concrete_indices_for_prefix("jiali-kb", &jiali_owned, false),
            vec![
                "jiali-kb-docs".to_string(),
                "jiali-kb-raw".to_string(),
                "jiali-kb-works".to_string(),
            ]
        );
        assert_eq!(
            select_concrete_indices_for_prefix("jiali-kb", &jiali_owned, true),
            vec!["jiali-kb-docs".to_string()]
        );

        let router = IndexRouter::from_entries(
            cfg.endpoint.raw_url.clone(),
            current_epoch_secs(),
            true,
            vec![
                SourceRouteEntry {
                    key: "jiali_kb".to_string(),
                    prefix: "jiali-kb".to_string(),
                    concrete_indices: vec![
                        "jiali-kb-docs".to_string(),
                        "jiali-kb-raw".to_string(),
                        "jiali-kb-works".to_string(),
                        "jiali-kb-b20261208".to_string(),
                    ],
                    index_fingerprints: Vec::new(),
                    has_ast_or_code: false,
                    has_semantic_body: false,
                    semantic_indices: Vec::new(),
                    keyword_only_indices: vec![
                        "jiali-kb-raw".to_string(),
                        "jiali-kb-works".to_string(),
                    ],
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: true,
                    symbol_hashes: Vec::new(),
                },
                SourceRouteEntry {
                    key: "wechat_jiali".to_string(),
                    prefix: "wechat-jiali".to_string(),
                    concrete_indices: vec![
                        "wechat-jiali-docs".to_string(),
                        "wechat-jiali-profiles-jiali".to_string(),
                    ],
                    index_fingerprints: Vec::new(),
                    has_ast_or_code: true,
                    has_semantic_body: true,
                    semantic_indices: vec!["wechat-jiali-docs".to_string()],
                    keyword_only_indices: vec!["wechat-jiali-profiles-jiali".to_string()],
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: true,
                    symbol_hashes: Vec::new(),
                },
            ],
        );

        let jiali_only: Vec<&SourceConfig> = cfg.sources.iter().take(1).collect();
        let t_all = resolve_routed_search_targets(&cfg, &jiali_only, "all", Some(&router));
        assert_eq!(
            t_all.all_indices,
            vec![
                "jiali-kb-b20261208",
                "jiali-kb-docs",
                "jiali-kb-raw",
                "jiali-kb-works"
            ]
        );
        // Full-text non-`-docs` index (`jiali-kb-b20261208`) MUST NOT enter the wildcard sidecar leg.
        assert_eq!(
            t_all.sidecar_indices,
            vec!["jiali-kb-raw", "jiali-kb-works"]
        );
        let t_docs = resolve_routed_search_targets(&cfg, &jiali_only, "docs", Some(&router));
        assert_eq!(
            t_docs.all_indices,
            vec![
                "jiali-kb-b20261208",
                "jiali-kb-docs",
                "jiali-kb-raw",
                "jiali-kb-works"
            ]
        );

        let sc_info = analyze_query("漂亮真的没用吗", &cfg);
        let sc_body = build_sidecar_wildcard_body("漂亮真的没用吗", &sc_info, 6, "all")
            .expect("sidecar body");
        let sc_str = sc_body.to_string();
        assert!(sc_str.contains("*漂亮真的没用吗*"));
        assert!(sc_str.contains("\"title\""));

        // Mixed semantic (`wechat-jiali-docs`) + non-semantic sidecar (`wechat-jiali-profiles-jiali`):
        // `scope="all"` splits semantic and BM25 legs cleanly; `scope="code"` narrows to `-docs`.
        let wechat_only: Vec<&SourceConfig> = cfg.sources.iter().skip(1).take(1).collect();
        let w_all = resolve_routed_search_targets(&cfg, &wechat_only, "all", Some(&router));
        assert_eq!(w_all.sem_indices, vec!["wechat-jiali-docs"]);
        assert_eq!(w_all.non_sem_indices, vec!["wechat-jiali-profiles-jiali"]);
        assert_eq!(w_all.sidecar_indices, vec!["wechat-jiali-profiles-jiali"]);
        let w_code = resolve_routed_search_targets(&cfg, &wechat_only, "code", Some(&router));
        assert_eq!(w_code.all_indices, vec!["wechat-jiali-docs"]);
        assert_eq!(w_code.sem_indices, vec!["wechat-jiali-docs"]);
        assert_eq!(w_code.non_sem_indices, Vec::<String>::new());
        assert_eq!(w_code.sidecar_indices, Vec::<String>::new());
    }

    #[test]
    fn p1_2_transient_mapping_failure_never_locks_semantic_body_false() {
        use std::io::Write;
        use std::net::{Shutdown, TcpListener};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::thread;

        let tmp = std::env::temp_dir().join(format!("kbwall_p1_2_{}", std::process::id()));
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&tmp).expect("mkdir");
        let cache_path = tmp.join("route_cache.json");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let fail_mapping = Arc::new(AtomicBool::new(true));
        let mapping_calls = Arc::new(AtomicUsize::new(0));
        let fail_srv = Arc::clone(&fail_mapping);
        let calls_srv = Arc::clone(&mapping_calls);

        // Handles 6 requests across 2 runs:
        // Run 1 (mapping 503): /_cat/indices, /_mapping (503), POST /kb-docs/_search (hybrid OK)
        // Run 2 (mapping 200): /_cat/indices, /_mapping (200 semantic_text), POST /kb-docs/_search (hybrid OK)
        let srv = thread::spawn(move || {
            for _ in 0..6 {
                let (mut sock, _) = listener.accept().expect("accept");
                let req = crate::http_loopback::drain_http_request(&mut sock);
                let head = String::from_utf8_lossy(&req)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let (status, body) = if head.starts_with("GET /_cat/indices") {
                    (
                        "200 OK",
                        r#"[{"index":"kb-docs","uuid":"u-1","docs.count":"3","docs.deleted":"0"}]"#
                            .to_string(),
                    )
                } else if head.contains("/_mapping") {
                    calls_srv.fetch_add(1, Ordering::SeqCst);
                    if fail_srv.load(Ordering::SeqCst) {
                        ("503 Service Unavailable", r#"{"error":"busy"}"#.to_string())
                    } else {
                        (
                            "200 OK",
                            json!({
                                "kb-docs": {
                                    "mappings": {
                                        "properties": {
                                            "body": { "type": "semantic_text" }
                                        }
                                    }
                                }
                            })
                            .to_string(),
                        )
                    }
                } else {
                    (
                        "200 OK",
                        json!({
                            "took": 1,
                            "hits": {
                                "total": { "value": 1, "relation": "eq" },
                                "hits": [{
                                    "_index": "kb-docs",
                                    "_id": "d1",
                                    "_score": 9.0,
                                    "_source": { "ax_path": "a.md", "ax_format": "md", "title": "Alpha" },
                                    "fields": { "_passage": [{ "field": "body", "start_offset": 0, "end_offset": 5, "text": "alpha" }] }
                                }]
                            }
                        })
                        .to_string(),
                    )
                };
                let http = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(http.as_bytes()).expect("write");
                drop(sock.shutdown(Shutdown::Write));
            }
        });

        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"

[[sources]]
key = "kb"
name = "KB"
path = "/tmp"
prefix = "kb"
group = "pub"
"#
            ),
            Path::new("p1_2.toml"),
        )
        .expect("cfg");
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());

        // Run 1: `/_mapping` returns 503 -> entry stays `mapping_verified = false`, NOT persisted to disk,
        // and hybrid search still succeeds instead of getting locked into `bm25_fallback`.
        let r1 = IndexRouter::load_or_build_at(&cfg, &client, false, &cache_path).expect("r1");
        assert!(!r1.all_mappings_verified());
        assert!(
            !cache_path.exists(),
            "unverified mapping result must not be persisted to disk cache"
        );
        let s1 = execute_search_routed(
            &cfg,
            &client,
            &SearchRequest {
                query: "alpha",
                target: Some("kb"),
                group: None,
                scope: "all",
                include_non_default: true,
                limit: 5,
                mode: "hybrid",
                max_chars: 200,
            },
            Some(&r1),
        )
        .expect("s1");
        assert_eq!(s1.mode_used, "hybrid");

        // Run 2: `/_mapping` recovers -> next load re-queries `/_mapping`, confirms semantic_text,
        // persists verified cache, and runs `hybrid`.
        fail_mapping.store(false, Ordering::SeqCst);
        let r2 = IndexRouter::load_or_build_at(&cfg, &client, false, &cache_path).expect("r2");
        assert!(r2.all_mappings_verified());
        assert!(r2.entries.first().is_some_and(|e| e.has_semantic_body));
        assert!(cache_path.exists());
        let s2 = execute_search_routed(
            &cfg,
            &client,
            &SearchRequest {
                query: "alpha",
                target: Some("kb"),
                group: None,
                scope: "all",
                include_non_default: true,
                limit: 5,
                mode: "hybrid",
                max_chars: 200,
            },
            Some(&r2),
        )
        .expect("s2");
        assert_eq!(s2.mode_used, "hybrid");

        srv.join().expect("join");
        assert_eq!(
            mapping_calls.load(Ordering::SeqCst),
            2,
            "/_mapping must be retried after transient failure"
        );
        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn p2_4_disk_cache_loader_rejects_tampered_cross_source_index_ownership() {
        use std::io::Write;
        use std::net::{Shutdown, TcpListener};
        use std::thread;

        let tmp = std::env::temp_dir().join(format!("kbwall_p2_4_{}", std::process::id()));
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&tmp).expect("mkdir");
        let cache_path = tmp.join("tampered_route.json");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        // Only 1 request (`GET /_cat/indices`): `private` reuses its valid verified fingerprint,
        // while tampered `kb` is scrubbed to empty concrete indices (no `/_mapping` needed).
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let req = crate::http_loopback::drain_http_request(&mut sock);
            let head = String::from_utf8_lossy(&req)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            assert!(
                head.starts_with("GET /_cat/indices"),
                "unexpected request: {head}"
            );
            let body = r#"[{"index":"kb-notes-docs","uuid":"u-priv","docs.count":"1","docs.deleted":"0"}]"#;
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            sock.write_all(http.as_bytes()).expect("write");
            drop(sock.shutdown(Shutdown::Write));
        });

        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"

[[sources]]
key = "kb"
name = "Public KB"
path = "/tmp"
prefix = "kb"
group = "pub"

[[sources]]
key = "private"
name = "Private Notes"
path = "/tmp"
prefix = "kb-notes"
group = "priv"
default_included = false
"#
            ),
            Path::new("p2_4.toml"),
        )
        .expect("cfg");

        // Write a fresh disk cache tampered so `kb` lists `kb-notes-docs` (owned by `private`).
        let tampered = CachedIndexRouterDisk {
            version: INDEX_ROUTER_CACHE_VERSION,
            endpoint_url: cfg.endpoint.raw_url.clone(),
            built_at_epoch_secs: current_epoch_secs(),
            symbols_populated: false,
            entries: vec![
                SourceRouteEntry {
                    key: "kb".to_string(),
                    prefix: "kb".to_string(),
                    concrete_indices: vec!["kb-notes-docs".to_string()],
                    index_fingerprints: vec![(
                        "kb-notes-docs".to_string(),
                        "u-priv".to_string(),
                        1,
                        0,
                    )],
                    has_ast_or_code: false,
                    has_semantic_body: false,
                    semantic_indices: Vec::new(),
                    keyword_only_indices: Vec::new(),
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: false,
                    symbol_hashes: Vec::new(),
                },
                SourceRouteEntry {
                    key: "private".to_string(),
                    prefix: "kb-notes".to_string(),
                    concrete_indices: vec!["kb-notes-docs".to_string()],
                    index_fingerprints: vec![(
                        "kb-notes-docs".to_string(),
                        "u-priv".to_string(),
                        1,
                        0,
                    )],
                    has_ast_or_code: false,
                    has_semantic_body: false,
                    semantic_indices: Vec::new(),
                    keyword_only_indices: Vec::new(),
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: false,
                    symbol_hashes: Vec::new(),
                },
            ],
        };
        fs::write(
            &cache_path,
            serde_json::to_string(&tampered).expect("encode"),
        )
        .expect("write tampered");

        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        let rebuilt =
            IndexRouter::load_or_build_at(&cfg, &client, false, &cache_path).expect("rebuilt");
        srv.join().expect("join");

        let kb_entry = rebuilt.entries.first().expect("kb entry");
        assert!(
            kb_entry.concrete_indices.is_empty(),
            "tampered foreign index must be stripped from kb entry: {:?}",
            kb_entry.concrete_indices
        );
        let kb_only: Vec<&SourceConfig> = cfg.sources.iter().take(1).collect();
        let targets = resolve_routed_search_targets(&cfg, &kb_only, "all", Some(&rebuilt));
        assert_eq!(targets.all_indices, vec!["kb-*", "-kb-notes-*"]);

        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn p2_5_empty_source_falls_back_individually_in_multi_source_routing() {
        let cfg = KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "kb"
name = "Public KB"
path = "/tmp"
prefix = "kb"
group = "pub"

[[sources]]
key = "other"
name = "Other KB"
path = "/tmp"
prefix = "other"
group = "pub"

[[sources]]
key = "other_priv"
name = "Other Private"
path = "/tmp"
prefix = "other-priv"
group = "priv"
default_included = false
"#,
            Path::new("p2_5.toml"),
        )
        .expect("cfg");

        let router = IndexRouter::from_entries(
            cfg.endpoint.raw_url.clone(),
            current_epoch_secs(),
            false,
            vec![
                SourceRouteEntry {
                    key: "kb".to_string(),
                    prefix: "kb".to_string(),
                    concrete_indices: vec!["kb-docs".to_string()],
                    index_fingerprints: Vec::new(),
                    has_ast_or_code: true,
                    has_semantic_body: false,
                    semantic_indices: Vec::new(),
                    keyword_only_indices: Vec::new(),
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: false,
                    symbol_hashes: Vec::new(),
                },
                SourceRouteEntry {
                    key: "other".to_string(),
                    prefix: "other".to_string(),
                    concrete_indices: Vec::new(),
                    index_fingerprints: Vec::new(),
                    has_ast_or_code: true,
                    has_semantic_body: false,
                    semantic_indices: Vec::new(),
                    keyword_only_indices: Vec::new(),
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: false,
                    symbol_hashes: Vec::new(),
                },
                SourceRouteEntry {
                    key: "other_priv".to_string(),
                    prefix: "other-priv".to_string(),
                    concrete_indices: Vec::new(),
                    index_fingerprints: Vec::new(),
                    has_ast_or_code: false,
                    has_semantic_body: false,
                    semantic_indices: Vec::new(),
                    keyword_only_indices: Vec::new(),
                    mapping_state: MappingProbeState::Verified,
                    symbols_scanned: false,
                    symbol_hashes: Vec::new(),
                },
            ],
        );

        let allowed = resolve_prefixes(&cfg, None, None, false).expect("resolve");
        assert_eq!(allowed.len(), 2);
        let targets = resolve_routed_search_targets(&cfg, &allowed, "all", Some(&router));
        assert_eq!(
            targets.all_indices,
            vec!["kb-docs", "other-*", "-other-priv-*"],
            "empty `other` must fall back to `other-*` (excluding non-allowed `other-priv-*`) without dropping `kb-docs`"
        );
        assert!(targets.used_concrete);
    }
}

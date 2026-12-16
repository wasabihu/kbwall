use crate::cjk::{
    cjk_variants, contains_cjk, extract_clause_groups, is_cjk_ideograph, PinyinCorrection,
};
use crate::config::{path_matches_glob, KbConfig, SourceConfig, BUILTIN_SECRET_EXCLUDES};
use crate::http_loopback::ReadOnlyHttpClient;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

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

fn expand_synonyms(query_lower: &str, terms: &[String], groups: &[Vec<String>]) -> Vec<String> {
    let mut out = Vec::new();
    for group in groups {
        let mut matched: Option<String> = None;
        for cand in group {
            let cl = cand.trim().to_ascii_lowercase();
            if cl.is_empty() {
                continue;
            }
            let hit_in_query = if contains_cjk(&cl) {
                query_lower.contains(&cl)
            } else {
                terms.iter().any(|t| t.eq_ignore_ascii_case(&cl))
            };
            if hit_in_query {
                matched = Some(cl);
                break;
            }
        }
        if let Some(m) = matched {
            for cand in group {
                let trimmed = cand.trim();
                if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(&m) {
                    push_unique(&mut out, trimmed.to_string());
                }
            }
        }
    }
    out
}

/// Analyze any multilingual query (English, European, Japanese, Korean, Chinese, or mixed).
/// When `enable_cjk_enhance` is true and CJK ideographs are present, automatically adds
/// Simplified/Traditional variants, homophone snapping, statutory clause variants, and bigrams.
pub(crate) fn analyze_query(query: &str, cfg: &KbConfig) -> QueryAnalysis {
    let raw_chunks: Vec<String> = query
        .split_whitespace()
        .map(str::trim)
        .filter(|s| s.chars().count() >= 2)
        .map(ToString::to_string)
        .collect();

    let has_cjk = cfg.enable_cjk_enhance && contains_cjk(query);

    let (clause_groups, cleaned) = if has_cjk {
        let mut stripped = query.to_string();
        for sp in STOP_PHRASES {
            stripped = stripped.replace(sp, " ");
        }
        extract_clause_groups(&stripped)
    } else {
        (Vec::new(), query.to_string())
    };

    let unicode_terms = extract_unicode_words(&cleaned);
    let mut cjk_words = Vec::new();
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
            for st in snapped_terms {
                push_unique(&mut cjk_words, st);
            }
            if span.chars().count() >= 2 {
                push_unique(&mut cjk_words, snapped.clone());
                if snapped != span {
                    push_unique(&mut cjk_words, span.clone());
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

    let query_lower = query.to_ascii_lowercase();
    let synonym_terms = expand_synonyms(&query_lower, &unicode_terms, &cfg.synonym_groups);

    QueryAnalysis {
        raw_chunks,
        unicode_terms,
        cjk_words,
        bigram_groups,
        clause_groups,
        synonym_terms,
        pinyin_corrections,
    }
}

fn unicode_anchor_unit(term: &str, fields: &[&str], fuzzy: bool, docs_only: bool) -> Value {
    let esc = escape_es_wildcard(term);
    let mut should = vec![
        json!({
            "multi_match": {
                "query": term,
                "fields": fields,
                "lenient": true,
                "boost": 3.0
            }
        }),
        json!({ "match_phrase": { "body": { "query": term, "boost": 3.5 } } }),
        json!({ "wildcard": { "title": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 3.5 } } }),
        json!({ "wildcard": { "ax_path": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 3.0 } } }),
    ];
    if !docs_only {
        should.push(json!({ "term": { "name": { "value": term, "case_insensitive": true, "boost": 6.0 } } }));
        should.push(json!({ "match_phrase": { "code": { "query": term, "boost": 4.0 } } }));
        should.push(json!({ "match_phrase": { "impl": { "query": term, "boost": 2.0 } } }));
        should.push(json!({ "match_phrase": { "text": { "query": term, "boost": 2.5 } } }));
    }
    if fuzzy && term.chars().count() >= 4 && term.chars().all(|c| c.is_alphanumeric() || c == '_') {
        let low = term.to_lowercase();
        let fuzzy_fields: &[&str] = if docs_only {
            &["body", "title"]
        } else {
            &["body", "title", "defs", "code", "impl", "text"]
        };
        for f in fuzzy_fields {
            should.push(json!({
                "fuzzy": {
                    (*f): {
                        "value": low,
                        "fuzziness": "AUTO",
                        "prefix_length": 1,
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
        let esc = escape_es_wildcard(v);
        should.push(json!({ "match_phrase": { "body": { "query": v, "boost": 4.5 } } }));
        if !docs_only {
            should.push(json!({ "match_phrase": { "text": { "query": v, "boost": 3.5 } } }));
        }
        should.push(json!({ "wildcard": { "title": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 4.0 } } }));
        should.push(json!({ "wildcard": { "ax_path": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 3.5 } } }));
    }
    json!({
        "bool": {
            "should": should,
            "minimum_should_match": 1
        }
    })
}

fn bigram_unit(
    variants: &[String],
    text_fields: &[&str],
    for_code: bool,
    docs_only: bool,
) -> Value {
    if variants.len() == 1 && variants.first().is_some_and(|v| v.chars().count() == 1) {
        return json!({
            "multi_match": {
                "query": variants.first().map_or("", String::as_str),
                "fields": text_fields,
                "lenient": true,
                "boost": 1.0
            }
        });
    }
    let mut should = Vec::new();
    let mut wc_added = 0usize;
    for v in variants.iter().take(14) {
        let len = v.chars().count();
        if len == 1 {
            should.push(json!({
                "multi_match": { "query": v, "fields": text_fields, "lenient": true, "boost": 1.0 }
            }));
            continue;
        }
        should.push(json!({ "match_phrase": { "body": { "query": v, "boost": 2.0 } } }));
        if !(for_code || docs_only) {
            should.push(json!({ "match_phrase": { "text": { "query": v, "boost": 1.5 } } }));
        }
        if wc_added < 4 && len <= 8 {
            let esc = escape_es_wildcard(v);
            should.push(json!({ "wildcard": { "title": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 2.0 } } }));
            should.push(json!({ "wildcard": { "ax_path": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 1.8 } } }));
            wc_added += 1;
        }
    }
    json!({
        "bool": {
            "should": should,
            "minimum_should_match": 1
        }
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
        let mut code_should: Vec<Value> = vec![
            json!({ "multi_match": { "query": query, "fields": code_fields, "type": "most_fields", "lenient": true, "boost": 2.0 } }),
            json!({ "match_phrase": { "defs": { "query": query, "boost": 4.0 } } }),
            json!({ "match_phrase": { "code": { "query": query, "boost": 4.5 } } }),
            json!({ "match_phrase": { "impl": { "query": query, "boost": 2.0 } } }),
            json!({ "match_phrase": { "body": { "query": query, "boost": 2.5 } } }),
        ];
        if !query.chars().any(char::is_whitespace) {
            code_should.push(json!({
                "term": { "name": { "value": query, "case_insensitive": true, "boost": 8.0 } }
            }));
            code_should.push(json!({
                "prefix": { "ax_locator": { "value": "code:", "boost": 3.0 } }
            }));
        }
        let mut core_units: Vec<Value> = Vec::new();
        for w in info.unicode_terms.iter().take(10) {
            let esc = escape_es_wildcard(w);
            core_units.push(unicode_anchor_unit(w, code_fields, fuzzy_terms, false));
            code_should.push(json!({ "wildcard": { "ax_path": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 3.5 } } }));
            code_should.push(json!({ "wildcard": { "title": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 3.0 } } }));
        }
        for bg in info.bigram_groups.iter().take(12) {
            if bg.first().is_some_and(|v| v.chars().count() >= 2) {
                core_units.push(bigram_unit(bg, code_fields, true, false));
            }
        }
        if core_units.is_empty() {
            must_clauses.push(json!({ "multi_match": { "query": query, "fields": code_fields, "lenient": true } }));
        } else {
            let msm = if require_anchors {
                if core_units.len() <= 2 {
                    core_units.len()
                } else {
                    ((core_units.len() as f64) * 0.6).ceil().max(2.0) as usize
                }
            } else if core_units.len() <= 2 {
                1
            } else {
                ((core_units.len() as f64) * 0.45).floor().max(1.0) as usize
            };
            must_clauses
                .push(json!({ "bool": { "should": core_units, "minimum_should_match": msm } }));
        }
        json!({
            "must": must_clauses,
            "should": code_should,
            "filter": [{ "terms": { "ax_format": CODE_FORMATS } }],
            "must_not": [{ "prefix": { "ax_format": "bak-" } }]
        })
    } else {
        let docs_only = scope == "docs";
        let text_fields: &[&str] = if docs_only {
            &["body^2", "title^1.5", "path"]
        } else {
            &[
                "body^2",
                "text^1.5",
                "defs^3",
                "code^2.5",
                "impl^1.2",
                "symbols.name^2",
            ]
        };
        let mm_fields: &[&str] = if docs_only {
            &["body", "title^1.5", "path"]
        } else {
            &["body", "defs^2", "code^2", "impl", "text"]
        };
        let mut must_clauses: Vec<Value> = Vec::new();
        let mut should: Vec<Value> = vec![
            json!({ "multi_match": { "query": query, "fields": mm_fields, "type": "most_fields", "lenient": true, "boost": 2.0 } }),
            json!({ "match_phrase": { "body": { "query": query, "boost": 5.0 } } }),
        ];

        let mut anchor_clauses: Vec<Value> = info
            .unicode_terms
            .iter()
            .take(8)
            .map(|w| unicode_anchor_unit(w, text_fields, fuzzy_terms, docs_only))
            .collect();
        for cg in info.clause_groups.iter().take(4) {
            let unit = clause_anchor_unit(cg, docs_only);
            should.push(unit.clone());
            anchor_clauses.push(unit);
        }

        if !anchor_clauses.is_empty() {
            if require_anchors {
                let a_msm = if anchor_clauses.len() <= 1 {
                    1
                } else {
                    anchor_clauses.len().div_ceil(2)
                };
                must_clauses.push(json!({
                    "bool": { "should": anchor_clauses, "minimum_should_match": a_msm }
                }));
            } else {
                should.extend(anchor_clauses);
            }
        }

        if !info.bigram_groups.is_empty() {
            let bg_clauses: Vec<Value> = info
                .bigram_groups
                .iter()
                .take(16)
                .map(|bg| bigram_unit(bg, text_fields, false, docs_only))
                .collect();
            let has_hard_anchor = require_anchors
                && (!info.unicode_terms.is_empty() || !info.clause_groups.is_empty());
            let b_msm = if bg_clauses.len() <= 2 {
                1
            } else {
                let min_floor = if has_hard_anchor { 1 } else { 2 };
                (((bg_clauses.len() as f64) * 0.35).floor() as usize).max(min_floor)
            };
            must_clauses.push(json!({
                "bool": { "should": bg_clauses, "minimum_should_match": b_msm }
            }));
        }

        if must_clauses.is_empty() {
            must_clauses.push(json!({
                "multi_match": { "query": query, "fields": text_fields, "lenient": true }
            }));
        }

        let mut key_phrases: Vec<String> = Vec::new();
        for w in info.cjk_words.iter().chain(info.raw_chunks.iter()) {
            for v in cjk_variants(w) {
                let len = v.chars().count();
                if (2..=24).contains(&len) {
                    push_unique(&mut key_phrases, v);
                }
            }
        }
        for cg in &info.clause_groups {
            for v in cg {
                let len = v.chars().count();
                if (2..=24).contains(&len) {
                    push_unique(&mut key_phrases, v.clone());
                }
            }
        }
        for w in &info.unicode_terms {
            let len = w.chars().count();
            if (2..=24).contains(&len) {
                push_unique(&mut key_phrases, w.clone());
            }
        }
        for sw in &info.synonym_terms {
            let len = sw.chars().count();
            if (2..=32).contains(&len) {
                push_unique(&mut key_phrases, sw.clone());
            }
        }
        for kp in key_phrases.iter().take(24) {
            should.push(json!({ "match_phrase": { "body": { "query": kp, "boost": 4.0 } } }));
            let len = kp.chars().count();
            if len <= 16 && (len >= 3 || kp.chars().next().is_some_and(char::is_alphanumeric)) {
                let esc = escape_es_wildcard(kp);
                should.push(json!({ "wildcard": { "title": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 4.5 } } }));
                should.push(json!({ "wildcard": { "ax_path": { "value": format!("*{esc}*"), "case_insensitive": true, "boost": 4.0 } } }));
            }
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
                    json!([{ "terms": { "ax_format": DOC_FORMATS } }]),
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
                                "k": (limit * 2).max(10),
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

    let mut body = json!({
        "query": dsl_query,
        "size": limit,
        "_source": [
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
            "impl"
        ]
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
                "filter": [{ "terms": { "ax_format": CODE_FORMATS } }],
                "must_not": must_not
            }
        }),
        "docs" => json!({
            "bool": {
                "filter": [{ "terms": { "ax_format": DOC_FORMATS } }],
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

fn normalize_hits(raw_resp: &Value, cfg: &KbConfig, max_chars: usize) -> Vec<SearchHit> {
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
        let fallback_title = match src.get("title") {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" "),
            _ => String::new(),
        };
        let passage_val = item.pointer("/fields/_passage/0");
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

        let cite = if let Some((resolved_field, full_text)) = source_text {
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

        let owner = cfg.match_index_owner(&idx_name);
        // P0-2 firewall guard: never leak excluded secret files or traversal paths via snippets.
        if cfg.is_hit_path_blocked(owner, &rel_path) {
            continue;
        }
        let (target_key, target_name, group, abs_path) = match owner {
            Some(o) => {
                let abs = if rel_path.is_empty() {
                    o.path.display().to_string()
                } else {
                    o.path.join(&rel_path).display().to_string()
                };
                (o.key.clone(), o.name.clone(), o.group.clone(), abs)
            }
            None => (
                String::new(),
                idx_name.clone(),
                String::new(),
                rel_path.clone(),
            ),
        };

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

pub(crate) fn execute_search(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    req: &SearchRequest<'_>,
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

    let index_pattern = sources
        .iter()
        .map(|s| format!("{}-*", s.prefix))
        .collect::<Vec<_>>()
        .join(",");
    let search_path =
        format!("/{index_pattern}/_search?strict_unknown_fields=false&ignore_unavailable=true");

    let info = analyze_query(q, cfg);
    let mut mode_used = req.mode.to_string();
    let timeout = Duration::from_secs(30);

    let run = |use_mode: &str, require_anchors: bool, fuzzy: bool| {
        let body = build_search_body(q, &info, req.limit, use_mode, scope, require_anchors, fuzzy);
        client.post_search_json(&search_path, &body, timeout)
    };

    let mut raw = match run(&mode_used, true, false) {
        Ok(v) => v,
        Err(e) if req.mode == "hybrid" && e.status == 400 => {
            mode_used = "bm25_fallback".to_string();
            run("bm25", true, false).map_err(|err| err.to_string())?
        }
        Err(e) => return Err(e.to_string()),
    };

    let mut hits = normalize_hits(&raw, cfg, req.max_chars);
    let has_anchors = !info.unicode_terms.is_empty() || !info.clause_groups.is_empty();
    let has_fuzzy_eligible = cfg.enable_fuzzy_fallback
        && info
            .unicode_terms
            .iter()
            .any(|t| t.chars().count() >= 4 && t.chars().all(|c| c.is_alphanumeric() || c == '_'));
    let active_mode = if mode_used == "bm25_fallback" {
        "bm25"
    } else {
        mode_used.as_str()
    };

    let code_multi_unit =
        scope == "code" && (info.unicode_terms.len() + info.bigram_groups.len()) >= 2;
    let mut anchor_relaxed = false;
    let mut fuzzy_used = false;
    let mut initial_raw_fallback: Option<Value> = None;
    if hits.is_empty()
        && ((scope != "code" && has_anchors && !info.bigram_groups.is_empty()) || code_multi_unit)
    {
        anchor_relaxed = true;
        fuzzy_used = has_fuzzy_eligible;
        if let Ok(r2) = run(active_mode, false, has_fuzzy_eligible) {
            initial_raw_fallback = Some(std::mem::replace(&mut raw, r2));
            hits = normalize_hits(&raw, cfg, req.max_chars);
        }
    } else if hits.is_empty() && has_fuzzy_eligible {
        fuzzy_used = true;
        if let Ok(r2) = run(active_mode, true, true) {
            initial_raw_fallback = Some(std::mem::replace(&mut raw, r2));
            hits = normalize_hits(&raw, cfg, req.max_chars);
        }
    }

    let took_ms = raw.get("took").and_then(Value::as_u64).unwrap_or(0);
    let total = raw
        .pointer("/hits/total/value")
        .and_then(Value::as_u64)
        .unwrap_or(hits.len() as u64);
    let zero_hits_reason = if hits.is_empty() && total == 0 {
        extract_zero_hits_diagnostic(&raw, cfg, &sources, scope).or_else(|| {
            initial_raw_fallback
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
        mode_used,
        took_ms,
        total,
        fuzzy_used,
        anchor_relaxed,
        pinyin_corrections: info.pinyin_corrections,
        hits,
        zero_hits_reason,
    })
}

pub(crate) fn fetch_status(cfg: &KbConfig, client: &ReadOnlyHttpClient) -> EngineStatus {
    fetch_status_with_timeouts(cfg, client, STATUS_HEALTH_TIMEOUT, STATUS_INDICES_TIMEOUT)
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

    let mut docs_by_owner: std::collections::HashMap<&str, u64> =
        std::collections::HashMap::with_capacity(cfg.sources.len());
    for row in &indices {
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
                "title": h.title,
                "lines": h.lines,
                "page": h.page,
                "pdf_pages_total": h.pdf_pages_total,
                "score": h.score,
                "snippet": h.snippet,
            })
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
        format!("Engine: {} (online, index stats unavailable: {err})", st.url)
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
        if member.chars().count() >= 3 {
            let esc_m = escape_es_wildcard(member);
            primary_should.push(json!({
                "wildcard": { "name": { "value": format!("*{esc_m}*"), "case_insensitive": true, "boost": 7.0 } }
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
                "lenient": true,
                "boost": 3.0
            }
        }));
    }

    let mut bonus_should: Vec<Value> = vec![json!({
        "prefix": { "ax_locator": { "value": "code:", "boost": 8.0 } }
    })];
    if let Some(qual) = qualifier {
        let esc_q = escape_es_wildcard(qual);
        bonus_should.push(json!({
            "match_phrase": { "code": { "query": qual, "boost": 5.0 } }
        }));
        bonus_should.push(json!({
            "match_phrase": { "impl": { "query": qual, "boost": 4.0 } }
        }));
        bonus_should.push(json!({
            "wildcard": { "ax_path": { "value": format!("*{esc_q}*"), "case_insensitive": true, "boost": 4.0 } }
        }));
        bonus_should.push(json!({
            "wildcard": { "title": { "value": format!("*{esc_q}*"), "case_insensitive": true, "boost": 3.5 } }
        }));
    }

    let mut filters: Vec<Value> = vec![json!({ "terms": { "ax_format": CODE_FORMATS } })];
    if let Some(k) = kind.map(str::trim).filter(|s| !s.is_empty()) {
        let kinds = normalize_def_kinds(k);
        if !kinds.is_empty() {
            filters.push(json!({ "terms": { "kind": kinds } }));
        }
    }
    if let Some(l) = lang.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((langs, fmts)) = normalize_def_lang_and_formats(l) {
            filters.push(json!({
                "bool": {
                    "should": [
                        { "terms": { "language": langs } },
                        { "terms": { "ax_format": fmts } }
                    ],
                    "minimum_should_match": 1
                }
            }));
        }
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

pub(crate) fn normalize_def_hits(raw_resp: &Value, cfg: &KbConfig, limit: usize) -> Vec<DefHit> {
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
        let owner = cfg.match_index_owner(&idx_name);
        // P0-2 firewall guard: never leak excluded secret files or traversal paths via definitions.
        if cfg.is_hit_path_blocked(owner, &rel_path) {
            continue;
        }
        let (target_key, target_name, group, abs_path) = match owner {
            Some(o) => {
                let abs = if rel_path.is_empty() {
                    o.path.display().to_string()
                } else {
                    o.path.join(&rel_path).display().to_string()
                };
                (o.key.clone(), o.name.clone(), o.group.clone(), abs)
            }
            None => (
                String::new(),
                idx_name.clone(),
                String::new(),
                rel_path.clone(),
            ),
        };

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

        let passage_val = item.pointer("/fields/_passage/0");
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

pub(crate) fn execute_def(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    req: &DefRequest<'_>,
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

    let index_pattern = sources
        .iter()
        .map(|s| format!("{}-*", s.prefix))
        .collect::<Vec<_>>()
        .join(",");
    let search_path =
        format!("/{index_pattern}/_search?strict_unknown_fields=false&ignore_unavailable=true");
    let fetch_size = (req.limit.saturating_mul(4)).clamp(12, 80);
    let body = build_def_body(cleaned, kind_clean, lang_clean, fetch_size);
    let raw = client
        .post_search_json(&search_path, &body, Duration::from_secs(15))
        .map_err(|e| e.to_string())?;

    let hits = normalize_def_hits(&raw, cfg, req.limit);
    let took_ms = raw.get("took").and_then(Value::as_u64).unwrap_or(0);
    let total = raw
        .pointer("/hits/total/value")
        .and_then(Value::as_u64)
        .unwrap_or(hits.len() as u64);
    let zero_hits_reason = if hits.is_empty() && total == 0 {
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
        let hits = normalize_hits(&raw, &cfg, 200);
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

        let hits = normalize_hits(&raw, &cfg, 200);
        assert_eq!(hits.len(), 3);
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
        // Hit 2 (`_`-prefixed system index) must NOT emit a `xerj://` handle.
        assert_eq!(hits.get(2).and_then(|h| h.cite.as_deref()), None);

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
                        bool_leg.pointer("/filter/0/terms/ax_format"),
                        Some(&json!(DOC_FORMATS))
                    );
                    assert_eq!(
                        sem_filter.pointer("/filter/0/terms/ax_format"),
                        Some(&json!(DOC_FORMATS))
                    );
                }
                "code" => {
                    assert_eq!(
                        bool_leg.pointer("/filter/0/terms/ax_format"),
                        Some(&json!(CODE_FORMATS))
                    );
                    assert_eq!(
                        sem_filter.pointer("/filter/0/terms/ax_format"),
                        Some(&json!(CODE_FORMATS))
                    );
                }
                _ => {
                    assert!(bool_leg.get("filter").is_none());
                    assert!(sem_filter.get("filter").is_none());
                }
            }
        }

        // Non-hybrid BM25 search retains `fields: ["_passage"]` and top-level `query.bool`.
        let bm25_body = build_search_body("Rust 能力武器库", &info, 6, "bm25", "docs", true, false);
        assert!(bm25_body.pointer("/query/bool").is_some());
        assert_eq!(bm25_body.get("fields"), Some(&json!(["_passage"])));
        let src_fields = bm25_body.get("_source").and_then(Value::as_array).unwrap();
        for required in ["body", "text", "content", "code"] {
            assert!(
                src_fields.contains(&json!(required)),
                "_source must request '{required}'"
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
        for required in ["name", "kind", "language", "impl"] {
            assert!(
                src_fields.contains(&json!(required)),
                "_source must request AST symbol field '{required}'"
            );
        }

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
        let hits = normalize_hits(&ast_raw, &cfg, 240);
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

        let defs = normalize_def_hits(&raw_resp, &cfg, 5);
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
        assert!(formatted.contains("[Core Code] furnish [function · rust]"));
        assert!(formatted.contains("path: /tmp/core/src/sift.rs:42-58"));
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

        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"
[[sources]]
key = "notes"
name = "Notes"
path = "/tmp"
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
                "[engine]\nurl = \"http://127.0.0.1:{port_slow}\"\n[[sources]]\nkey = \"notes\"\nname = \"Notes\"\npath = \"/tmp\"\nprefix = \"kb-notes\"\ngroup = \"default\"\n"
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
                "[engine]\nurl = \"http://127.0.0.1:{port_obj}\"\n[[sources]]\nkey = \"notes\"\nname = \"Notes\"\npath = \"/tmp\"\nprefix = \"kb-notes\"\ngroup = \"default\"\n"
            ),
            Path::new("obj.toml"),
        )
        .expect("parse obj");
        let st_obj = fetch_status(&cfg_obj, &ReadOnlyHttpClient::new(cfg_obj.endpoint.clone()));
        h_obj.join().expect("join obj");
        assert!(st_obj.ok);
        assert!(
            st_obj
                .indices_error
                .as_deref()
                .is_some_and(|e| e.contains("non-array"))
        );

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
                "[engine]\nurl = \"http://127.0.0.1:{port_ok}\"\n[[sources]]\nkey = \"notes\"\nname = \"Notes\"\npath = \"/tmp\"\nprefix = \"kb-notes\"\ngroup = \"default\"\n"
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
}

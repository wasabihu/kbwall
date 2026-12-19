use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const CJK_START: u32 = 0x4E00;
const CJK_END: u32 = 0x9FFF;
const CJK_BMP_LEN: usize = (CJK_END - CJK_START + 1) as usize;

const PINYIN_SYLLABLES_RAW: &str = include_str!("data/pinyin_syllables.txt");
const PINYIN_IDX_BYTES: &[u8] = include_bytes!("data/pinyin_idx.bin");
const CJK_S2T_BYTES: &[u8] = include_bytes!("data/cjk_s2t.bin");
const CJK_T2S_BYTES: &[u8] = include_bytes!("data/cjk_t2s.bin");

struct CjkTables {
    syllables: Vec<&'static str>,
    s2t_bmp: Box<[u32]>,
    s2t_extra: Vec<(u32, u32)>,
    t2s_bmp: Box<[u32]>,
    t2s_extra: Vec<(u32, u32)>,
}

fn build_char_map(bytes: &[u8]) -> (Box<[u32]>, Vec<(u32, u32)>) {
    let mut bmp = vec![0u32; CJK_BMP_LEN];
    let mut extra = Vec::new();
    for &[a0, a1, a2, a3, b0, b1, b2, b3] in bytes.as_chunks::<8>().0 {
        let src = u32::from_le_bytes([a0, a1, a2, a3]);
        let dst = u32::from_le_bytes([b0, b1, b2, b3]);
        if (CJK_START..=CJK_END).contains(&src) {
            let off = (src - CJK_START) as usize;
            if let Some(slot) = bmp.get_mut(off) {
                *slot = dst;
            }
        } else {
            extra.push((src, dst));
        }
    }
    if !extra.is_empty() {
        extra.sort_unstable_by_key(|&(k, _)| k);
    }
    (bmp.into_boxed_slice(), extra)
}

fn tables() -> &'static CjkTables {
    static TABLES: OnceLock<CjkTables> = OnceLock::new();
    TABLES.get_or_init(|| {
        let (s2t_bmp, s2t_extra) = build_char_map(CJK_S2T_BYTES);
        let (t2s_bmp, t2s_extra) = build_char_map(CJK_T2S_BYTES);
        CjkTables {
            syllables: PINYIN_SYLLABLES_RAW
                .split('\n')
                .map(|s| s.trim_end_matches('\r'))
                .collect(),
            s2t_bmp,
            s2t_extra,
            t2s_bmp,
            t2s_extra,
        }
    })
}

pub(crate) fn is_cjk_ideograph(ch: char) -> bool {
    let cp = ch as u32;
    (CJK_START..=CJK_END).contains(&cp)
}

pub(crate) fn contains_cjk(text: &str) -> bool {
    text.chars().any(is_cjk_ideograph)
}

/// Return the 1-based syllable ID in `PINYIN_IDX_BYTES` for a BMP CJK ideograph, or `0` if none.
pub(crate) fn char_pinyin_id(ch: char) -> u16 {
    let cp = ch as u32;
    if !(CJK_START..=CJK_END).contains(&cp) {
        return 0;
    }
    let off = ((cp - CJK_START) as usize) * 2;
    let Some(&lo) = PINYIN_IDX_BYTES.get(off) else {
        return 0;
    };
    let Some(&hi) = PINYIN_IDX_BYTES.get(off + 1) else {
        return 0;
    };
    let idx = u16::from_le_bytes([lo, hi]);
    if idx == 0 {
        return 0;
    }
    let valid = tables()
        .syllables
        .get(usize::from(idx))
        .is_some_and(|s| !s.is_empty());
    if valid {
        idx
    } else {
        0
    }
}

/// Preserved `pub(crate)` syllable lookup returning `&'static str` for a BMP CJK ideograph.
#[allow(dead_code)]
pub(crate) fn char_pinyin(ch: char) -> Option<&'static str> {
    let idx = char_pinyin_id(ch);
    if idx == 0 {
        return None;
    }
    tables()
        .syllables
        .get(usize::from(idx))
        .copied()
        .filter(|s| !s.is_empty())
}

/// Preserved `pub(crate)` exact space-joined Pinyin helper.
#[allow(dead_code)]
pub(crate) fn to_pinyin_exact(text: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for ch in text.chars() {
        let py = char_pinyin(ch)?;
        parts.push(py);
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn map_chars(text: &str, bmp: &[u32], extra: &[(u32, u32)]) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let cp = ch as u32;
        if (CJK_START..=CJK_END).contains(&cp) {
            let off = (cp - CJK_START) as usize;
            if let Some(&mapped) = bmp.get(off) {
                if mapped != 0 {
                    if let Some(mc) = char::from_u32(mapped) {
                        out.push(mc);
                        continue;
                    }
                }
            }
        } else if !extra.is_empty() {
            if let Ok(idx) = extra.binary_search_by_key(&cp, |&(k, _)| k) {
                if let Some(&(_, mapped)) = extra.get(idx) {
                    if let Some(mc) = char::from_u32(mapped) {
                        out.push(mc);
                        continue;
                    }
                }
            }
        }
        out.push(ch);
    }
    out
}

pub(crate) fn to_traditional(text: &str) -> String {
    let t = tables();
    map_chars(text, &t.s2t_bmp, &t.s2t_extra)
}

pub(crate) fn to_simplified(text: &str) -> String {
    let t = tables();
    map_chars(text, &t.t2s_bmp, &t.t2s_extra)
}

pub(crate) fn cjk_variants(text: &str) -> Vec<String> {
    let mut out = Vec::with_capacity(3);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return out;
    }
    out.push(trimmed.to_string());
    if contains_cjk(trimmed) {
        let s = to_simplified(trimmed);
        if !out.contains(&s) {
            out.push(s);
        }
        let t = to_traditional(trimmed);
        if !out.contains(&t) {
            out.push(t);
        }
    }
    out
}

pub(crate) const COMMON_SKIP_WORDS: &[&str] = &[
    "机制", "市场", "现在", "方式", "公司", "问题", "方法", "时间", "事件", "实践", "实现", "实例",
    "结果", "原因", "情况", "数据", "内容", "产品", "服务", "系统", "方案", "报告", "文档", "代码",
    "功能", "用户", "客户", "团队", "工作", "管理", "运营", "投资", "研究", "分析", "评估", "测试",
    "配置", "模型", "知识", "资料", "规则", "索引", "检索", "查询", "答案", "标准", "版本",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PinyinKey {
    len: u8,
    ids: [u16; 6],
}

fn term_pinyin_key(term: &str) -> Option<PinyinKey> {
    let mut ids = [0u16; 6];
    let mut count = 0usize;
    for ch in term.chars() {
        if count >= 6 {
            return None;
        }
        let pid = char_pinyin_id(ch);
        if pid == 0 {
            return None;
        }
        if let Some(slot) = ids.get_mut(count) {
            *slot = pid;
        }
        count += 1;
    }
    if (2..=6).contains(&count) {
        Some(PinyinKey {
            len: count as u8,
            ids,
        })
    } else {
        None
    }
}

#[derive(Clone, Copy)]
struct SpanChar {
    ch: char,
    byte_start: usize,
    byte_end: usize,
    pinyin_id: u16,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PinyinVocab {
    by_pinyin: HashMap<PinyinKey, Vec<String>>,
    exact: HashSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PinyinCorrection {
    pub(crate) from: String,
    pub(crate) to: String,
}

impl PinyinVocab {
    pub(crate) fn build<'a>(terms: impl IntoIterator<Item = &'a str>) -> Self {
        let skip: HashSet<&str> = COMMON_SKIP_WORDS.iter().copied().collect();
        let mut exact: HashSet<String> = skip.iter().map(|s| (*s).to_string()).collect();
        let mut by_pinyin: HashMap<PinyinKey, Vec<String>> = HashMap::new();

        for raw in terms {
            let term = raw.trim();
            let char_len = term.chars().count();
            if !(2..=6).contains(&char_len) || !term.chars().all(is_cjk_ideograph) {
                continue;
            }
            if skip.contains(term) {
                continue;
            }
            for v in cjk_variants(term) {
                exact.insert(v);
            }
            let Some(key) = term_pinyin_key(term) else {
                continue;
            };
            let entry = by_pinyin.entry(key).or_default();
            if !entry.iter().any(|existing| existing == term) {
                entry.push(term.to_string());
            }
        }
        Self { by_pinyin, exact }
    }

    pub(crate) fn snap_homophones(
        &self,
        span: &str,
    ) -> (String, Vec<PinyinCorrection>, Vec<String>) {
        if self.by_pinyin.is_empty() {
            return (span.to_string(), Vec::new(), Vec::new());
        }
        let mut meta = Vec::with_capacity(span.len() / 3 + 1);
        for (byte_start, ch) in span.char_indices() {
            meta.push(SpanChar {
                ch,
                byte_start,
                byte_end: byte_start + ch.len_utf8(),
                pinyin_id: char_pinyin_id(ch),
            });
        }
        let n = meta.len();
        if n < 2 {
            return (span.to_string(), Vec::new(), Vec::new());
        }

        let mut out = String::with_capacity(span.len());
        let mut corrections = Vec::new();
        let mut snapped_terms = Vec::new();
        let mut i = 0usize;

        while i < n {
            let mut matched = false;
            let max_w = (n - i).min(6);
            for w in (2..=max_w).rev() {
                let Some(window) = meta.get(i..i + w) else {
                    continue;
                };
                let (Some(first), Some(last)) = (window.first(), window.last()) else {
                    continue;
                };
                let Some(seg_str) = span.get(first.byte_start..last.byte_end) else {
                    continue;
                };
                if self.exact.contains(seg_str) {
                    out.push_str(seg_str);
                    i += w;
                    matched = true;
                    break;
                }
                let mut ids = [0u16; 6];
                let mut all_have_py = true;
                for (k, item) in window.iter().enumerate() {
                    if item.pinyin_id == 0 {
                        all_have_py = false;
                        break;
                    }
                    if let Some(slot) = ids.get_mut(k) {
                        *slot = item.pinyin_id;
                    }
                }
                if all_have_py {
                    let key = PinyinKey { len: w as u8, ids };
                    if let Some(candidates) = self.by_pinyin.get(&key) {
                        if let Some(best) = candidates.first() {
                            if best != seg_str {
                                out.push_str(best);
                                corrections.push(PinyinCorrection {
                                    from: seg_str.to_string(),
                                    to: best.clone(),
                                });
                                snapped_terms.push(best.clone());
                                i += w;
                                matched = true;
                                break;
                            }
                        }
                    }
                }
            }
            if !matched {
                if let Some(item) = meta.get(i) {
                    out.push(item.ch);
                }
                i += 1;
            }
        }

        (out, corrections, snapped_terms)
    }
}

/// Convert an integer `1..=9999` to compact Chinese numerals (e.g. `12` -> `十二`, `105` -> `一百零五`).
pub(crate) fn int_to_zh(n: u32) -> Option<String> {
    const DIGITS: [char; 10] = ['零', '一', '二', '三', '四', '五', '六', '七', '八', '九'];
    const UNITS: [Option<char>; 4] = [None, Some('十'), Some('百'), Some('千')];

    if n == 0 || n > 9999 {
        return None;
    }

    let parts = [n / 1000, (n / 100) % 10, (n / 10) % 10, n % 10];
    let mut out = String::new();
    let mut need_zero = false;

    for (idx, &d) in parts.iter().enumerate() {
        let pos = 3 - idx;
        if d == 0 {
            if !out.is_empty() {
                need_zero = true;
            }
            continue;
        }
        if need_zero {
            out.push('零');
            need_zero = false;
        }
        if !(pos == 1 && d == 1 && out.is_empty()) {
            if let Some(&dc) = DIGITS.get(d as usize) {
                out.push(dc);
            }
        }
        if let Some(Some(u)) = UNITS.get(pos) {
            out.push(*u);
        }
    }
    Some(out)
}

/// Parse Chinese numerals (`一`..`九千九百九十九`, including `两`/`〇`) to integer.
pub(crate) fn zh_to_int(text: &str) -> Option<u32> {
    let mut total: u32 = 0;
    let mut cur: u32 = 0;
    let mut seen_any = false;

    for ch in text.chars() {
        let digit = match ch {
            '零' | '〇' => Some(0),
            '一' => Some(1),
            '二' | '两' | '兩' => Some(2),
            '三' => Some(3),
            '四' => Some(4),
            '五' => Some(5),
            '六' => Some(6),
            '七' => Some(7),
            '八' => Some(8),
            '九' => Some(9),
            _ => None,
        };
        if let Some(d) = digit {
            cur = d;
            seen_any = true;
            continue;
        }
        let unit = match ch {
            '十' => Some(10),
            '百' => Some(100),
            '千' => Some(1000),
            _ => None,
        };
        if let Some(u) = unit {
            let factor = if cur == 0 { 1 } else { cur };
            total = total.checked_add(factor.checked_mul(u)?)?;
            cur = 0;
            seen_any = true;
            continue;
        }
        return None;
    }
    if !seen_any {
        return None;
    }
    let val = total.checked_add(cur)?;
    if val == 0 {
        None
    } else {
        Some(val)
    }
}

/// Extract Chinese statutory/section clauses like `第3条` / `第十五章` / `第18C章`
/// into bidirectional Arabic + Chinese + Simplified/Traditional variant groups.
pub(crate) fn extract_clause_groups(query: &str) -> (Vec<Vec<String>>, String) {
    let chars: Vec<char> = query.chars().collect();
    let n = chars.len();
    let mut groups: Vec<Vec<String>> = Vec::new();
    let mut cleaned = String::with_capacity(query.len());
    let mut i = 0usize;

    while i < n {
        if chars.get(i) == Some(&'第') {
            let mut j = i + 1;
            let mut num_str = String::new();
            let mut is_ascii_num = false;
            let mut is_zh_num = false;

            while let Some(&c) = chars.get(j) {
                if c.is_ascii_digit() && !is_zh_num {
                    is_ascii_num = true;
                    num_str.push(c);
                    j += 1;
                } else if !is_ascii_num
                    && matches!(
                        c,
                        '零' | '〇'
                            | '一'
                            | '二'
                            | '两'
                            | '兩'
                            | '三'
                            | '四'
                            | '五'
                            | '六'
                            | '七'
                            | '八'
                            | '九'
                            | '十'
                            | '百'
                            | '千'
                    )
                {
                    is_zh_num = true;
                    num_str.push(c);
                    j += 1;
                } else {
                    break;
                }
            }

            let mut suffix_let = String::new();
            if is_ascii_num {
                if let Some(&c) = chars.get(j) {
                    if c.is_ascii_alphabetic() {
                        suffix_let.push(c.to_ascii_uppercase());
                        j += 1;
                    }
                }
            }

            let unit_ch = chars.get(j).copied();
            let is_unit = matches!(
                unit_ch,
                Some('条' | '條' | '章' | '节' | '節' | '款' | '项' | '項')
            );

            if !num_str.is_empty() && is_unit {
                let parsed_num = if is_ascii_num {
                    num_str.parse::<u32>().ok().filter(|&v| v > 0 && v <= 9999)
                } else {
                    zh_to_int(&num_str).filter(|&v| v <= 9999)
                };
                if let (Some(num), Some(unit)) = (parsed_num, unit_ch) {
                    let mut variants = Vec::new();
                    let unit_str = unit.to_string();
                    for u_var in cjk_variants(&unit_str) {
                        let arab = format!("第{num}{suffix_let}{u_var}");
                        if !variants.contains(&arab) {
                            variants.push(arab);
                        }
                        if suffix_let.is_empty() {
                            if let Some(zh) = int_to_zh(num) {
                                let zh_form = format!("第{zh}{u_var}");
                                if !variants.contains(&zh_form) {
                                    variants.push(zh_form);
                                }
                            }
                        }
                    }
                    groups.push(variants);
                    cleaned.push(' ');
                    i = j + 1;
                    continue;
                }
            }
        }
        if let Some(&ch) = chars.get(i) {
            cleaned.push(ch);
        }
        i += 1;
    }

    (groups, cleaned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_pairs_reference(bytes: &[u8]) -> Vec<(u32, u32)> {
        let mut out = Vec::with_capacity(bytes.len() / 8);
        for &[a0, a1, a2, a3, b0, b1, b2, b3] in bytes.as_chunks::<8>().0 {
            let a = u32::from_le_bytes([a0, a1, a2, a3]);
            let b = u32::from_le_bytes([b0, b1, b2, b3]);
            out.push((a, b));
        }
        out
    }

    fn map_char_reference(ch: char, pairs: &[(u32, u32)]) -> char {
        let cp = ch as u32;
        if let Ok(idx) = pairs.binary_search_by_key(&cp, |&(k, _)| k) {
            if let Some(&(_, mapped)) = pairs.get(idx) {
                if let Some(mc) = char::from_u32(mapped) {
                    return mc;
                }
            }
        }
        ch
    }

    #[test]
    fn converts_pinyin_and_simplified_traditional_offline() {
        assert_eq!(to_pinyin_exact("知识库").as_deref(), Some("zhi shi ku"));
        assert_eq!(
            to_pinyin_exact("商誉减值").as_deref(),
            Some("shang yu jian zhi")
        );
        assert_eq!(to_pinyin_exact("知识abc"), None);
        assert_eq!(to_traditional("简体中文知识库"), "簡體中文知識庫");
        assert_eq!(to_simplified("繁體中文知識庫"), "繁体中文知识库");

        let vars = cjk_variants("知识库");
        assert!(vars.contains(&"知识库".to_string()));
        assert!(vars.contains(&"知識庫".to_string()));
    }

    #[test]
    fn flat_bmp_tables_match_reference_binary_search_for_all_20992_cjk_chars() {
        let s2t_ref = parse_pairs_reference(CJK_S2T_BYTES);
        let t2s_ref = parse_pairs_reference(CJK_T2S_BYTES);
        let mut all_bmp = String::with_capacity(CJK_BMP_LEN * 3);
        let mut exp_trad = String::with_capacity(CJK_BMP_LEN * 3);
        let mut exp_simp = String::with_capacity(CJK_BMP_LEN * 3);

        for cp in CJK_START..=CJK_END {
            let ch = char::from_u32(cp).expect("valid BMP CJK codepoint");
            all_bmp.push(ch);
            exp_trad.push(map_char_reference(ch, &s2t_ref));
            exp_simp.push(map_char_reference(ch, &t2s_ref));
        }

        assert_eq!(to_traditional(&all_bmp), exp_trad);
        assert_eq!(to_simplified(&all_bmp), exp_simp);
    }

    #[test]
    fn snaps_homophones_while_preserving_common_words() {
        let vocab = PinyinVocab::build(["商誉减值", "净利润", "归母净利润", "知识库防火墙"]);
        let (fixed, corrs, snapped) = vocab.snap_homophones("商誉减直和机制分析");
        assert_eq!(fixed, "商誉减值和机制分析");
        assert_eq!(corrs.len(), 1);
        assert_eq!(corrs.first().map(|c| c.from.as_str()), Some("商誉减直"));
        assert_eq!(corrs.first().map(|c| c.to.as_str()), Some("商誉减值"));
        assert_eq!(snapped, vec!["商誉减值".to_string()]);

        // Mixed ASCII + CJK + 6-char term + traditional exact variant preservation.
        assert_eq!(char_pinyin_id('a'), 0);
        assert!(char_pinyin_id('商') > 0);
        let (fixed2, corrs2, snapped2) = vocab.snap_homophones("kbwall知识库防货墙与歸母淨利潤");
        assert_eq!(fixed2, "kbwall知识库防火墙与歸母淨利潤");
        assert_eq!(corrs2.len(), 1);
        assert_eq!(
            corrs2.first().map(|c| (c.from.as_str(), c.to.as_str())),
            Some(("知识库防货墙", "知识库防火墙"))
        );
        assert_eq!(snapped2, vec!["知识库防火墙".to_string()]);
    }

    #[test]
    fn extracts_bidirectional_clause_variants() {
        assert_eq!(int_to_zh(12).as_deref(), Some("十二"));
        assert_eq!(int_to_zh(105).as_deref(), Some("一百零五"));
        assert_eq!(zh_to_int("一百零五"), Some(105));
        assert_eq!(zh_to_int("十二"), Some(12));

        let (groups, rest) = extract_clause_groups("公司法第18条与第十五章规定");
        assert_eq!(groups.len(), 2);
        let g0 = groups.first().expect("first clause group");
        let g1 = groups.get(1).expect("second clause group");
        assert!(g0.contains(&"第18条".to_string()));
        assert!(g0.contains(&"第十八条".to_string()));
        assert!(g0.contains(&"第十八條".to_string()));
        assert!(g1.contains(&"第15章".to_string()));
        assert!(g1.contains(&"第十五章".to_string()));
        assert!(rest.contains("公司法"));
    }
}

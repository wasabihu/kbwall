use crate::cjk::{is_cjk_ideograph, COMMON_SKIP_WORDS};
use crate::config::{home_dir, safe_macos_user_home, KbConfig, SourceConfig};
use crate::http_loopback::ReadOnlyHttpClient;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_CHILD_OUTPUT_BYTES: u64 = 2 * 1024 * 1024;
const DEFAULT_SYNC_JOBS: usize = 4;
const MAX_SYNC_JOBS: usize = 8;
const GIT_WALK_FILE_BUDGET: usize = 10_000;
const NON_GIT_WALK_FILE_BUDGET: usize = 25_000;
const MAX_VOCAB_TERMS: usize = 4_000;
const VOCAB_PER_SOURCE_FETCH_SIZE: usize = 400;

/// Options controlling batch `sync_sources` execution.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SyncOptions {
    pub(crate) dry_run: bool,
    pub(crate) recreate: bool,
    pub(crate) force: bool,
    pub(crate) jobs: usize,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            recreate: false,
            force: false,
            jobs: DEFAULT_SYNC_JOBS,
        }
    }
}

pub(crate) fn find_xerj_binary(cfg: &KbConfig) -> Result<PathBuf, String> {
    if let Some(ref p) = cfg.xerj_bin {
        if p.is_file() {
            return Ok(p.clone());
        }
        return Err(format!(
            "Configured engine.xerj_bin not found: {}",
            p.display()
        ));
    }
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join("xerj");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    let home = home_dir();
    let mut cands = vec![
        home.join(".local/bin/xerj"),
        PathBuf::from("/opt/homebrew/bin/xerj"),
        PathBuf::from("/usr/local/bin/xerj"),
    ];
    if let Some(mac_home) = safe_macos_user_home() {
        cands.push(mac_home.join(".local/bin/xerj"));
    }
    for c in cands {
        if c.is_file() {
            return Ok(c);
        }
    }
    Err("Could not find `xerj` binary. Install via `curl -fsSL https://xerj.org/get | sh` or set engine.xerj_bin in kb.toml.".to_string())
}

fn parse_xerj_done(stdout: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("xerj-done ") {
            for tok in rest.split_whitespace() {
                if let Some((k, v)) = tok.split_once('=') {
                    map.insert(k.to_string(), v.to_string());
                }
            }
        }
    }
    map
}

struct CommandOutcome {
    code: i32,
    timed_out: bool,
    stdout: String,
    stderr: String,
}

fn run_with_timeout(cmd: &mut Command, timeout: Duration) -> Result<CommandOutcome, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn xerj autoindex: {e}"))?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stdout_pipe {
            drop(r.take(MAX_CHILD_OUTPUT_BYTES).read_to_end(&mut buf));
        }
        String::from_utf8_lossy(&buf).to_string()
    });
    let err_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(r) = stderr_pipe {
            drop(r.take(MAX_CHILD_OUTPUT_BYTES).read_to_end(&mut buf));
        }
        String::from_utf8_lossy(&buf).to_string()
    });

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(-1),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    drop(child.kill());
                    drop(child.wait());
                    break 124;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                drop(child.kill());
                drop(child.wait());
                return Err(format!("Failed waiting for xerj autoindex: {e}"));
            }
        }
    };

    // On timeout, detach pipe reader threads rather than blocking indefinitely if a
    // grandchild inherited stdout/stderr descriptors.
    let (stdout, stderr) = if timed_out {
        (String::new(), String::new())
    } else {
        (
            out_handle.join().unwrap_or_default(),
            err_handle.join().unwrap_or_default(),
        )
    };
    Ok(CommandOutcome {
        code: exit_code,
        timed_out,
        stdout,
        stderr,
    })
}

pub(crate) fn collect_excludes(cfg: &KbConfig, src: &SourceConfig) -> Vec<String> {
    let mut seen = HashSet::with_capacity(cfg.global_excludes.len() + src.exclude.len());
    let mut excludes = Vec::with_capacity(cfg.global_excludes.len() + src.exclude.len());
    for pat in cfg.global_excludes.iter().chain(src.exclude.iter()) {
        if seen.insert(pat.as_str()) {
            excludes.push(pat.clone());
        }
    }
    excludes
}

/// Resolve `path` by canonicalizing the deepest existing ancestor and appending any
/// not-yet-created trailing path components so symlinked roots (such as `/tmp` -> `/private/tmp`
/// on macOS) compare consistently during nested child source detection.
fn resolve_comparable_path(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur: Option<&Path> = Some(path);
    while let Some(p) = cur {
        if let Ok(canon_anc) = fs::canonicalize(p) {
            let mut out = canon_anc;
            for seg in tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        if let Some(name) = p.file_name() {
            tail.push(name.to_os_string());
            cur = p.parent();
        } else {
            break;
        }
    }
    path.to_path_buf()
}

fn relative_nested_child_pattern(
    parent_raw: &Path,
    parent_resolved: &Path,
    child_raw: &Path,
) -> Option<String> {
    let rel_candidate = if let Ok(rel) = child_raw.strip_prefix(parent_raw) {
        Some(rel.to_path_buf())
    } else {
        let child_resolved = resolve_comparable_path(child_raw);
        if child_resolved == parent_resolved {
            None
        } else {
            child_resolved
                .strip_prefix(parent_resolved)
                .ok()
                .map(Path::to_path_buf)
        }
    }?;

    let mut segments: Vec<&str> = Vec::new();
    for comp in rel_candidate.components() {
        match comp {
            Component::Normal(os) => {
                let seg = os.to_str()?;
                if seg.is_empty() {
                    return None;
                }
                segments.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if segments.is_empty() {
        return None;
    }
    let pat = format!("{}/**", segments.join("/"));
    if pat.starts_with('-')
        || pat.bytes().any(|b| b < 0x20 || b == 0x7f)
        || pat.chars().any(char::is_control)
    {
        return None;
    }
    Some(pat)
}

/// Collect effective `xerj autoindex --exclude` patterns for `src`, combining
/// `cfg.global_excludes` + `src.exclude` + automatic `<rel_child_path>/**` exclusions
/// for every configured child source residing strictly inside `src.path`.
///
/// Security & isolation invariant:
/// Auto-carved child patterns are applied ONLY at `sync` time so nested opt-in vaults
/// (`default_included = false`) are never double-indexed into a parent index, while
/// `KbConfig::is_hit_path_blocked` continues to serve hits when querying the child source.
pub(crate) fn collect_effective_sync_excludes(cfg: &KbConfig, src: &SourceConfig) -> Vec<String> {
    let base = collect_excludes(cfg, src);
    let mut seen: HashSet<String> = base.iter().cloned().collect();
    let mut out = base;
    for pat in src
        .sync_exclude
        .iter()
        .chain(cfg.effective_sync_excludes(src).iter())
    {
        if seen.insert(pat.clone()) {
            out.push(pat.clone());
        }
    }
    let src_resolved = resolve_comparable_path(&src.path);

    for other in &cfg.sources {
        if other.key == src.key || other.path == src.path {
            continue;
        }
        if let Some(pat) = relative_nested_child_pattern(&src.path, &src_resolved, &other.path) {
            if seen.insert(pat.clone()) {
                out.push(pat);
            }
        }
    }
    out
}

/// Build the `xerj autoindex` child command for a single configured source.
///
/// Security & indexing invariants:
/// - Always passes `--disable-feedback` AND explicitly sets `XERJ_DISABLE_FEEDBACK=true`
///   in the child process environment (overriding any parent value).
/// - Passes `--code-analyzer code` ONLY for code-bearing sources (`src.uses_code_analyzer()`),
///   leaving pure-doc sources unchanged.
pub(crate) fn build_autoindex_command(
    binary: &Path,
    canonical_path: &Path,
    engine_url: &str,
    src: &SourceConfig,
    excludes: &[String],
    dry_run: bool,
    fresh: bool,
) -> Command {
    let mut cmd = Command::new(binary);
    cmd.arg("autoindex")
        .arg(canonical_path)
        .arg("--url")
        .arg(engine_url)
        .arg("--prefix")
        .arg(&src.prefix)
        .arg("--no-graph")
        .arg("--quiet")
        .arg("--yes")
        .arg("--disable-feedback")
        .env("XERJ_DISABLE_FEEDBACK", "true");
    if src.uses_code_analyzer() {
        cmd.arg("--code-analyzer").arg("code");
    }
    if let Some(ref plan) = src.plan {
        cmd.arg("--plan").arg(plan);
    }
    if let Some(mb) = src.max_file_mb {
        cmd.arg("--max-file-mb").arg(mb.to_string());
    }
    for pat in excludes {
        cmd.arg("--exclude").arg(pat);
    }
    if dry_run {
        cmd.arg("--dry-run");
    }
    if fresh {
        cmd.arg("--fresh");
    }
    cmd
}

/// Build the `xerj autoindex remove` command used before `--recreate` rebuilds.
///
/// Security invariant:
/// - Always disables feedback via BOTH `--disable-feedback` and `XERJ_DISABLE_FEEDBACK=true`.
pub(crate) fn build_autoindex_remove_command(
    binary: &Path,
    engine_url: &str,
    prefix: &str,
) -> Command {
    let mut cmd = Command::new(binary);
    cmd.arg("autoindex")
        .arg("remove")
        .arg("--url")
        .arg(engine_url)
        .arg("--prefix")
        .arg(prefix)
        .arg("--yes")
        .arg("--disable-feedback")
        .env("XERJ_DISABLE_FEEDBACK", "true");
    cmd
}

fn is_empty_remove_outcome(outcome: &CommandOutcome) -> bool {
    let combined = format!("{}\n{}", outcome.stdout, outcome.stderr);
    let lower = combined.to_ascii_lowercase();
    lower.contains("\"empty\": true")
        || lower.contains("\"empty\":true")
        || lower.contains("nothing under this prefix to remove")
        || lower.contains("no catalog run under this prefix")
}

/// Deterministic 128-bit hasher (dual-lane FNV-1a + `SplitMix64` finalizer) stable across
/// runs, architectures, and Rust compiler upgrades.
struct FingerprintHasher {
    lo: u64,
    hi: u64,
}

impl FingerprintHasher {
    fn new() -> Self {
        Self {
            lo: 0xcbf2_9ce4_8422_2325,
            hi: 0x9e37_79b9_7f4a_7c15,
        }
    }

    fn update_bytes(&mut self, bytes: &[u8]) {
        self.update_u64(bytes.len() as u64);
        for &b in bytes {
            self.lo ^= u64::from(b);
            self.lo = self.lo.wrapping_mul(0x0000_0100_0000_01b3);
            self.hi = self
                .hi
                .rotate_left(7)
                .wrapping_add(u64::from(b))
                .wrapping_mul(0x94d0_49bb_1331_11eb);
        }
    }

    fn update_str(&mut self, s: &str) {
        self.update_bytes(s.as_bytes());
    }

    fn update_u64(&mut self, v: u64) {
        let b = v.to_le_bytes();
        for x in b {
            self.lo ^= u64::from(x);
            self.lo = self.lo.wrapping_mul(0x0000_0100_0000_01b3);
            self.hi = self
                .hi
                .rotate_left(5)
                .wrapping_add(u64::from(x))
                .wrapping_mul(0xbf58_476d_1ce4_e5b9);
        }
    }

    fn update_u128(&mut self, v: u128) {
        self.update_u64(v as u64);
        self.update_u64((v >> 64) as u64);
    }

    fn finish_hex(&self) -> String {
        let a = mix64(self.lo ^ self.hi.rotate_left(17));
        let b = mix64(self.hi ^ self.lo.rotate_left(31));
        format!("v1:{a:016x}{b:016x}")
    }
}

fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

fn system_time_ns(t: SystemTime) -> u128 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos(),
        Err(e) => u128::MAX.wrapping_sub(e.duration().as_nanos()),
    }
}

fn metadata_mtime_ns(meta: &fs::Metadata) -> u128 {
    meta.modified().map_or(0, system_time_ns)
}

struct WalkExcludeMatcher {
    rel_dir_prefixes: HashSet<String>,
    any_depth_dirs: HashSet<String>,
    basename_patterns: Vec<String>,
    /// `(optional_static_lead_prefix, full_pattern)` for remaining multi-segment wildcard globs.
    complex_path_patterns: Vec<(Option<String>, String)>,
}

impl WalkExcludeMatcher {
    fn new(excludes: &[String]) -> Self {
        let mut rel_dir_prefixes = HashSet::new();
        let mut any_depth_dirs = HashSet::new();
        let mut basename_patterns = Vec::new();
        let mut complex_path_patterns = Vec::new();

        for raw in excludes {
            let mut pat = raw.trim().replace('\\', "/").to_ascii_lowercase();
            while let Some(s) = pat.strip_prefix("./") {
                pat = s.to_string();
            }
            pat = pat.trim_start_matches('/').to_string();
            if pat.is_empty() {
                continue;
            }
            if let Some(after_any) = pat.strip_prefix("**/") {
                if !after_any.contains('/') {
                    if !after_any.is_empty() {
                        basename_patterns.push(after_any.to_string());
                    }
                    continue;
                }
                if let Some(any_dir) = after_any
                    .strip_suffix("/**")
                    .or_else(|| after_any.strip_suffix('/'))
                {
                    if !any_dir.is_empty()
                        && !any_dir.contains('/')
                        && !any_dir.contains('*')
                        && !any_dir.contains('?')
                    {
                        any_depth_dirs.insert(any_dir.to_string());
                        continue;
                    }
                }
            }
            if !pat.contains('/') {
                basename_patterns.push(pat);
                continue;
            }
            if let Some(dir_prefix) = pat.strip_suffix("/**").or_else(|| pat.strip_suffix('/')) {
                if !dir_prefix.is_empty() && !dir_prefix.contains('*') && !dir_prefix.contains('?')
                {
                    rel_dir_prefixes.insert(dir_prefix.to_string());
                    continue;
                }
            }
            let lead = pat
                .split('/')
                .next()
                .filter(|seg| !seg.is_empty() && !seg.contains('*') && !seg.contains('?'))
                .map(|seg| format!("{seg}/"));
            complex_path_patterns.push((lead, pat));
        }

        Self {
            rel_dir_prefixes,
            any_depth_dirs,
            basename_patterns,
            complex_path_patterns,
        }
    }

    /// Hash root `.gitignore` and absorb non-wildcard, non-negated directory ignore rules
    /// so `.gitignore`d bulk folders (matching `xerj autoindex`) are skipped in O(1).
    fn absorb_root_gitignore(&mut self, root: &Path, hasher: &mut FingerprintHasher) {
        let gi_path = root.join(".gitignore");
        hasher.update_str("root-gitignore");
        let Ok(meta) = fs::symlink_metadata(&gi_path) else {
            hasher.update_u64(0);
            return;
        };
        hasher.update_u64(1);
        hasher.update_u64(meta.len());
        hasher.update_u128(metadata_mtime_ns(&meta));
        if !meta.is_file() || meta.len() > 65_536 {
            return;
        }
        let Ok(bytes) = fs::read(&gi_path) else {
            return;
        };
        hasher.update_bytes(&bytes);
        let Ok(text) = std::str::from_utf8(&bytes) else {
            return;
        };

        let mut negated_roots: Vec<String> = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(neg) = trimmed.strip_prefix('!') {
                let clean = neg.trim_matches('/').to_ascii_lowercase();
                if !clean.is_empty() {
                    negated_roots.push(clean);
                }
            }
        }

        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with('#')
                || trimmed.starts_with('!')
                || trimmed.contains('*')
                || trimmed.contains('?')
                || trimmed.contains('[')
            {
                continue;
            }
            let clean = trimmed
                .replace('\\', "/")
                .trim_matches('/')
                .to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            let has_negation = negated_roots.iter().any(|n| {
                n == &clean
                    || n.starts_with(&format!("{clean}/"))
                    || clean.starts_with(&format!("{n}/"))
            });
            if has_negation {
                continue;
            }
            self.rel_dir_prefixes.insert(clean.clone());
            if !trimmed.starts_with('/') && !clean.contains('/') {
                self.any_depth_dirs.insert(clean);
            }
        }
    }

    fn is_dir_excluded(&self, dir_name: &str, rel_path: &str) -> bool {
        if is_always_skipped_dir(dir_name) {
            return true;
        }
        let name_lower = dir_name.to_ascii_lowercase();
        if self.any_depth_dirs.contains(&name_lower) {
            return true;
        }
        let rel_lower = rel_path.to_ascii_lowercase();
        if self.rel_dir_prefixes.contains(&rel_lower) {
            return true;
        }
        if self.complex_path_patterns.is_empty() {
            return false;
        }
        let dir_probe = format!("{rel_lower}/__probe__");
        self.complex_path_patterns.iter().any(|(lead, pat)| {
            lead.as_ref().is_none_or(|pref| dir_probe.starts_with(pref))
                && crate::config::path_matches_glob(&dir_probe, &name_lower, pat)
        })
    }

    fn is_file_excluded(&self, file_name: &str, rel_path: &str) -> bool {
        let name_lower = file_name.to_ascii_lowercase();
        for pat in &self.basename_patterns {
            if simple_wildcard_match_bytes(pat.as_bytes(), name_lower.as_bytes()) {
                return true;
            }
        }
        if self.complex_path_patterns.is_empty() {
            return false;
        }
        let rel_lower = rel_path.to_ascii_lowercase();
        for (lead, pat) in &self.complex_path_patterns {
            if lead.as_ref().is_none_or(|pref| rel_lower.starts_with(pref))
                && crate::config::path_matches_glob(&rel_lower, &name_lower, pat)
            {
                return true;
            }
        }
        false
    }
}

fn is_always_skipped_dir(name: &str) -> bool {
    matches!(
        name,
        ".git"
            | "target"
            | "node_modules"
            | "__pycache__"
            | ".venv"
            | "venv"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".tox"
            | ".next"
            | ".nuxt"
            | ".turbo"
            | ".cache"
    ) || name.starts_with(".venv")
}

/// Zero-allocation byte-level `*` and `?` wildcard matcher on already-lowercased strings.
fn simple_wildcard_match_bytes(pat: &[u8], text: &[u8]) -> bool {
    let mut pat_idx = 0usize;
    let mut txt_idx = 0usize;
    let mut wildcard_pos: Option<usize> = None;
    let mut backtrack_pos = 0usize;

    while txt_idx < text.len() {
        if let Some(&pb) = pat.get(pat_idx) {
            if pb == b'?' || Some(&pb) == text.get(txt_idx) {
                pat_idx += 1;
                txt_idx += 1;
                continue;
            }
            if pb == b'*' {
                wildcard_pos = Some(pat_idx);
                pat_idx += 1;
                backtrack_pos = txt_idx;
                continue;
            }
        }
        if let Some(sp) = wildcard_pos {
            pat_idx = sp + 1;
            backtrack_pos += 1;
            txt_idx = backtrack_pos;
        } else {
            return false;
        }
    }
    while pat.get(pat_idx) == Some(&b'*') {
        pat_idx += 1;
    }
    pat_idx == pat.len()
}

fn is_git_indexable_text_or_doc(file_name: &str) -> bool {
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        let lower = file_name.to_ascii_lowercase();
        return matches!(
            lower.as_str(),
            "readme"
                | "license"
                | "copying"
                | "makefile"
                | "dockerfile"
                | "justfile"
                | "procfile"
                | "gemfile"
                | "rakefile"
        );
    };
    let ext_lower = ext.to_ascii_lowercase();
    matches!(
        ext_lower.as_str(),
        "md" | "markdown"
            | "mdx"
            | "pdf"
            | "docx"
            | "pptx"
            | "xlsx"
            | "epub"
            | "txt"
            | "html"
            | "htm"
            | "rst"
            | "adoc"
            | "org"
            | "tex"
            | "csv"
            | "tsv"
            | "json"
            | "jsonl"
            | "xml"
            | "py"
            | "ts"
            | "tsx"
            | "js"
            | "jsx"
            | "mjs"
            | "cjs"
            | "rs"
            | "go"
            | "sh"
            | "bash"
            | "zsh"
            | "swift"
            | "java"
            | "kt"
            | "kts"
            | "c"
            | "cc"
            | "cpp"
            | "cxx"
            | "h"
            | "hpp"
            | "rb"
            | "php"
            | "cs"
            | "scala"
            | "lua"
            | "zig"
            | "sol"
            | "sql"
            | "yaml"
            | "yml"
            | "toml"
            | "plist"
            | "css"
            | "scss"
            | "proto"
            | "graphql"
            | "gql"
            | "vue"
            | "svelte"
    )
}

#[derive(Default)]
struct TreeStats {
    file_count: u64,
    total_bytes: u64,
    max_mtime_ns: u128,
    entries_xor: u64,
    entries_sum: u64,
}

impl TreeStats {
    fn record_file(&mut self, rel_path: &str, len: u64, mtime_ns: u128) {
        self.file_count = self.file_count.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(len);
        if mtime_ns > self.max_mtime_ns {
            self.max_mtime_ns = mtime_ns;
        }
        let mut h = FingerprintHasher::new();
        h.update_str(rel_path);
        h.update_u64(len);
        h.update_u128(mtime_ns);
        let d = mix64(h.lo ^ h.hi);
        self.entries_xor ^= d;
        self.entries_sum = self.entries_sum.wrapping_add(d);
    }
}

/// Walk working tree recording commutative file metadata stats.
///
/// - When `abort_on_exceed` is `true` (non-Git directories), exceeding `max_files` returns `None`
///   so `sync_sources` safely falls back to `xerj autoindex`.
/// - When `abort_on_exceed` is `false` (Git working trees, already anchored by `.git/HEAD` +
///   `.git/index` + top/1-level dir mtimes), traversal stops deterministically at `max_files`.
fn walk_tree_stats(
    root: &Path,
    matcher: &WalkExcludeMatcher,
    only_text_or_doc: bool,
    max_files: usize,
    abort_on_exceed: bool,
) -> Option<TreeStats> {
    let mut stats = TreeStats::default();
    let mut stack: Vec<(PathBuf, String)> = vec![(root.to_path_buf(), String::new())];

    while let Some((dir_path, rel_prefix)) = stack.pop() {
        let entries = fs::read_dir(&dir_path).ok()?;
        let mut subdirs: Vec<(String, PathBuf, String)> = Vec::new();
        let mut files: Vec<(String, PathBuf, String)> = Vec::new();

        for ent_res in entries {
            let Ok(ent) = ent_res else {
                continue;
            };
            let os_name = ent.file_name();
            let Some(name_str) = os_name.to_str() else {
                continue;
            };
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let rel = if rel_prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{rel_prefix}/{name_str}")
            };
            if ft.is_dir() {
                if !matcher.is_dir_excluded(name_str, &rel) {
                    subdirs.push((name_str.to_string(), ent.path(), rel));
                }
            } else if ft.is_file() {
                if only_text_or_doc && !is_git_indexable_text_or_doc(name_str) {
                    continue;
                }
                if !matcher.is_file_excluded(name_str, &rel) {
                    files.push((name_str.to_string(), ent.path(), rel));
                }
            }
        }

        let current_count = stats.file_count as usize;
        if current_count.saturating_add(files.len()) > max_files {
            if abort_on_exceed {
                return None;
            }
            // Sort only at the budget boundary so capped Git walks remain 100% deterministic.
            files.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        }

        for (_, fpath, rel) in files {
            if (stats.file_count as usize) >= max_files {
                if abort_on_exceed {
                    return None;
                }
                return Some(stats);
            }
            if let Ok(meta) = fs::symlink_metadata(&fpath) {
                stats.record_file(&rel, meta.len(), metadata_mtime_ns(&meta));
            }
        }

        if (stats.file_count as usize) >= max_files {
            if abort_on_exceed {
                return None;
            }
            return Some(stats);
        }

        // Push in reverse sorted order so stack pops subdirectories in ascending lexical order.
        subdirs.sort_unstable_by(|a, b| b.0.cmp(&a.0));
        for (_, dpath, rel) in subdirs {
            stack.push((dpath, rel));
        }
    }

    Some(stats)
}

fn resolve_git_dir(canonical_root: &Path) -> Option<(PathBuf, PathBuf, Vec<u8>)> {
    let dot_git = canonical_root.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    let git_dir = if meta.is_dir() {
        dot_git
    } else if meta.is_file() && meta.len() <= 4096 {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let rest = raw.trim().strip_prefix("gitdir:")?.trim();
        let p = Path::new(rest);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            canonical_root.join(p)
        }
    } else {
        return None;
    };

    // Require a valid readable `.git/HEAD` file (`<= 4096` bytes); stub `.git/` folders
    // containing only `config` (no `HEAD`) return `None` and fall back cleanly to `mode:dir`.
    let head_path = git_dir.join("HEAD");
    let head_meta = fs::symlink_metadata(&head_path).ok()?;
    if !head_meta.is_file() || head_meta.len() > 4096 {
        return None;
    }
    let head_bytes = fs::read(&head_path).ok()?;

    let common_file = git_dir.join("commondir");
    let common_dir = if let Ok(cmeta) = fs::symlink_metadata(&common_file) {
        if cmeta.is_file() && cmeta.len() <= 4096 {
            if let Ok(raw) = fs::read_to_string(&common_file) {
                let trimmed = raw.trim();
                let p = Path::new(trimmed);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    git_dir.join(p)
                }
            } else {
                git_dir.clone()
            }
        } else {
            git_dir.clone()
        }
    } else {
        git_dir.clone()
    };

    Some((git_dir, common_dir, head_bytes))
}

fn is_safe_relative_ref(ref_rel: &str) -> bool {
    !ref_rel.is_empty()
        && !Path::new(ref_rel).components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

fn hash_optional_small_file(hasher: &mut FingerprintHasher, tag: &str, path: &Path) {
    hasher.update_str(tag);
    if let Ok(meta) = fs::symlink_metadata(path) {
        hasher.update_u64(1);
        hasher.update_u64(meta.len());
        hasher.update_u128(metadata_mtime_ns(&meta));
        if meta.is_file() && meta.len() <= 4096 {
            if let Ok(bytes) = fs::read(path) {
                hasher.update_bytes(&bytes);
            }
        }
    } else {
        hasher.update_u64(0);
    }
}

fn hash_optional_stat(hasher: &mut FingerprintHasher, tag: &str, path: &Path) {
    hasher.update_str(tag);
    if let Ok(meta) = fs::symlink_metadata(path) {
        hasher.update_u64(1);
        hasher.update_u64(meta.len());
        hasher.update_u128(metadata_mtime_ns(&meta));
    } else {
        hasher.update_u64(0);
    }
}

/// Compute a fast deterministic pure-Rust source fingerprint (zero subprocesses).
/// Returns `None` if directory state cannot be read or exceeds non-Git safety bounds.
fn compute_source_fingerprint(
    engine_url: &str,
    src: &SourceConfig,
    canonical_path: &Path,
    effective_excludes: &[String],
) -> Option<String> {
    let mut hasher = FingerprintHasher::new();
    hasher.update_str("kbwall-sync-fp-v1");
    hasher.update_str(engine_url);
    hasher.update_bytes(canonical_path.as_os_str().as_encoded_bytes());
    hasher.update_str(&src.prefix);
    hasher.update_u64(u64::from(src.uses_code_analyzer()));
    hasher.update_str(src.plan.as_deref().unwrap_or(""));
    hasher.update_u64(u64::from(src.max_file_mb.unwrap_or(0)));
    hasher.update_u64(effective_excludes.len() as u64);
    for ex in effective_excludes {
        hasher.update_str(ex);
    }

    let mut matcher = WalkExcludeMatcher::new(effective_excludes);

    if let Some((git_dir, common_dir, head_bytes)) = resolve_git_dir(canonical_path) {
        hasher.update_str("mode:git");
        matcher.absorb_root_gitignore(canonical_path, &mut hasher);
        hasher.update_bytes(&head_bytes);

        if let Ok(head_str) = std::str::from_utf8(&head_bytes) {
            if let Some(ref_part) = head_str.trim().strip_prefix("ref:") {
                let ref_rel = ref_part.trim();
                if is_safe_relative_ref(ref_rel) {
                    hash_optional_small_file(&mut hasher, "git-ref-local", &git_dir.join(ref_rel));
                    if common_dir != git_dir {
                        hash_optional_small_file(
                            &mut hasher,
                            "git-ref-common",
                            &common_dir.join(ref_rel),
                        );
                    }
                }
            }
        }

        hash_optional_stat(&mut hasher, "packed-refs", &git_dir.join("packed-refs"));
        if common_dir != git_dir {
            hash_optional_stat(
                &mut hasher,
                "common-packed-refs",
                &common_dir.join("packed-refs"),
            );
        }
        hash_optional_stat(&mut hasher, "git-index", &git_dir.join("index"));

        // Top-level & 1-level directory mtime_ns check.
        let root_meta = fs::symlink_metadata(canonical_path).ok()?;
        hasher.update_u128(metadata_mtime_ns(&root_meta));
        let mut dir_xor = 0u64;
        let mut dir_sum = 0u64;
        let mut dir_count = 0u64;
        if let Ok(entries) = fs::read_dir(canonical_path) {
            for ent in entries.flatten() {
                let os_name = ent.file_name();
                let Some(name_str) = os_name.to_str() else {
                    continue;
                };
                if ent.file_type().is_ok_and(|ft| ft.is_dir())
                    && !matcher.is_dir_excluded(name_str, name_str)
                {
                    if let Ok(dmeta) = ent.metadata() {
                        let mut dh = FingerprintHasher::new();
                        dh.update_str(name_str);
                        dh.update_u128(metadata_mtime_ns(&dmeta));
                        let v = mix64(dh.lo ^ dh.hi);
                        dir_xor ^= v;
                        dir_sum = dir_sum.wrapping_add(v);
                        dir_count = dir_count.saturating_add(1);
                    }
                }
            }
        }
        hasher.update_u64(dir_count);
        hasher.update_u64(dir_xor);
        hasher.update_u64(dir_sum);

        let tree = walk_tree_stats(canonical_path, &matcher, true, GIT_WALK_FILE_BUDGET, false)?;
        hasher.update_u64(tree.file_count);
        hasher.update_u64(tree.total_bytes);
        hasher.update_u128(tree.max_mtime_ns);
        hasher.update_u64(tree.entries_xor);
        hasher.update_u64(tree.entries_sum);
    } else {
        hasher.update_str("mode:dir");
        let root_meta = fs::symlink_metadata(canonical_path).ok()?;
        hasher.update_u128(metadata_mtime_ns(&root_meta));
        let tree = walk_tree_stats(
            canonical_path,
            &matcher,
            false,
            NON_GIT_WALK_FILE_BUDGET,
            true,
        )?;
        hasher.update_u64(tree.file_count);
        hasher.update_u64(tree.total_bytes);
        hasher.update_u128(tree.max_mtime_ns);
        hasher.update_u64(tree.entries_xor);
        hasher.update_u64(tree.entries_sum);
    }

    Some(hasher.finish_hex())
}

fn default_fingerprint_cache_path() -> PathBuf {
    if let Ok(kb_home) = env::var("KBWALL_HOME") {
        let trimmed = kb_home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".cache/kbwall/sync_fingerprints.json");
        }
    }
    let candidate = home_dir().join(".cache/kbwall/sync_fingerprints.json");
    if candidate.is_file() {
        return candidate;
    }
    if let Some(mac_home) = safe_macos_user_home() {
        let mac_fallback = mac_home.join(".cache/kbwall/sync_fingerprints.json");
        if mac_fallback.is_file() {
            return mac_fallback;
        }
    }
    candidate
}

fn fingerprint_cache_key(engine_url: &str, src: &SourceConfig, canonical_path: &Path) -> String {
    format!(
        "{}|{}|{}|{}",
        engine_url,
        src.key,
        src.prefix,
        canonical_path.display()
    )
}

fn load_fingerprint_map(path: &Path) -> BTreeMap<String, String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    if let Ok(val) = serde_json::from_str::<Value>(&raw) {
        if let Some(entries) = val.get("entries").and_then(Value::as_object) {
            return entries
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect();
        }
        if let Some(flat) = val.as_object() {
            return flat
                .iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect();
        }
    }
    BTreeMap::new()
}

fn save_fingerprint_updates_atomic(path: &Path, updates: &[(String, String)]) {
    if updates.is_empty() {
        return;
    }
    let mut map = load_fingerprint_map(path);
    for (k, v) in updates {
        map.insert(k.clone(), v.clone());
    }
    let payload = json!({
        "version": 1,
        "entries": map,
    });
    let Ok(encoded) = serde_json::to_string_pretty(&payload) else {
        return;
    };
    if let Some(parent) = path.parent() {
        drop(fs::create_dir_all(parent));
    }
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sync_fingerprints.json");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}.{nanos}", std::process::id()));
    if fs::write(&tmp_path, encoded).is_ok() && fs::rename(&tmp_path, path).is_err() {
        drop(fs::remove_file(&tmp_path));
    }
}

/// Query `/_cat/indices?format=json` once and return keys of configured sources that currently
/// have `>= 1` existing index on the node. Fails closed (returns empty set) on any error.
fn fetch_sources_with_existing_indices<'a>(
    cfg: &'a KbConfig,
    client: &ReadOnlyHttpClient,
) -> HashSet<&'a str> {
    let mut active = HashSet::new();
    let Ok(Value::Array(rows)) =
        client.get_json("/_cat/indices?format=json", Duration::from_secs(4))
    else {
        return active;
    };
    for row in &rows {
        let Some(idx_name) = row.get("index").and_then(Value::as_str) else {
            continue;
        };
        if let Some(owner) = cfg.match_index_owner(idx_name) {
            active.insert(owner.key.as_str());
        } else {
            for src in &cfg.sources {
                if idx_name == src.prefix {
                    active.insert(src.key.as_str());
                }
            }
        }
    }
    active
}

fn validate_source_canonical_dir(src: &SourceConfig) -> Result<PathBuf, Value> {
    let canonical_path = match fs::canonicalize(&src.path) {
        Ok(p) if p.is_dir() => p,
        Ok(p) => {
            return Err(json!({
                "ok": false,
                "target": src.key,
                "prefix": src.prefix,
                "error": format!("Source path is not a directory: {}", p.display())
            }));
        }
        Err(e) => {
            return Err(json!({
                "ok": false,
                "target": src.key,
                "prefix": src.prefix,
                "error": format!("Directory does not exist or cannot be accessed ({}): {e}", src.path.display())
            }));
        }
    };
    if canonical_path.to_string_lossy().starts_with('-') {
        return Err(json!({
            "ok": false,
            "target": src.key,
            "prefix": src.prefix,
            "error": format!("Refusing source path starting with '-': {}", canonical_path.display())
        }));
    }
    Ok(canonical_path)
}

fn execute_autoindex_for_source(
    binary: &Path,
    engine_url: &str,
    src: &SourceConfig,
    canonical_path: &Path,
    excludes: &[String],
    dry_run: bool,
    recreate: bool,
) -> Value {
    let timeout = Duration::from_secs(src.sync_timeout_secs);
    if recreate && !dry_run {
        let mut rm_cmd = build_autoindex_remove_command(binary, engine_url, &src.prefix);
        match run_with_timeout(&mut rm_cmd, timeout) {
            Ok(rm_out) if rm_out.timed_out => {
                return json!({
                    "ok": false,
                    "target": src.key,
                    "name": src.name,
                    "prefix": src.prefix,
                    "group": src.group,
                    "exit_code": 124,
                    "reason": "remove_timeout",
                    "error": format!("autoindex remove timed out after {}s", src.sync_timeout_secs)
                });
            }
            Ok(rm_out) if rm_out.code == 0 || is_empty_remove_outcome(&rm_out) => {}
            Ok(rm_out) => {
                let err_detail = if rm_out.stderr.trim().is_empty() {
                    rm_out.stdout.trim()
                } else {
                    rm_out.stderr.trim()
                };
                return json!({
                    "ok": false,
                    "target": src.key,
                    "name": src.name,
                    "prefix": src.prefix,
                    "group": src.group,
                    "exit_code": rm_out.code,
                    "reason": "remove_failed",
                    "error": format!("autoindex remove failed before recreate: {err_detail}")
                });
            }
            Err(e) => {
                return json!({ "ok": false, "target": src.key, "prefix": src.prefix, "error": e });
            }
        }
    }

    let run_once = |fresh: bool| -> Result<CommandOutcome, String> {
        let mut cmd = build_autoindex_command(
            binary,
            canonical_path,
            engine_url,
            src,
            excludes,
            dry_run,
            fresh,
        );
        run_with_timeout(&mut cmd, timeout)
    };

    let timeout_json = || {
        json!({
            "ok": false,
            "target": src.key,
            "name": src.name,
            "prefix": src.prefix,
            "group": src.group,
            "exit_code": 124,
            "reason": "timeout",
            "error": format!("autoindex timed out after {}s", src.sync_timeout_secs)
        })
    };

    let mut outcome = match run_once(false) {
        Ok(o) => o,
        Err(e) => {
            return json!({ "ok": false, "target": src.key, "prefix": src.prefix, "error": e });
        }
    };
    if outcome.timed_out {
        return timeout_json();
    }

    let mut done = parse_xerj_done(&outcome.stdout);
    if outcome.code == 3 && done.get("reason").map(String::as_str) == Some("stale-resume-plan") {
        match run_once(true) {
            Ok(o2) => {
                outcome = o2;
                if outcome.timed_out {
                    return timeout_json();
                }
                done = parse_xerj_done(&outcome.stdout);
            }
            Err(e) => {
                return json!({ "ok": false, "target": src.key, "prefix": src.prefix, "error": e });
            }
        }
    }

    let ok = outcome.code == 0
        || (outcome.code == 3 && done.get("ok").map(String::as_str) != Some("false"));
    let err_tail = if ok {
        String::new()
    } else {
        let raw = if outcome.stderr.trim().is_empty() {
            outcome.stdout.trim()
        } else {
            outcome.stderr.trim()
        };
        raw.chars()
            .rev()
            .take(400)
            .collect::<String>()
            .chars()
            .rev()
            .collect()
    };

    json!({
        "ok": ok,
        "target": src.key,
        "name": src.name,
        "prefix": src.prefix,
        "group": src.group,
        "code_analyzer": if src.uses_code_analyzer() { "code" } else { "standard" },
        "recreate": recreate,
        "exit_code": outcome.code,
        "reason": done.get("reason").cloned().unwrap_or_default(),
        "summary": done,
        "error": err_tail
    })
}

#[cfg(test)]
pub(crate) fn sync_source(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    src: &SourceConfig,
    dry_run: bool,
    recreate: bool,
) -> Value {
    let opts = SyncOptions {
        dry_run,
        recreate,
        force: true,
        jobs: 1,
    };
    sync_sources(cfg, client, &[src], &opts)
        .into_iter()
        .next()
        .unwrap_or_else(|| json!({ "ok": false, "target": src.key, "prefix": src.prefix, "error": "no sync result" }))
}

/// Batch sync `selected` sources with a single engine health check, pure-Rust dirty-fingerprint
/// fast-skip verified against live `/_cat/indices`, automatic nested-child carving, and
/// bounded `std::thread::scope` parallel execution in deterministic input order.
pub(crate) fn sync_sources(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    selected: &[&SourceConfig],
    opts: &SyncOptions,
) -> Vec<Value> {
    let cache_path = default_fingerprint_cache_path();
    sync_sources_with_cache(cfg, client, selected, opts, &cache_path)
}

struct SyncWorkerOutcome {
    orig_idx: usize,
    value: Value,
    fp_update: Option<(String, String)>,
}

fn sync_sources_with_cache<'a>(
    cfg: &'a KbConfig,
    client: &ReadOnlyHttpClient,
    selected: &[&'a SourceConfig],
    opts: &SyncOptions,
    cache_path: &Path,
) -> Vec<Value> {
    if selected.is_empty() {
        return Vec::new();
    }

    let mut results: Vec<Option<Value>> = vec![None; selected.len()];
    let mut valid: Vec<(usize, &'a SourceConfig, PathBuf, Vec<String>)> =
        Vec::with_capacity(selected.len());

    for (idx, &src) in selected.iter().enumerate() {
        match validate_source_canonical_dir(src) {
            Ok(canon) => {
                let excludes = collect_effective_sync_excludes(cfg, src);
                valid.push((idx, src, canon, excludes));
            }
            Err(err_val) => {
                if let Some(slot) = results.get_mut(idx) {
                    *slot = Some(err_val);
                }
            }
        }
    }

    if valid.is_empty() {
        return results.into_iter().flatten().collect();
    }

    let can_fast_skip = !opts.force && !opts.recreate && !opts.dry_run;
    let worker_limit = opts.jobs.clamp(1, MAX_SYNC_JOBS);

    // When fast-skip is disabled (`force`, `recreate`, or `dry_run`), preserve `sync_source`'s
    // exact fail-closed check order (`dir` -> `find_xerj_binary` -> `health_check`).
    let prechecked_binary = if can_fast_skip {
        None
    } else {
        match find_xerj_binary(cfg) {
            Ok(bin) => Some(bin),
            Err(e) => {
                for (idx, src, _, _) in &valid {
                    if let Some(slot) = results.get_mut(*idx) {
                        *slot = Some(
                            json!({ "ok": false, "target": src.key, "prefix": src.prefix, "error": e }),
                        );
                    }
                }
                return results.into_iter().flatten().collect();
            }
        }
    };

    // Single batch health check instead of N separate HTTP round-trips.
    if !client.health_check(Duration::from_secs(2)) {
        let offline_msg = format!("Search engine is offline at {}", client.url());
        for (idx, src, _, _) in &valid {
            if let Some(slot) = results.get_mut(*idx) {
                *slot = Some(json!({
                    "ok": false,
                    "target": src.key,
                    "prefix": src.prefix,
                    "error": offline_msg,
                }));
            }
        }
        return results.into_iter().flatten().collect();
    }

    let engine_url = client.url();
    let mut dirty: Vec<(usize, &'a SourceConfig, PathBuf, Vec<String>)> =
        Vec::with_capacity(valid.len());

    if can_fast_skip {
        let saved_map = load_fingerprint_map(cache_path);
        let live_sources = fetch_sources_with_existing_indices(cfg, client);

        let fp_workers = worker_limit.min(valid.len());
        let computed_fps: Mutex<Vec<Option<String>>> = Mutex::new(vec![None; valid.len()]);
        let cursor = AtomicUsize::new(0);

        thread::scope(|s| {
            for _ in 0..fp_workers {
                s.spawn(|| loop {
                    let pos = cursor.fetch_add(1, Ordering::Relaxed);
                    let Some((_, src, canon, excludes)) = valid.get(pos) else {
                        break;
                    };
                    let fp = compute_source_fingerprint(engine_url, src, canon, excludes);
                    if let Ok(mut guard) = computed_fps.lock() {
                        if let Some(slot) = guard.get_mut(pos) {
                            *slot = fp;
                        }
                    }
                });
            }
        });

        let fps = computed_fps.into_inner().unwrap_or_default();
        for (pos, (idx, src, canon, excludes)) in valid.into_iter().enumerate() {
            let cur_fp = fps.get(pos).and_then(Option::as_ref);
            let cache_key = fingerprint_cache_key(engine_url, src, &canon);
            let matches_saved = cur_fp.is_some_and(|fp| saved_map.get(&cache_key) == Some(fp));
            let has_live_index = live_sources.contains(src.key.as_str());

            if matches_saved && has_live_index {
                if let Some(slot) = results.get_mut(idx) {
                    *slot = Some(json!({
                        "ok": true,
                        "target": src.key,
                        "name": src.name,
                        "prefix": src.prefix,
                        "group": src.group,
                        "skipped": true,
                        "exit_code": 0,
                        "reason": "unchanged_fast_skip",
                        "error": ""
                    }));
                }
            } else {
                dirty.push((idx, src, canon, excludes));
            }
        }
    } else {
        dirty = valid;
    }

    if dirty.is_empty() {
        return results.into_iter().flatten().collect();
    }

    let binary = match prechecked_binary {
        Some(b) => b,
        None => match find_xerj_binary(cfg) {
            Ok(b) => b,
            Err(e) => {
                for (idx, src, _, _) in &dirty {
                    if let Some(slot) = results.get_mut(*idx) {
                        *slot = Some(
                            json!({ "ok": false, "target": src.key, "prefix": src.prefix, "error": e }),
                        );
                    }
                }
                return results.into_iter().flatten().collect();
            }
        },
    };

    let sync_workers = worker_limit.min(dirty.len());
    let dirty_outcomes: Mutex<Vec<Option<SyncWorkerOutcome>>> =
        Mutex::new((0..dirty.len()).map(|_| None).collect());
    let sync_cursor = AtomicUsize::new(0);

    thread::scope(|s| {
        for _ in 0..sync_workers {
            let binary_ref = &binary;
            let dirty_ref = &dirty;
            let outcomes_ref = &dirty_outcomes;
            let cursor_ref = &sync_cursor;
            s.spawn(move || loop {
                let pos = cursor_ref.fetch_add(1, Ordering::Relaxed);
                let Some((orig_idx, src, canon, excludes)) = dirty_ref.get(pos) else {
                    break;
                };
                let value = execute_autoindex_for_source(
                    binary_ref,
                    engine_url,
                    src,
                    canon,
                    excludes,
                    opts.dry_run,
                    opts.recreate,
                );
                let ok = value.get("ok").and_then(Value::as_bool) == Some(true);
                let fp_update = if ok && !opts.dry_run {
                    compute_source_fingerprint(engine_url, src, canon, excludes)
                        .map(|fp| (fingerprint_cache_key(engine_url, src, canon), fp))
                } else {
                    None
                };
                if let Ok(mut guard) = outcomes_ref.lock() {
                    if let Some(slot) = guard.get_mut(pos) {
                        *slot = Some(SyncWorkerOutcome {
                            orig_idx: *orig_idx,
                            value,
                            fp_update,
                        });
                    }
                }
            });
        }
    });

    let mut fp_updates: Vec<(String, String)> = Vec::new();
    for item in dirty_outcomes
        .into_inner()
        .unwrap_or_default()
        .into_iter()
        .flatten()
    {
        if let Some(slot) = results.get_mut(item.orig_idx) {
            *slot = Some(item.value);
        }
        if let Some(kv) = item.fp_update {
            fp_updates.push(kv);
        }
    }

    if !opts.dry_run && !fp_updates.is_empty() {
        save_fingerprint_updates_atomic(cache_path, &fp_updates);
    }

    results.into_iter().flatten().collect()
}

/// Strong Chinese conjunctions, structural particles, and conversational pronouns that always
/// delimit distinct noun phrases so colloquial headlines never pollute homophone dictionary terms.
const CJK_STRONG_SPLIT_PARTICLES: &[char] = &[
    '的', '与', '與', '和', '及', '之', '了', '或', '并', '並', '把', '被', '让', '讓', '给', '給',
    '我', '你', '您', '他', '她', '咱', '这', '這', '那', '哪', '啥', '谁', '誰', '吗', '嗎', '呢',
    '吧', '啊',
];

/// Prepositional / positional particles that delimit clauses inside long (`> 6` char) CJK runs
/// while remaining valid inside short `2..=5` char proper nouns (e.g. `中芯国际`, `自由现金流`, `对赌协议`).
const CJK_LONG_RUN_PARTICLES: &[char] = &['在', '对', '對', '中', '从', '從', '向', '由', '是'];

/// Generic document-title meta suffixes/prefixes and colloquial quantity words trimmed/filtered
/// so titles like `说服力与方案工作流资料` extract `说服力` and `工作流` rather than dropping or truncating.
const GENERIC_TITLE_META_WORDS: &[&str] = &[
    "指南", "手册", "教程", "笔记", "总结", "复盘", "清单", "规范", "说明", "汇总", "模板", "目录",
    "概览", "大纲", "讲义", "合集", "架构", "设计", "实战", "详解", "解析", "浅析", "入门", "进阶",
    "一个", "一個", "一份", "一件", "一句", "一下", "一些", "一种", "一種", "一次", "一场", "一場",
    "一段", "一篇", "一套", "一天", "一年", "今天", "昨天", "明天", "什么", "什麼", "没有", "沒有",
    "可以", "不是", "就是",
];

fn is_skip_or_meta_word(word: &str, skip_set: &HashSet<&str>) -> bool {
    skip_set.contains(word) || GENERIC_TITLE_META_WORDS.contains(&word)
}

fn is_bound_single_char_noun_head(ch: char) -> bool {
    matches!(
        ch,
        '库' | '庫'
            | '流'
            | '力'
            | '率'
            | '度'
            | '器'
            | '池'
            | '表'
            | '端'
            | '层'
            | '層'
            | '站'
            | '卡'
            | '法'
    )
}

fn trim_generic_affixes<'a>(chars: &'a [char], skip_set: &HashSet<&str>) -> &'a [char] {
    let mut slice = chars;
    loop {
        if slice.len() <= 4 {
            break;
        }
        let mut changed = false;
        if slice.len() >= 4 {
            let third_is_bound = slice
                .get(2)
                .copied()
                .is_some_and(is_bound_single_char_noun_head);
            if !third_is_bound {
                if let Some(prefix2) = slice.get(..2) {
                    let p_str: String = prefix2.iter().copied().collect();
                    if is_skip_or_meta_word(&p_str, skip_set) {
                        if let Some(rest) = slice.get(2..) {
                            slice = rest;
                            changed = true;
                        }
                    }
                }
            }
        }
        if slice.len() >= 4 {
            if let Some(suffix2) = slice.get(slice.len().saturating_sub(2)..) {
                let s_str: String = suffix2.iter().copied().collect();
                if is_skip_or_meta_word(&s_str, skip_set) {
                    if let Some(rest) = slice.get(..slice.len().saturating_sub(2)) {
                        slice = rest;
                        changed = true;
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
    slice
}

fn is_bound_compound_at(chars: &[char], idx: usize) -> bool {
    let Some(&ch) = chars.get(idx) else {
        return false;
    };
    let prev = idx.checked_sub(1).and_then(|p| chars.get(p)).copied();
    let next = chars.get(idx + 1).copied();
    match ch {
        '由' => matches!(prev, Some('自' | '路' | '理' | '事' | '原')),
        '对' | '對' => matches!(
            next,
            Some(
                '赌' | '賭'
                    | '冲'
                    | '沖'
                    | '账'
                    | '賬'
                    | '齐'
                    | '齊'
                    | '称'
                    | '稱'
                    | '比'
                    | '象'
                    | '话'
                    | '話'
                    | '应'
                    | '應'
                    | '策'
                    | '偶'
                    | '接'
                    | '标'
                    | '標'
            )
        ),
        '中' => matches!(
            next,
            Some(
                '芯' | '国'
                    | '國'
                    | '金'
                    | '信'
                    | '证'
                    | '證'
                    | '央'
                    | '枢'
                    | '樞'
                    | '台'
                    | '断'
                    | '斷'
                    | '介'
            )
        ),
        '向' => matches!(
            prev,
            Some('反' | '双' | '雙' | '定' | '正' | '前' | '后' | '後' | '方')
        ),
        _ => false,
    }
}

fn is_long_run_particle_split(chars: &[char], idx: usize) -> bool {
    let Some(&ch) = chars.get(idx) else {
        return false;
    };
    if !CJK_LONG_RUN_PARTICLES.contains(&ch) || is_bound_compound_at(chars, idx) {
        return false;
    }
    // Leading preposition (e.g. `在...`, `从...`), trailing locative (e.g. `...中`),
    // or internal separator with >= 2 chars on BOTH sides.
    idx == 0 || idx + 1 == chars.len() || (idx >= 2 && idx + 2 < chars.len())
}

fn push_valid_term(
    chars: &[char],
    skip_set: &HashSet<&str>,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    if !(2..=6).contains(&chars.len()) {
        return;
    }
    let term: String = chars.iter().copied().collect();
    if !is_skip_or_meta_word(&term, skip_set) && seen.insert(term.clone()) {
        out.push(term);
    }
}

const COLLOQUIAL_CLASSIFIER_PREFIXES: &[&str] = &[
    "一个", "一個", "一份", "一件", "一句", "一些", "一种", "一種", "一次", "一场", "一場", "一段",
    "一篇", "一套",
];

fn strip_colloquial_classifiers(mut chars: &[char]) -> &[char] {
    while chars.len() >= 4 {
        if let Some(head2) = chars.get(..2) {
            let head_str: String = head2.iter().copied().collect();
            if COLLOQUIAL_CLASSIFIER_PREFIXES.contains(&head_str.as_str()) {
                if let Some(rest) = chars.get(2..) {
                    chars = rest;
                    continue;
                }
            }
        }
        break;
    }
    chars
}

fn emit_clean_clause(
    clause_chars: &[char],
    skip_set: &HashSet<&str>,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    let clause_chars = strip_colloquial_classifiers(strip_statutory_prefixes(clause_chars));
    let raw_len = clause_chars.len();
    if raw_len < 2 {
        return;
    }

    // Split on 2-char prepositional/conjunctive connectors (`关于`, `基于`, `面向`, `针对`, `审理`, `以及`, ...)
    // whenever the clause has >= 5 chars.
    if raw_len >= 5 {
        for pos in 0..=raw_len.saturating_sub(2) {
            if let Some(pair) = clause_chars.get(pos..pos + 2) {
                let pair_str: String = pair.iter().copied().collect();
                if CJK_TWO_CHAR_CONNECTORS.contains(&pair_str.as_str()) {
                    if let Some(left) = clause_chars.get(..pos) {
                        if left.len() >= 2 {
                            emit_clean_clause(left, skip_set, out, seen);
                        }
                    }
                    if let Some(right) = clause_chars.get(pos + 2..) {
                        if right.len() >= 2 {
                            emit_clean_clause(right, skip_set, out, seen);
                        }
                    }
                    return;
                }
            }
        }
    }

    if (2..=6).contains(&raw_len) {
        if raw_len >= 5 {
            if let Some(suffix2) = clause_chars.get(raw_len - 2..) {
                let s_str: String = suffix2.iter().copied().collect();
                if is_skip_or_meta_word(&s_str, skip_set) {
                    if let Some(stem) = clause_chars.get(..raw_len - 2) {
                        push_valid_term(stem, skip_set, out, seen);
                    }
                }
            }
        }
        push_valid_term(clause_chars, skip_set, out, seen);
        return;
    }

    let trimmed = trim_generic_affixes(clause_chars, skip_set);
    let len = trimmed.len();
    if (2..=6).contains(&len) {
        push_valid_term(trimmed, skip_set, out, seen);
        return;
    }
    if len < 2 {
        return;
    }

    // For long (> 6 char) runs, split on non-bound positional particles (`在`, `对`, `中`, `从`, `向`, `由`).
    if (0..trimmed.len()).any(|idx| is_long_run_particle_split(trimmed, idx)) {
        let mut start = 0usize;
        for idx in 0..trimmed.len() {
            if is_long_run_particle_split(trimmed, idx) {
                if let Some(sub) = trimmed.get(start..idx) {
                    emit_long_subpiece(sub, skip_set, out, seen);
                }
                start = idx + 1;
            }
        }
        if let Some(sub) = trimmed.get(start..) {
            emit_long_subpiece(sub, skip_set, out, seen);
        }
        return;
    }

    emit_long_subpiece(trimmed, skip_set, out, seen);
}

/// Administrative / statutory prefixes and 2-char prepositional connectors stripped/split on
/// long (`> 6` char) CJK runs so statutes and long headings yield clean `2..=6` char domain terms.
const STATUTORY_ADMIN_PREFIXES: &[&str] = &[
    "中华人民共和国",
    "最高人民法院",
    "最高人民检察院",
    "国务院办公厅",
    "广东省",
    "广州市",
    "深圳市",
    "北京市",
    "上海市",
];

const CJK_TWO_CHAR_CONNECTORS: &[&str] = &[
    "关于", "關於", "基于", "基於", "面向", "针对", "針對", "围绕", "圍繞", "通过", "通過", "利用",
    "结合", "結合", "以及", "或者", "还是", "還是", "如何", "怎么", "怎麼", "怎样", "怎樣", "为何",
    "為何", "审理", "審理", "印发", "印發",
];

fn is_strong_particle_split(chars: &[char], idx: usize) -> bool {
    let Some(&ch) = chars.get(idx) else {
        return false;
    };
    if !CJK_STRONG_SPLIT_PARTICLES.contains(&ch) {
        return false;
    }
    if ch == '和' {
        let prev = idx.checked_sub(1).and_then(|p| chars.get(p)).copied();
        let next = chars.get(idx + 1).copied();
        if (prev == Some('共') && matches!(next, Some('国' | '國')))
            || prev == Some('中')
            || matches!(next, Some('解' | '平' | '谐' | '諧'))
        {
            return false;
        }
    }
    true
}

fn strip_statutory_prefixes(mut chars: &[char]) -> &[char] {
    while chars.len() > 6 {
        let mut stripped = false;
        for pref in STATUTORY_ADMIN_PREFIXES {
            let plen = pref.chars().count();
            if chars.len() >= plen + 2 {
                if let Some(head) = chars.get(..plen) {
                    let head_str: String = head.iter().copied().collect();
                    if head_str == *pref {
                        if let Some(rest) = chars.get(plen..) {
                            chars = rest;
                            stripped = true;
                            break;
                        }
                    }
                }
            }
        }
        if !stripped {
            break;
        }
    }
    chars
}

fn emit_long_subpiece(
    sub_chars: &[char],
    skip_set: &HashSet<&str>,
    out: &mut Vec<String>,
    seen: &mut HashSet<String>,
) {
    let deprefixed = strip_statutory_prefixes(sub_chars);
    let trimmed = trim_generic_affixes(deprefixed, skip_set);
    let len = trimmed.len();
    if (2..=6).contains(&len) {
        push_valid_term(trimmed, skip_set, out, seen);
        return;
    }
    if len < 2 {
        return;
    }

    // Split on 2-char prepositional/conjunctive connectors (`关于`, `基于`, `面向`, `针对`, `以及`, ...).
    for pos in 0..=len.saturating_sub(2) {
        if let Some(pair) = trimmed.get(pos..pos + 2) {
            let pair_str: String = pair.iter().copied().collect();
            if CJK_TWO_CHAR_CONNECTORS.contains(&pair_str.as_str()) {
                if let Some(left) = trimmed.get(..pos) {
                    if left.len() >= 2 {
                        emit_long_subpiece(left, skip_set, out, seen);
                    }
                }
                if let Some(right) = trimmed.get(pos + 2..) {
                    if right.len() >= 2 {
                        emit_long_subpiece(right, skip_set, out, seen);
                    }
                }
                return;
            }
        }
    }

    // Attributive 3-char prefix (`生成式...`, `结构化...`, `确定性...`, `分布式...`) on >= 7-char compounds.
    if len >= 7
        && trimmed
            .get(2)
            .copied()
            .is_some_and(|c| matches!(c, '式' | '化' | '性' | '型' | '级' | '級' | '类' | '類'))
    {
        if let (Some(left), Some(right)) = (trimmed.get(..3), trimmed.get(3..)) {
            push_valid_term(left, skip_set, out, seen);
            emit_clean_clause(right, skip_set, out, seen);
        }
        return;
    }

    // Clean 7-char compound (`4 + 3` modifier + noun head like `企业微信行动卡` / `应收账款周转率`).
    if len == 7 {
        if let (Some(left), Some(right)) = (trimmed.get(..4), trimmed.get(4..)) {
            push_valid_term(left, skip_set, out, seen);
            push_valid_term(right, skip_set, out, seen);
        }
        return;
    }

    // Clean 8-character Chinese technical/financial compound (ABCD + EFGH), e.g. `机构研报四色审计`.
    if len == 8 {
        if let (Some(left), Some(right)) = (trimmed.get(..4), trimmed.get(4..)) {
            push_valid_term(left, skip_set, out, seen);
            push_valid_term(right, skip_set, out, seen);
        }
        return;
    }

    // Check if an internal 2-char generic word separates two domain terms.
    if (7..=16).contains(&len) {
        for pos in 2..=len.saturating_sub(4) {
            if let Some(mid) = trimmed.get(pos..pos + 2) {
                let mid_str: String = mid.iter().copied().collect();
                if is_skip_or_meta_word(&mid_str, skip_set) {
                    if let (Some(left), Some(right)) = (trimmed.get(..pos), trimmed.get(pos + 2..))
                    {
                        emit_long_subpiece(left, skip_set, out, seen);
                        emit_long_subpiece(right, skip_set, out, seen);
                    }
                    return;
                }
            }
        }
    }
}

/// Extract clean natural `2..=6` CJK semantic terms from a title or heading by splitting on
/// punctuation and Chinese structural particles/conjunctions without fixed 5-char truncation.
pub(crate) fn extract_natural_vocab_terms(text: &str) -> Vec<String> {
    let skip_set: HashSet<&str> = COMMON_SKIP_WORDS.iter().copied().collect();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut run: Vec<char> = Vec::new();

    let flush_run =
        |run_buf: &mut Vec<char>, out_vec: &mut Vec<String>, seen_set: &mut HashSet<String>| {
            if run_buf.len() >= 2 {
                // If the entire short run (2..=4 chars) contains no strong particle, emit directly.
                let mut start = 0usize;
                for idx in 0..run_buf.len() {
                    if is_strong_particle_split(run_buf, idx) {
                        if let Some(clause) = run_buf.get(start..idx) {
                            emit_clean_clause(clause, &skip_set, out_vec, seen_set);
                        }
                        start = idx + 1;
                    }
                }
                if let Some(clause) = run_buf.get(start..) {
                    emit_clean_clause(clause, &skip_set, out_vec, seen_set);
                }
            }
            run_buf.clear();
        };

    for ch in text.chars() {
        if is_cjk_ideograph(ch) {
            run.push(ch);
        } else {
            flush_run(&mut run, &mut out, &mut seen);
        }
    }
    flush_run(&mut run, &mut out, &mut seen);
    out
}

fn collect_terms_from_json_field(field_val: &Value, sink: &mut Vec<String>) {
    match field_val {
        Value::String(s) => {
            sink.extend(extract_natural_vocab_terms(s));
        }
        Value::Array(items) => {
            for item in items {
                collect_terms_from_json_field(item, sink);
            }
        }
        _ => {}
    }
}

/// Refresh the optional local CJK homophone vocabulary file from configured source names
/// and per-source stratified queries of indexed `title`, `headings`, `section`, and `ax_path`
/// fields (up to 4,000 terms).
pub(crate) fn refresh_vocab_cache(cfg: &KbConfig, client: &ReadOnlyHttpClient) {
    let Some(ref vocab_path) = cfg.vocab_file else {
        return;
    };
    if cfg.sources.is_empty() {
        return;
    }

    // Bucket 0 holds configured source name terms; buckets 1..=N hold per-source stratified terms.
    let mut buckets: Vec<Vec<String>> = vec![Vec::new(); cfg.sources.len() + 1];
    let mut bucket_seen: Vec<HashSet<String>> = vec![HashSet::new(); cfg.sources.len() + 1];

    for src in &cfg.sources {
        for term in extract_natural_vocab_terms(&src.name) {
            if let (Some(b), Some(bs)) = (buckets.get_mut(0), bucket_seen.get_mut(0)) {
                if bs.insert(term.clone()) {
                    b.push(term);
                }
            }
        }
    }

    let body = json!({
        "size": VOCAB_PER_SOURCE_FETCH_SIZE,
        "_source": ["title", "headings", "section", "ax_path", "path"],
        "query": { "match_all": {} }
    });

    let worker_count = DEFAULT_SYNC_JOBS.min(cfg.sources.len()).max(1);
    let cursor = AtomicUsize::new(0);
    let per_source_results: Mutex<Vec<(usize, bool, Vec<String>)>> =
        Mutex::new(Vec::with_capacity(cfg.sources.len()));

    thread::scope(|s| {
        for _ in 0..worker_count {
            let body_ref = &body;
            let cursor_ref = &cursor;
            let results_ref = &per_source_results;
            s.spawn(move || loop {
                let idx = cursor_ref.fetch_add(1, Ordering::Relaxed);
                let Some(src) = cfg.sources.get(idx) else {
                    break;
                };
                let bucket_idx = idx + 1;
                // Prefer `{prefix}-docs` first so tabular sidecars (`{prefix}-2..10` sorting before `-docs`
                // in ASCII) never crowd out prose/code documents; fall back to `{prefix}-*` only if empty.
                let docs_path = format!(
                    "/{}-docs/_search?strict_unknown_fields=false&ignore_unavailable=true",
                    src.prefix
                );
                let mut resp_opt = client
                    .post_search_json(&docs_path, body_ref, Duration::from_secs(5))
                    .ok();
                let docs_empty = resp_opt
                    .as_ref()
                    .and_then(|r| r.pointer("/hits/hits"))
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty);
                if docs_empty {
                    let wild_path = format!(
                        "/{}-*/_search?strict_unknown_fields=false&ignore_unavailable=true",
                        src.prefix
                    );
                    if let Ok(fallback_resp) =
                        client.post_search_json(&wild_path, body_ref, Duration::from_secs(5))
                    {
                        resp_opt = Some(fallback_resp);
                    }
                }

                let Some(resp) = resp_opt else {
                    continue;
                };

                let mut unique_terms: Vec<String> = Vec::new();
                let mut local_seen: HashSet<String> = HashSet::new();
                if let Some(hits) = resp.pointer("/hits/hits").and_then(Value::as_array) {
                    let mut seen_strings: HashSet<String> = HashSet::new();
                    let mut doc_terms: Vec<String> = Vec::new();
                    for h in hits {
                        doc_terms.clear();
                        for ptr in [
                            "/_source/title",
                            "/_source/headings",
                            "/_source/section",
                            "/_source/ax_path",
                            "/_source/path",
                        ] {
                            if let Some(val) = h.pointer(ptr) {
                                if let Value::String(s_val) = val {
                                    if !s_val.is_empty() && seen_strings.insert(s_val.clone()) {
                                        doc_terms.extend(extract_natural_vocab_terms(s_val));
                                    }
                                } else {
                                    collect_terms_from_json_field(val, &mut doc_terms);
                                }
                            }
                        }
                        for term in &doc_terms {
                            if local_seen.insert(term.clone()) {
                                unique_terms.push(term.clone());
                            }
                        }
                    }
                }
                if let Ok(mut guard) = results_ref.lock() {
                    guard.push((bucket_idx, true, unique_terms));
                }
            });
        }
    });

    let mut any_http_ok = false;
    for (bucket_idx, ok_flag, terms) in per_source_results.into_inner().unwrap_or_default() {
        if ok_flag {
            any_http_ok = true;
        }
        if let (Some(b), Some(bs)) = (buckets.get_mut(bucket_idx), bucket_seen.get_mut(bucket_idx))
        {
            for term in terms {
                if bs.insert(term.clone()) {
                    b.push(term);
                }
            }
        }
    }

    if !any_http_ok {
        return;
    }

    // Round-robin select across stratified source buckets so large corpora cannot starve smaller ones.
    let mut selected_set: BTreeSet<String> = BTreeSet::new();
    let max_bucket_len = buckets.iter().map(Vec::len).max().unwrap_or(0);
    'outer: for round in 0..max_bucket_len {
        for bucket in &buckets {
            if let Some(term) = bucket.get(round) {
                selected_set.insert(term.clone());
                if selected_set.len() >= MAX_VOCAB_TERMS {
                    break 'outer;
                }
            }
        }
    }

    if selected_set.is_empty() {
        return;
    }
    if let Some(parent) = vocab_path.parent() {
        drop(fs::create_dir_all(parent));
    }
    let list: Vec<String> = selected_set.into_iter().take(MAX_VOCAB_TERMS).collect();
    if let Ok(encoded) = serde_json::to_string_pretty(&list) {
        let file_name = vocab_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("vocab.json");
        let tmp_path =
            vocab_path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
        if fs::write(&tmp_path, encoded).is_ok() && fs::rename(&tmp_path, vocab_path).is_err() {
            drop(fs::remove_file(&tmp_path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_loopback::drain_http_request;
    use std::ffi::OsStr;
    use std::io::Write;
    use std::net::{Shutdown, TcpListener};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;

    fn sample_sync_cfg() -> KbConfig {
        KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "notes"
name = "Notes"
path = "/tmp"
prefix = "kb-notes"
group = "notes"

[[sources]]
key = "filings"
name = "Filings"
path = "/tmp"
prefix = "kb-filings"
group = "research"

[[sources]]
key = "rust_repo"
name = "Rust Repo"
path = "/tmp"
prefix = "kb-rust"
group = "code"

[[sources]]
key = "code_sub"
name = "Code Sub"
path = "/tmp"
prefix = "kb-codesub"
group = "code-backend"

[[sources]]
key = "doc_with_code_analyzer"
name = "Doc Opt In"
path = "/tmp"
prefix = "kb-optin"
group = "general"
code_analyzer = "code"

[[sources]]
key = "code_with_standard"
name = "Code Opt Out"
path = "/tmp"
prefix = "kb-optout"
group = "code"
code_analyzer = "standard"

[[sources]]
key = "plan_code_docs"
name = "Plan Code Docs"
path = "/tmp"
prefix = "kb-plancode"
group = "general"
plan = "code-and-docs"
"#,
            Path::new("sync_test.toml"),
        )
        .expect("parse sample sync config")
    }

    fn cmd_args_vec(cmd: &Command) -> Vec<String> {
        cmd.get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    fn has_code_analyzer_code(args: &[String]) -> bool {
        args.windows(2).any(|w| {
            w.first().map(String::as_str) == Some("--code-analyzer")
                && w.get(1).map(String::as_str) == Some("code")
        })
    }

    fn assert_feedback_strictly_disabled(cmd: &Command) {
        let args = cmd_args_vec(cmd);
        assert!(
            args.iter().any(|a| a == "--disable-feedback"),
            "missing --disable-feedback flag in args: {args:?}"
        );
        let envs: Vec<(&OsStr, Option<&OsStr>)> = cmd.get_envs().collect();
        assert!(
            envs.contains(&(
                OsStr::new("XERJ_DISABLE_FEEDBACK"),
                Some(OsStr::new("true"))
            )),
            "missing XERJ_DISABLE_FEEDBACK=true in child env: {envs:?}"
        );
    }

    #[test]
    fn code_bearing_sources_get_code_analyzer_and_pure_docs_do_not() {
        let cfg = sample_sync_cfg();
        let bin = Path::new("/usr/local/bin/xerj");
        let dir = Path::new("/tmp");
        let by_key = |k: &str| {
            cfg.sources
                .iter()
                .find(|s| s.key == k)
                .expect("find configured source")
        };

        // Positive cases: code-bearing sources MUST receive `--code-analyzer code`.
        for key in [
            "rust_repo",
            "code_sub",
            "doc_with_code_analyzer",
            "plan_code_docs",
        ] {
            let src = by_key(key);
            let excludes = collect_excludes(&cfg, src);
            for (dry_run, fresh) in [(false, false), (true, false), (false, true)] {
                let cmd = build_autoindex_command(
                    bin,
                    dir,
                    "http://127.0.0.1:9200",
                    src,
                    &excludes,
                    dry_run,
                    fresh,
                );
                let args = cmd_args_vec(&cmd);
                assert!(
                    has_code_analyzer_code(&args),
                    "code-bearing source '{key}' (dry_run={dry_run}, fresh={fresh}) must pass --code-analyzer code, got: {args:?}"
                );
                assert_feedback_strictly_disabled(&cmd);
                if dry_run {
                    assert!(args.iter().any(|a| a == "--dry-run"));
                }
                if fresh {
                    assert!(args.iter().any(|a| a == "--fresh"));
                }
            }
        }

        // Negative controls: pure-doc sources and explicit `code_analyzer = "standard"` opt-out
        // MUST NOT receive `--code-analyzer`, while STILL strictly disabling feedback.
        for key in ["notes", "filings", "code_with_standard"] {
            let src = by_key(key);
            let excludes = collect_excludes(&cfg, src);
            let cmd = build_autoindex_command(
                bin,
                dir,
                "http://127.0.0.1:9200",
                src,
                &excludes,
                false,
                false,
            );
            let args = cmd_args_vec(&cmd);
            assert!(
                !args.iter().any(|a| a == "--code-analyzer"),
                "non-code/opt-out source '{key}' must NOT pass --code-analyzer, got: {args:?}"
            );
            assert_feedback_strictly_disabled(&cmd);
        }
    }

    #[test]
    fn recreate_remove_command_and_fail_closed_missing_dir_guard() {
        let bin = Path::new("/usr/local/bin/xerj");
        let rm_cmd = build_autoindex_remove_command(bin, "http://127.0.0.1:9200", "hub");
        let rm_args = cmd_args_vec(&rm_cmd);
        assert_eq!(
            rm_args,
            vec![
                "autoindex",
                "remove",
                "--url",
                "http://127.0.0.1:9200",
                "--prefix",
                "hub",
                "--yes",
                "--disable-feedback",
            ]
        );
        assert_feedback_strictly_disabled(&rm_cmd);

        // Fail-closed negative control: missing source directory MUST abort BEFORE invoking
        // `remove` even when `recreate = true` and `xerj` binary points to a sentinel.
        let nonexistent_dir =
            env::temp_dir().join(format!("kbwall_missing_src_{}", std::process::id()));
        drop(fs::remove_dir_all(&nonexistent_dir));
        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:9200"
xerj_bin = "/nonexistent/should_never_be_invoked"

[[sources]]
key = "broken"
name = "Broken"
path = "{}"
prefix = "kb-broken"
group = "code"
"#,
                nonexistent_dir.display().to_string().replace('\\', "\\\\")
            ),
            Path::new("sync_missing.toml"),
        )
        .expect("parse missing-dir config");
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        let broken_src = cfg.sources.first().expect("first source");
        let res = sync_source(&cfg, &client, broken_src, false, true);
        assert_eq!(res.get("ok").and_then(Value::as_bool), Some(false));
        let err = res.get("error").and_then(Value::as_str).unwrap_or("");
        assert!(
            err.contains("Directory does not exist"),
            "expected directory guard error before remove, got: {err}"
        );
    }

    #[test]
    fn collect_effective_sync_excludes_auto_carves_nested_children_and_blocks_flag_injection() {
        let base = env::temp_dir().join(format!("kbwall_carve_{}", std::process::id()));
        drop(fs::remove_dir_all(&base));
        let parent_dir = base.join("ai_kb");
        let child_vault = parent_dir.join("docs/vuln-patterns");
        let bad_dash_child = parent_dir.join("-evil-flag");
        let sibling_dir = base.join("ai_kb_extra");
        fs::create_dir_all(&child_vault).expect("create child vault");
        fs::create_dir_all(&bad_dash_child).expect("create dash child");
        fs::create_dir_all(&sibling_dir).expect("create sibling dir");

        let esc = |p: &Path| p.display().to_string().replace('\\', "\\\\");
        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "ai_kb"
name = "AI 知识库"
path = "{}"
prefix = "aikb"
group = "general"

[[sources]]
key = "vuln_patterns"
name = "漏洞模式库"
path = "{}"
prefix = "vpat"
group = "security"
default_included = false

[[sources]]
key = "dash_child"
name = "Dash Child"
path = "{}"
prefix = "dash"
group = "security"
default_included = false

[[sources]]
key = "sibling"
name = "Sibling"
path = "{}"
prefix = "sib"
group = "general"
"#,
                esc(&parent_dir),
                esc(&child_vault),
                esc(&bad_dash_child),
                esc(&sibling_dir),
            ),
            Path::new("carve_test.toml"),
        )
        .expect("parse carve config");

        let parent_src = cfg
            .sources
            .iter()
            .find(|s| s.key == "ai_kb")
            .expect("parent source");
        let child_src = cfg
            .sources
            .iter()
            .find(|s| s.key == "vuln_patterns")
            .expect("child source");

        let eff = collect_effective_sync_excludes(&cfg, parent_src);
        assert!(
            eff.contains(&"docs/vuln-patterns/**".to_string()),
            "parent sync excludes must auto-carve nested child vault, got: {eff:?}"
        );
        assert!(
            !eff.iter().any(|p| p.starts_with('-')),
            "synthesized excludes must reject leading '-' flag injection, got: {eff:?}"
        );
        assert!(
            !eff.iter().any(|p| p.contains("ai_kb_extra")),
            "sibling prefix directory must not be carved, got: {eff:?}"
        );

        // Crucial negative control: auto-carved child exclusion applies ONLY to sync;
        // search/read firewall (`is_hit_path_blocked`) MUST still allow child source hits!
        assert!(
            !cfg.is_hit_path_blocked(Some(child_src), "sqli.md"),
            "child source hit must NOT be shadowed by sync auto-carving"
        );
        assert!(
            cfg.is_hit_path_blocked(Some(child_src), ".env"),
            "built-in secret exclusion must still block secrets inside child source"
        );

        drop(fs::remove_dir_all(&base));
    }

    #[cfg(unix)]
    #[test]
    fn sync_sources_fast_skips_unchanged_fails_closed_on_missing_index_and_detects_edits() {
        let base = env::temp_dir().join(format!("kbwall_fastskip_{}", std::process::id()));
        drop(fs::remove_dir_all(&base));
        let git_repo = base.join("repo_a");
        let doc_dir = base.join("docs_b");
        fs::create_dir_all(git_repo.join(".git/refs/heads")).expect("create fake .git");
        fs::write(git_repo.join(".git/HEAD"), "ref: refs/heads/main\n").expect("write HEAD");
        fs::write(
            git_repo.join(".git/refs/heads/main"),
            "0123456789abcdef0123456789abcdef01234567\n",
        )
        .expect("write main ref");
        fs::write(git_repo.join(".git/index"), b"fake-index-v1").expect("write index");
        fs::write(git_repo.join("lib.rs"), "pub fn hello() {}\n").expect("write lib.rs");

        fs::create_dir_all(&doc_dir).expect("create doc_dir");
        fs::write(doc_dir.join("guide.md"), "# Guide v1\n").expect("write guide.md");

        let count_file = base.join("invocations.log");
        let fake_xerj = base.join("fake-xerj.sh");
        fs::write(
            &fake_xerj,
            format!(
                "#!/bin/sh\necho \"$*\" >> \"{}\"\necho \"xerj-done ok=true reason=indexed\"\n",
                count_file.display()
            ),
        )
        .expect("write fake xerj");
        let mut perms = fs::metadata(&fake_xerj)
            .expect("stat fake xerj")
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&fake_xerj, perms).expect("chmod fake xerj");

        // Spin up local mock XERJ engine tracking health checks and dynamic `/_cat/indices` state.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock engine");
        let port = listener.local_addr().expect("local addr").port();
        let cat_mode = Arc::new(AtomicUsize::new(0));
        let health_hits = Arc::new(AtomicUsize::new(0));
        let cat_mode_srv = Arc::clone(&cat_mode);
        let health_hits_srv = Arc::clone(&health_hits);

        let srv = thread::spawn(move || {
            for stream_res in listener.incoming() {
                let Ok(mut sock) = stream_res else {
                    break;
                };
                let req_bytes = drain_http_request(&mut sock);
                if req_bytes.is_empty() {
                    continue;
                }
                let req_line = String::from_utf8_lossy(&req_bytes);
                let first_line = req_line.lines().next().unwrap_or("");
                if first_line.contains("/_stop") {
                    break;
                }
                let body = if first_line.contains("/_cat/indices") {
                    match cat_mode_srv.load(Ordering::SeqCst) {
                        // Mode 0: both indices exist on node
                        0 => {
                            r#"[{"index":"repoa-docs","docs.count":"10"},{"index":"docsb-docs","docs.count":"5"}]"#
                        }
                        // Mode 1: docsb-docs was deleted from node -> must NOT fast-skip docs_b!
                        _ => r#"[{"index":"repoa-docs","docs.count":"10"}]"#,
                    }
                } else {
                    health_hits_srv.fetch_add(1, Ordering::SeqCst);
                    r#"{"cluster_name":"xerj-mock","status":"green"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                drop(sock.write_all(resp.as_bytes()));
                drop(sock.flush());
                drop(sock.shutdown(Shutdown::Write));
            }
        });

        let esc = |p: &Path| p.display().to_string().replace('\\', "\\\\");
        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"
xerj_bin = "{}"

[[sources]]
key = "repo_a"
name = "Repo A"
path = "{}"
prefix = "repoa"
group = "code"

[[sources]]
key = "docs_b"
name = "Docs B"
path = "{}"
prefix = "docsb"
group = "general"
"#,
                esc(&fake_xerj),
                esc(&git_repo),
                esc(&doc_dir),
            ),
            Path::new("fastskip_test.toml"),
        )
        .expect("parse fastskip config");

        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        let selected: Vec<&SourceConfig> = cfg.sources.iter().collect();
        let cache_path = base.join("cache/sync_fingerprints.json");
        let default_opts = SyncOptions::default();

        // Run 1 (cold cache): spawns fake-xerj twice in parallel, performs ONLY 1 health check, preserves deterministic order.
        let r1 = sync_sources_with_cache(&cfg, &client, &selected, &default_opts, &cache_path);
        assert_eq!(r1.len(), 2);
        assert_eq!(
            r1.first()
                .and_then(|v| v.get("target"))
                .and_then(Value::as_str),
            Some("repo_a")
        );
        assert_eq!(
            r1.get(1)
                .and_then(|v| v.get("target"))
                .and_then(Value::as_str),
            Some("docs_b")
        );
        assert!(r1
            .iter()
            .all(|v| v.get("ok").and_then(Value::as_bool) == Some(true)));
        assert_eq!(
            health_hits.load(Ordering::SeqCst),
            1,
            "batch sync must check health ONCE"
        );
        let invocations_1 = fs::read_to_string(&count_file).expect("read invocations 1");
        assert_eq!(invocations_1.lines().count(), 2);

        // Run 2 (unchanged + indices exist): ZERO subprocesses spawned, both return `unchanged_fast_skip`.
        let r2 = sync_sources_with_cache(&cfg, &client, &selected, &default_opts, &cache_path);
        assert_eq!(r2.len(), 2);
        for item in &r2 {
            assert_eq!(item.get("ok").and_then(Value::as_bool), Some(true));
            assert_eq!(item.get("skipped").and_then(Value::as_bool), Some(true));
            assert_eq!(
                item.get("reason").and_then(Value::as_str),
                Some("unchanged_fast_skip")
            );
        }
        let invocations_2 = fs::read_to_string(&count_file).expect("read invocations 2");
        assert_eq!(
            invocations_2.lines().count(),
            2,
            "fast-skip must spawn zero child processes"
        );

        // Run 3 (fail-closed negative control: `docsb-docs` deleted from `:9200` `/_cat/indices`):
        // `repo_a` still fast-skips, while `docs_b` MUST NOT fast-skip and re-runs `xerj autoindex`!
        cat_mode.store(1, Ordering::SeqCst);
        let r3 = sync_sources_with_cache(&cfg, &client, &selected, &default_opts, &cache_path);
        assert_eq!(
            r3.first()
                .and_then(|v| v.get("skipped"))
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_ne!(
            r3.get(1)
                .and_then(|v| v.get("skipped"))
                .and_then(Value::as_bool),
            Some(true),
            "deleted index on node must defeat fast-skip (fail-closed)"
        );
        let invocations_3 = fs::read_to_string(&count_file).expect("read invocations 3");
        assert_eq!(invocations_3.lines().count(), 3);

        // Run 4 (restore `/_cat/indices`, mutate working tree file `lib.rs` in `repo_a`):
        // `repo_a` fingerprint changes and re-syncs; `docs_b` fast-skips!
        cat_mode.store(0, Ordering::SeqCst);
        fs::write(
            git_repo.join("lib.rs"),
            "pub fn hello() { println!(\"v2\"); }\n",
        )
        .expect("modify lib.rs");
        let r4 = sync_sources_with_cache(&cfg, &client, &selected, &default_opts, &cache_path);
        assert_ne!(
            r4.first()
                .and_then(|v| v.get("skipped"))
                .and_then(Value::as_bool),
            Some(true),
            "edited working-tree file in Git repo must invalidate fingerprint"
        );
        assert_eq!(
            r4.get(1)
                .and_then(|v| v.get("skipped"))
                .and_then(Value::as_bool),
            Some(true)
        );
        let invocations_4 = fs::read_to_string(&count_file).expect("read invocations 4");
        assert_eq!(invocations_4.lines().count(), 4);

        drop(client.get_json("/_stop", Duration::from_millis(200)));
        drop(srv.join());
        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn natural_vocab_extractor_and_stratified_refresh_avoid_fragment_truncation() {
        let t1 = extract_natural_vocab_terms("财报真值与机构研报四色审计");
        assert!(
            t1.contains(&"财报真值".to_string()),
            "expected '财报真值' in {t1:?}"
        );
        assert!(
            t1.contains(&"四色审计".to_string()),
            "expected '四色审计' in {t1:?}"
        );
        assert!(
            t1.contains(&"机构研报".to_string()),
            "expected '机构研报' in {t1:?}"
        );

        let t2 = extract_natural_vocab_terms("说服力与方案工作流资料");
        assert!(
            t2.contains(&"说服力".to_string()),
            "expected '说服力' in {t2:?}"
        );
        assert!(
            t2.contains(&"工作流".to_string()),
            "expected '工作流' in {t2:?}"
        );
        assert!(
            !t2.iter()
                .any(|w| w == "说服力与方" || w == "案工作流资" || w == "方案" || w == "资料"),
            "must never emit 5-char truncated fragments or common skip words, got: {t2:?}"
        );

        // Proper nouns containing positional chars (`中`, `对`, `由`, `向`) must stay intact,
        // while long prepositional clauses (`在企业微信中发送通知`) split cleanly.
        let t3 = extract_natural_vocab_terms("中芯国际与自由现金流及对赌协议分析");
        assert!(t3.contains(&"中芯国际".to_string()), "got: {t3:?}");
        assert!(t3.contains(&"自由现金流".to_string()), "got: {t3:?}");
        assert!(t3.contains(&"对赌协议".to_string()), "got: {t3:?}");

        let t4 = extract_natural_vocab_terms("在企业微信中配置反向代理报告");
        assert!(t4.contains(&"企业微信".to_string()), "got: {t4:?}");
        assert!(t4.contains(&"反向代理".to_string()), "got: {t4:?}");

        let t5 =
            extract_natural_vocab_terms("中华人民共和国民法典与最高人民法院关于审理公司纠纷的规定");
        assert!(t5.contains(&"民法典".to_string()), "got: {t5:?}");
        assert!(t5.contains(&"公司纠纷".to_string()), "got: {t5:?}");

        // End-to-end `refresh_vocab_cache` test over mock loopback server with per-source
        // `{prefix}-docs` requests covering `title`, `headings`, and `ax_path`.
        let base = env::temp_dir().join(format!("kbwall_vocab_{}", std::process::id()));
        drop(fs::remove_dir_all(&base));
        fs::create_dir_all(&base).expect("create vocab temp dir");
        let vocab_file = base.join("kb_vocab.json");

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind vocab mock");
        let port = listener.local_addr().expect("local addr").port();
        let srv = thread::spawn(move || {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().expect("accept vocab search");
                let req = String::from_utf8_lossy(&drain_http_request(&mut sock)).to_string();
                assert!(
                    req.contains("\"headings\"") && req.contains("\"ax_path\""),
                    "vocab search must request headings and ax_path in _source: {req}"
                );
                let body = if idx == 0 {
                    r#"{"hits":{"hits":[
                        {"_index":"fin-docs","_source":{"title":"财报真值与机构研报四色审计","headings":["商誉减值测试","自由现金流与折现模型"],"ax_path":"reports/2026_股东应占溢利复盘.md"}}
                    ]}}"#
                } else {
                    r#"{"hits":{"hits":[
                        {"_index":"aikb-docs","_source":{"title":"说服力与方案工作流资料","headings":"只读检索守卫与知识库防火墙","ax_path":"docs/ai/生成式人工智能架构.md"}}
                    ]}}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).expect("write vocab resp");
                sock.flush().expect("flush vocab resp");
                drop(sock.shutdown(Shutdown::Write));
            }
        });

        let esc = |p: &Path| p.display().to_string().replace('\\', "\\\\");
        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"

[query]
vocab_file = "{}"

[[sources]]
key = "fin"
name = "港美股投研库"
path = "{}"
prefix = "fin"
group = "finance"

[[sources]]
key = "aikb"
name = "AI 知识库"
path = "{}"
prefix = "aikb"
group = "general"
"#,
                esc(&vocab_file),
                esc(&base),
                esc(&base),
            ),
            Path::new("vocab_refresh.toml"),
        )
        .expect("parse vocab refresh config");

        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        refresh_vocab_cache(&cfg, &client);
        srv.join().expect("join vocab mock");

        let saved: Vec<String> =
            serde_json::from_str(&fs::read_to_string(&vocab_file).expect("read written vocab"))
                .expect("parse written vocab JSON");
        for expected in [
            "财报真值",
            "四色审计",
            "机构研报",
            "说服力",
            "工作流",
            "商誉减值",
            "自由现金流",
            "只读检索守卫",
            "知识库防火墙",
            "股东应占溢利",
            "生成式",
            "人工智能",
        ] {
            if expected.chars().count() <= 6 {
                assert!(
                    saved.contains(&expected.to_string()),
                    "saved vocab missing '{expected}': {saved:?}"
                );
            }
        }
        assert!(
            !saved.iter().any(|w| w == "说服力与方"),
            "saved vocab must not contain truncated 5-char fragments: {saved:?}"
        );

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn git_worktree_fingerprint_and_non_git_budget_overflow_fallback() {
        let base = env::temp_dir().join(format!("kbwall_wt_fp_{}", std::process::id()));
        drop(fs::remove_dir_all(&base));

        // 1. Simulate a Git worktree `.git` file pointing to `common_git/worktrees/wt1`.
        let common_git = base.join("common_git");
        let wt_git = common_git.join("worktrees/wt1");
        let wt_root = base.join("worktree_checkout");
        fs::create_dir_all(common_git.join("refs/heads")).expect("create common refs");
        fs::create_dir_all(&wt_git).expect("create wt gitdir");
        fs::create_dir_all(&wt_root).expect("create wt root");

        fs::write(
            wt_root.join(".git"),
            format!("gitdir: {}\n", wt_git.display()),
        )
        .expect("write .git file");
        fs::write(wt_git.join("commondir"), "../..\n").expect("write commondir");
        fs::write(wt_git.join("HEAD"), "ref: refs/heads/feat\n").expect("write wt HEAD");
        fs::write(
            common_git.join("refs/heads/feat"),
            "1111111111111111111111111111111111111111\n",
        )
        .expect("write common ref v1");
        fs::write(wt_root.join("main.rs"), "fn main() {}\n").expect("write main.rs");

        let esc = |p: &Path| p.display().to_string().replace('\\', "\\\\");
        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "wt"
name = "Worktree Source"
path = "{}"
prefix = "wt"
group = "code"
"#,
                esc(&wt_root),
            ),
            Path::new("wt_test.toml"),
        )
        .expect("parse wt config");

        let src = cfg.sources.first().expect("wt source");
        let canon = fs::canonicalize(&wt_root).expect("canon wt");
        let eff = collect_effective_sync_excludes(&cfg, src);
        let fp1 =
            compute_source_fingerprint("http://127.0.0.1:9200", src, &canon, &eff).expect("fp1");
        let fp1_repeat =
            compute_source_fingerprint("http://127.0.0.1:9200", src, &canon, &eff).expect("fp1b");
        assert_eq!(fp1, fp1_repeat, "fingerprint must be deterministic");

        // Advance commit in `commondir` ref without touching working tree files -> fingerprint MUST change!
        fs::write(
            common_git.join("refs/heads/feat"),
            "2222222222222222222222222222222222222222\n",
        )
        .expect("write common ref v2");
        let fp2 =
            compute_source_fingerprint("http://127.0.0.1:9200", src, &canon, &eff).expect("fp2");
        assert_ne!(
            fp1, fp2,
            "advancing branch ref in worktree commondir must change fingerprint"
        );

        // 2. Non-Git directory exceeding `max_files` when `abort_on_exceed = true` returns `None` (fail-closed fallback).
        let big_dir = base.join("non_git_big");
        fs::create_dir_all(&big_dir).expect("create big_dir");
        for idx in 0..5 {
            fs::write(big_dir.join(format!("doc_{idx}.md")), "hello").expect("write doc");
        }
        let matcher = WalkExcludeMatcher::new(&[]);
        assert!(
            walk_tree_stats(&big_dir, &matcher, false, 3, true).is_none(),
            "non-Git walk exceeding budget must return None to fall back to xerj autoindex"
        );
        assert_eq!(
            walk_tree_stats(&big_dir, &matcher, false, 3, false).map(|s| s.file_count),
            Some(3),
            "bounded Git walk must cap deterministically at max_files"
        );

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn headless_stub_git_dir_falls_back_to_dir_fingerprint_instead_of_none() {
        let base = env::temp_dir().join(format!("kbwall_headless_git_{}", std::process::id()));
        drop(fs::remove_dir_all(&base));
        // Reproduce a headless stub `.git` directory containing only `config` (no `HEAD`).
        fs::create_dir_all(base.join(".git")).expect("create headless .git");
        fs::write(
            base.join(".git/config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .expect("write .git/config");
        fs::write(base.join("index.md"), "# Knowledge Base v1\n").expect("write index.md");

        let esc = |p: &Path| p.display().to_string().replace('\\', "\\\\");
        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "ai_kb"
name = "AI 知识库"
path = "{}"
prefix = "aikb"
group = "general"
"#,
                esc(&base),
            ),
            Path::new("headless_git.toml"),
        )
        .expect("parse headless git config");

        let src = cfg.sources.first().expect("ai_kb source");
        let canon = fs::canonicalize(&base).expect("canon headless base");
        let eff = collect_effective_sync_excludes(&cfg, src);

        let fp1 = compute_source_fingerprint("http://127.0.0.1:9200", src, &canon, &eff)
            .expect("headless .git directory must fall back to mode:dir fingerprint");
        assert!(fp1.starts_with("v1:"));

        fs::write(base.join("index.md"), "# Knowledge Base v2 (updated)\n")
            .expect("update index.md");
        let fp2 = compute_source_fingerprint("http://127.0.0.1:9200", src, &canon, &eff)
            .expect("fp2 after edit");
        assert_ne!(
            fp1, fp2,
            "mode:dir fallback must still detect file edits inside headless-.git folder"
        );

        drop(fs::remove_dir_all(&base));
    }
}

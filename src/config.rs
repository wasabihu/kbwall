use crate::cjk::PinyinVocab;
use crate::http_loopback::LoopbackEndpoint;
use serde::Deserialize;
use std::collections::HashSet;
use std::env;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const MAX_READ_FILE_BYTES: u64 = 20 * 1024 * 1024; // 20 MiB file cap
const MAX_PASSAGE_OUTPUT_BYTES: usize = 128 * 1024; // 128 KiB MCP response cap
const STREAM_READ_BUF_BYTES: usize = 8 * 1024; // 8 KiB streaming line buffer
const BINARY_SNIFF_BYTES: u64 = 4096; // First 4 KiB NUL-byte binary check
const RELOAD_SETTLE_WINDOW: Duration = Duration::from_millis(200);
const MAX_STAMP_HASH_BYTES: u64 = 1024 * 1024; // 1 MiB cap for inline config hash check
const FNV1A_128_OFFSET: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
const FNV1A_128_PRIME: u128 = 0x0000_0000_0100_0000_0000_0000_0000_013b;

/// Immutable built-in secret & binary exclusion globs that cannot be weakened by user config.
pub(crate) const BUILTIN_SECRET_EXCLUDES: &[&str] = &[
    ".env",
    ".env.*",
    "*.env",
    "*.key",
    "*.pem",
    "*.p12",
    "*.pfx",
    "*.ppk",
    "*secret*",
    "*credential*",
    "*token*.json",
    "*token*.yml",
    "*token*.yaml",
    "*token*.toml",
    "id_rsa*",
    "id_ed25519*",
    "id_ecdsa*",
    "id_dsa*",
    ".npmrc",
    ".netrc",
    ".pgpass",
    "*.sqlite*",
    "*.db",
    "*.db-wal",
    "*.db-shm",
];

pub(crate) const DEFAULT_NOISE_EXCLUDES: &[&str] = &[
    "*.bak*",
    "*.zip",
    "*.tar.gz",
    "node_modules/**",
    "target/**",
    ".git/**",
    "__pycache__/**",
];

#[derive(Debug, Deserialize)]
struct RawConfig {
    #[serde(default)]
    engine: RawEngine,
    #[serde(default)]
    security: RawSecurity,
    #[serde(default)]
    query: RawQuery,
    #[serde(default)]
    groups: Vec<RawGroup>,
    #[serde(default)]
    sources: Vec<RawSource>,
}

#[derive(Debug, Deserialize, Default)]
struct RawEngine {
    url: Option<String>,
    allow_non_loopback: Option<bool>,
    xerj_bin: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
struct RawSecurity {
    #[serde(default)]
    exclude: Vec<String>,
    allow_passage_read: Option<bool>,
    max_read_lines: Option<usize>,
}

#[derive(Debug, Deserialize, Default)]
struct RawQuery {
    default_scope: Option<String>,
    enable_cjk_enhance: Option<bool>,
    enable_fuzzy_fallback: Option<bool>,
    synonyms_file: Option<String>,
    vocab_file: Option<String>,
    #[serde(default)]
    pinyin_seeds: Vec<String>,
    #[serde(default)]
    synonyms: Vec<Vec<String>>,
}

#[derive(Debug, Deserialize)]
struct RawGroup {
    key: String,
    label: String,
}

#[derive(Debug, Deserialize)]
struct RawSource {
    key: String,
    name: String,
    path: String,
    prefix: String,
    #[serde(default = "default_group_key")]
    group: String,
    #[serde(default = "default_true")]
    default_included: bool,
    #[serde(default)]
    exclude: Vec<String>,
    #[serde(default)]
    sync_exclude: Vec<String>,
    plan: Option<String>,
    code_analyzer: Option<String>,
    max_file_mb: Option<u32>,
    sync_timeout: Option<u64>,
}

fn default_group_key() -> String {
    "general".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodeAnalyzer {
    Standard,
    Code,
}

#[derive(Debug, Clone)]
pub(crate) struct SourceConfig {
    pub(crate) key: String,
    pub(crate) name: String,
    pub(crate) path: PathBuf,
    pub(crate) prefix: String,
    pub(crate) group: String,
    pub(crate) default_included: bool,
    pub(crate) exclude: Vec<String>,
    #[allow(dead_code)]
    pub(crate) sync_exclude: Vec<String>,
    pub(crate) plan: Option<String>,
    pub(crate) code_analyzer: Option<CodeAnalyzer>,
    pub(crate) max_file_mb: Option<u32>,
    pub(crate) sync_timeout_secs: u64,
    #[allow(dead_code)]
    pub(crate) canonical_root: Option<PathBuf>,
    source_idx: usize,
    compiled_excludes: Vec<CompiledGlob>,
}

impl SourceConfig {
    /// Whether `kbwall sync` should pass `--code-analyzer code` to `xerj autoindex`.
    ///
    /// Explicit per-source `code_analyzer` always wins (`"code"` opts in, `"standard"` opts out).
    /// When omitted, only code-bearing sources (`group` in `code`/`codebase`/`codebases`/`code-*`/`code_*`
    /// or a code-bearing `xerj autoindex --plan`) enable `--code-analyzer code`, leaving pure-doc
    /// sources untouched.
    pub(crate) fn uses_code_analyzer(&self) -> bool {
        if let Some(explicit) = self.code_analyzer {
            return explicit == CodeAnalyzer::Code;
        }
        if is_code_bearing_group(&self.group) {
            return true;
        }
        self.plan.as_deref().is_some_and(is_code_bearing_plan)
    }
}

fn is_code_bearing_group(group: &str) -> bool {
    let lower = group.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "code" | "codebase" | "codebases" | "deps")
        || lower.starts_with("code-")
        || lower.starts_with("code_")
        || lower.starts_with("deps-")
        || lower.starts_with("deps_")
}

fn is_code_bearing_plan(plan: &str) -> bool {
    let lower = plan.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "code" | "code-only" | "code-and-docs" | "code-and-docs-no-vectors"
    )
}

fn parse_code_analyzer(raw: Option<&str>) -> Result<Option<CodeAnalyzer>, String> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match val.to_ascii_lowercase().as_str() {
        "standard" => Ok(Some(CodeAnalyzer::Standard)),
        "code" => Ok(Some(CodeAnalyzer::Code)),
        _ => Err(format!(
            "Invalid sources.code_analyzer '{val}': expected 'standard' or 'code'"
        )),
    }
}

#[derive(Debug, Clone)]
pub(crate) struct GroupDef {
    pub(crate) key: String,
    pub(crate) label: String,
}

#[derive(Debug, Clone)]
pub(crate) struct KbConfig {
    pub(crate) config_path: PathBuf,
    pub(crate) endpoint: LoopbackEndpoint,
    pub(crate) xerj_bin: Option<PathBuf>,
    pub(crate) global_excludes: Vec<String>,
    pub(crate) allow_passage_read: bool,
    pub(crate) max_read_lines: usize,
    pub(crate) default_scope: String,
    pub(crate) enable_cjk_enhance: bool,
    pub(crate) enable_fuzzy_fallback: bool,
    pub(crate) synonym_groups: Vec<Vec<String>>,
    pub(crate) pinyin_vocab: PinyinVocab,
    pub(crate) vocab_file: Option<PathBuf>,
    pub(crate) groups: Vec<GroupDef>,
    pub(crate) sources: Vec<SourceConfig>,
    compiled_global_excludes: Vec<CompiledGlob>,
    overlapping_peers: Vec<Vec<usize>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObservedFileStamp {
    mtime: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    ctime_secs: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    dev: u64,
    content_hash: Option<u128>,
}

type FileStamp = Option<ObservedFileStamp>;

fn fnv1a_128_update(mut hash: u128, bytes: &[u8]) -> u128 {
    for &b in bytes {
        hash ^= u128::from(b);
        hash = hash.wrapping_mul(FNV1A_128_PRIME);
    }
    hash
}

fn fnv1a_128(bytes: &[u8]) -> u128 {
    fnv1a_128_update(FNV1A_128_OFFSET, bytes)
}

fn hash_file_bounded(path: &Path, expected_len: u64) -> Option<u128> {
    if expected_len > MAX_STAMP_HASH_BYTES {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let mut buf = [0u8; 4096];
    let mut hash = FNV1A_128_OFFSET;
    let mut read_total: u64 = 0;
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        read_total = read_total.saturating_add(n as u64);
        if read_total > MAX_STAMP_HASH_BYTES {
            return None;
        }
        if let Some(chunk) = buf.get(..n) {
            hash = fnv1a_128_update(hash, chunk);
        }
    }
    Some(hash)
}

fn observe_file_stamp(path: &Path) -> FileStamp {
    let meta = fs::metadata(path).ok()?;
    let len = meta.len();
    let content_hash = if meta.is_file() {
        hash_file_bounded(path, len)
    } else {
        None
    };
    Some(ObservedFileStamp {
        mtime: meta.modified().ok(),
        len,
        #[cfg(unix)]
        ctime_secs: meta.ctime(),
        #[cfg(unix)]
        ctime_nsec: meta.ctime_nsec(),
        #[cfg(unix)]
        ino: meta.ino(),
        #[cfg(unix)]
        dev: meta.dev(),
        content_hash,
    })
}

fn is_stamp_settled(cur: &FileStamp, pending: Option<&FileStamp>, now: SystemTime) -> bool {
    if pending == Some(cur) {
        return true;
    }
    if let Some(obs) = cur {
        if let Some(mtime) = obs.mtime {
            if now
                .duration_since(mtime)
                .is_ok_and(|age| age >= RELOAD_SETTLE_WINDOW)
            {
                return true;
            }
        }
    }
    false
}

/// Returns true only when `new` preserves every existing source and non-security setting while
/// strictly tightening at least one security restriction (`allow_passage_read`, `max_read_lines`,
/// or exclusion rules). Such edits cannot weaken the active firewall even if applied before the
/// stability window elapses, whereas any partial/truncated or relaxing edit must settle first.
fn is_strict_security_tightening(old: &KbConfig, new: &KbConfig) -> bool {
    if old.endpoint != new.endpoint
        || old.xerj_bin != new.xerj_bin
        || old.default_scope != new.default_scope
        || old.enable_cjk_enhance != new.enable_cjk_enhance
        || old.enable_fuzzy_fallback != new.enable_fuzzy_fallback
        || old.synonym_groups != new.synonym_groups
        || old.vocab_file != new.vocab_file
        || old.groups.len() != new.groups.len()
        || old
            .groups
            .iter()
            .zip(new.groups.iter())
            .any(|(a, b)| a.key != b.key || a.label != b.label)
        || old.sources.len() != new.sources.len()
    {
        return false;
    }
    if new.allow_passage_read && !old.allow_passage_read {
        return false;
    }
    if new.max_read_lines > old.max_read_lines {
        return false;
    }
    if !old
        .global_excludes
        .iter()
        .all(|pat| new.global_excludes.contains(pat))
    {
        return false;
    }

    let mut tightened = (old.allow_passage_read && !new.allow_passage_read)
        || new.max_read_lines < old.max_read_lines
        || new
            .global_excludes
            .iter()
            .any(|pat| !old.global_excludes.contains(pat));

    for old_src in &old.sources {
        let Some(new_src) = new.sources.iter().find(|s| s.key == old_src.key) else {
            return false;
        };
        if old_src.name != new_src.name
            || old_src.path != new_src.path
            || old_src.prefix != new_src.prefix
            || old_src.group != new_src.group
            || old_src.default_included != new_src.default_included
            || old_src.sync_exclude != new_src.sync_exclude
            || old_src.plan != new_src.plan
            || old_src.code_analyzer != new_src.code_analyzer
            || old_src.max_file_mb != new_src.max_file_mb
            || old_src.sync_timeout_secs != new_src.sync_timeout_secs
        {
            return false;
        }
        if !old_src
            .exclude
            .iter()
            .all(|pat| new_src.exclude.contains(pat))
        {
            return false;
        }
        if new_src
            .exclude
            .iter()
            .any(|pat| !old_src.exclude.contains(pat))
        {
            tightened = true;
        }
    }

    tightened
}

fn read_and_parse_config_matching_stamp(
    path: &Path,
    expected_stamp: FileStamp,
) -> Result<Option<KbConfig>, String> {
    if expected_stamp.is_none() && path.exists() {
        return Ok(None);
    }
    let raw_text = fs::read_to_string(path).map_err(|e| {
        format!(
            "Cannot read config file '{}': {e}. Run `kbwall init` to generate a starter config.",
            path.display()
        )
    })?;
    if let Some(expected_hash) = expected_stamp.and_then(|s| s.content_hash) {
        if fnv1a_128(raw_text.as_bytes()) != expected_hash {
            return Ok(None);
        }
    }
    KbConfig::parse_toml(&raw_text, path).map(Some)
}

/// Metadata + content-hash gated fail-closed hot-reloader for long-lived MCP processes.
/// Checks `fs::metadata` (`mtime`, `len`, plus Unix `ctime_ns`, `ino`, `dev`) and a bounded
/// FNV-1a content hash on `config_path` and optional `vocab_file`; waits for stability
/// (two consecutive identical observations or `mtime` >= 200ms old, except for strictly
/// security-tightening edits) before atomically reloading, preserving the previous valid
/// firewall on any read/parse/validation error.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub(crate) struct ConfigWatcher {
    cfg: KbConfig,
    config_stamp: FileStamp,
    vocab_stamp: FileStamp,
    pending_config: Option<FileStamp>,
    pending_vocab: Option<FileStamp>,
    generation: u64,
}

#[allow(dead_code)]
impl ConfigWatcher {
    pub(crate) fn new(cfg: KbConfig) -> Self {
        let config_stamp = observe_file_stamp(&cfg.config_path);
        let vocab_stamp = cfg.vocab_file.as_deref().and_then(observe_file_stamp);
        Self {
            cfg,
            config_stamp,
            vocab_stamp,
            pending_config: None,
            pending_vocab: None,
            generation: 0,
        }
    }

    pub(crate) fn current(&self) -> &KbConfig {
        &self.cfg
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn get_or_reload(&mut self) -> &KbConfig {
        let cur_cfg_stamp = observe_file_stamp(&self.cfg.config_path);
        let cur_vocab_stamp = self.cfg.vocab_file.as_deref().and_then(observe_file_stamp);
        if cur_cfg_stamp == self.config_stamp && cur_vocab_stamp == self.vocab_stamp {
            self.pending_config = None;
            self.pending_vocab = None;
            return &self.cfg;
        }

        let cfg_changed = cur_cfg_stamp != self.config_stamp;
        let vocab_changed = cur_vocab_stamp != self.vocab_stamp;
        let now = SystemTime::now();
        let cfg_settled =
            !cfg_changed || is_stamp_settled(&cur_cfg_stamp, self.pending_config.as_ref(), now);
        let vocab_settled =
            !vocab_changed || is_stamp_settled(&cur_vocab_stamp, self.pending_vocab.as_ref(), now);

        if !cfg_settled || !vocab_settled {
            if cfg_changed && !cfg_settled && vocab_settled {
                if let Ok(Some(candidate)) =
                    read_and_parse_config_matching_stamp(&self.cfg.config_path, cur_cfg_stamp)
                {
                    if is_strict_security_tightening(&self.cfg, &candidate) {
                        self.config_stamp = cur_cfg_stamp;
                        self.vocab_stamp =
                            candidate.vocab_file.as_deref().and_then(observe_file_stamp);
                        self.pending_config = None;
                        self.pending_vocab = None;
                        self.cfg = candidate;
                        self.generation = self.generation.wrapping_add(1);
                        return &self.cfg;
                    }
                }
            }
            if cfg_changed {
                self.pending_config = Some(cur_cfg_stamp);
            }
            if vocab_changed {
                self.pending_vocab = Some(cur_vocab_stamp);
            }
            return &self.cfg;
        }

        self.pending_config = None;
        self.pending_vocab = None;

        match read_and_parse_config_matching_stamp(&self.cfg.config_path, cur_cfg_stamp) {
            Ok(Some(new_cfg)) => {
                self.config_stamp = cur_cfg_stamp;
                self.vocab_stamp = new_cfg.vocab_file.as_deref().and_then(observe_file_stamp);
                self.cfg = new_cfg;
                self.generation = self.generation.wrapping_add(1);
            }
            Ok(None) => {
                // Concurrent write raced between stamp observation and read; defer so the next
                // call observes the settled post-write state.
                self.pending_config = Some(observe_file_stamp(&self.cfg.config_path));
            }
            Err(e) => {
                // Record settled invalid stamps so a persistently broken edit only logs once
                // until the file is modified again, while keeping the previous valid firewall.
                self.config_stamp = cur_cfg_stamp;
                self.vocab_stamp = cur_vocab_stamp;
                eprintln!(
                    "kbwall hot-reload rejected invalid config (keeping previous valid firewall): {e}"
                );
            }
        }
        &self.cfg
    }
}

pub(crate) fn home_dir() -> PathBuf {
    if let Ok(h) = env::var("KBWALL_HOME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(h) = env::var("HOME") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(h) = env::var("USERPROFILE") {
        let trimmed = h.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    PathBuf::from(".")
}

/// Safely resolve `/Users/<USER>` on macOS only when `$USER` is a single safe username token.
#[cfg(target_os = "macos")]
pub(crate) fn safe_macos_user_home() -> Option<PathBuf> {
    let raw = env::var("USER").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return None;
    }
    Some(Path::new("/Users").join(trimmed))
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn safe_macos_user_home() -> Option<PathBuf> {
    None
}

pub(crate) fn default_config_path() -> PathBuf {
    if let Ok(p) = env::var("KBWALL_CONFIG") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return expand_tilde(trimmed);
        }
    }
    let candidate = home_dir().join(".config/kbwall/kb.toml");
    if candidate.is_file() {
        return candidate;
    }
    if let Some(mac_home) = safe_macos_user_home() {
        let mac_fallback = mac_home.join(".config/kbwall/kb.toml");
        if mac_fallback.is_file() {
            return mac_fallback;
        }
    }
    candidate
}

pub(crate) fn expand_tilde(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return home_dir();
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(trimmed)
}

fn validate_safe_identifier(value: &str, field: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("Config field '{field}' must not be empty"));
    }
    let starts_alnum = trimmed
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric());
    let all_safe = trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !starts_alnum || !all_safe || trimmed.contains("..") {
        return Err(format!(
            "Config field '{field}' has invalid identifier '{trimmed}' (must start with ASCII alphanumeric; allowed: a-z, A-Z, 0-9, '-', '_', '.')"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_cli_safe_arg(value: &str, field: &str) -> Result<String, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("Config field '{field}' must not be empty"));
    }
    if trimmed.starts_with('-') || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!(
            "Config field '{field}' rejected unsafe value '{trimmed}' (cannot start with '-' or contain control chars)"
        ));
    }
    Ok(trimmed.to_string())
}

#[derive(Debug, Deserialize)]
struct SynonymsFileDoc {
    #[serde(default)]
    groups: Vec<Vec<String>>,
}

fn load_extra_synonyms(path: &Path) -> Result<Vec<Vec<String>>, String> {
    let content = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read synonyms_file '{}': {e}", path.display()))?;
    let trimmed = content.trim();
    if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<Vec<String>>>(trimmed)
            .map_err(|e| format!("Invalid JSON synonyms_file '{}': {e}", path.display()))
    } else {
        let doc: SynonymsFileDoc = toml::from_str(trimmed)
            .map_err(|e| format!("Invalid TOML synonyms_file '{}': {e}", path.display()))?;
        Ok(doc.groups)
    }
}

fn load_vocab_terms(path: &Path) -> Vec<String> {
    let Ok(content) = fs::read_to_string(path) else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<String>>(&content).unwrap_or_default()
}

impl KbConfig {
    pub(crate) fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw_text = fs::read_to_string(path).map_err(|e| {
            format!(
                "Cannot read config file '{}': {e}. Run `kbwall init` to generate a starter config.",
                path.display()
            )
        })?;
        Self::parse_toml(&raw_text, path)
    }

    pub(crate) fn parse_toml(raw_text: &str, path: &Path) -> Result<Self, String> {
        let raw: RawConfig = toml::from_str(raw_text)
            .map_err(|e| format!("Invalid TOML in '{}': {e}", path.display()))?;

        let url_str = env::var("KBWALL_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or(raw.engine.url)
            .unwrap_or_else(|| "http://127.0.0.1:9200".to_string());
        let allow_non_loopback = raw.engine.allow_non_loopback.unwrap_or(false);
        let endpoint = LoopbackEndpoint::parse(&url_str, allow_non_loopback)?;

        let xerj_bin = env::var("XERJ_BIN")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or(raw.engine.xerj_bin.filter(|s| !s.trim().is_empty()))
            .map(|s| expand_tilde(&s));

        let mut seen_ex = HashSet::new();
        let mut global_excludes = Vec::new();
        for pat in BUILTIN_SECRET_EXCLUDES
            .iter()
            .chain(DEFAULT_NOISE_EXCLUDES.iter())
            .map(|s| (*s).to_string())
        {
            if seen_ex.insert(pat.clone()) {
                global_excludes.push(pat);
            }
        }
        for user_pat in raw.security.exclude {
            let clean = validate_cli_safe_arg(&user_pat, "security.exclude")?;
            if seen_ex.insert(clean.clone()) {
                global_excludes.push(clean);
            }
        }

        let default_scope = match raw.query.default_scope.as_deref().unwrap_or("docs").trim() {
            "docs" => "docs".to_string(),
            "code" => "code".to_string(),
            "all" => "all".to_string(),
            other => {
                return Err(format!(
                    "Invalid query.default_scope '{other}': expected 'docs', 'code', or 'all'"
                ))
            }
        };

        let mut synonym_groups = raw.query.synonyms;
        if let Some(syn_file) = raw
            .query
            .synonyms_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let syn_path = expand_tilde(syn_file);
            if syn_path.is_file() {
                synonym_groups.extend(load_extra_synonyms(&syn_path)?);
            }
        }

        let mut seen_keys = HashSet::new();
        let mut sources = Vec::with_capacity(raw.sources.len());
        for src in raw.sources {
            let key = validate_safe_identifier(&src.key, "sources.key")?;
            if !seen_keys.insert(key.clone()) {
                return Err(format!("Duplicate source key '{key}' in config"));
            }
            let prefix = validate_safe_identifier(&src.prefix, "sources.prefix")?;
            let group = validate_safe_identifier(&src.group, "sources.group")?;
            let mut src_excludes = Vec::with_capacity(src.exclude.len());
            let mut compiled_excludes = Vec::with_capacity(src.exclude.len());
            for ep in src.exclude {
                let clean = validate_cli_safe_arg(&ep, "sources.exclude")?;
                compiled_excludes.push(CompiledGlob::compile(&clean));
                src_excludes.push(clean);
            }
            let mut src_sync_excludes = Vec::with_capacity(src.sync_exclude.len());
            for ep in src.sync_exclude {
                src_sync_excludes.push(validate_cli_safe_arg(&ep, "sources.sync_exclude")?);
            }
            let plan = match src.plan.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) => Some(validate_cli_safe_arg(p, "sources.plan")?),
                None => None,
            };
            let code_analyzer = parse_code_analyzer(src.code_analyzer.as_deref())?;
            let expanded_path = expand_tilde(&src.path);
            let canonical_root = fs::canonicalize(&expanded_path).ok();
            let source_idx = sources.len();
            sources.push(SourceConfig {
                key,
                name: src.name.trim().to_string(),
                path: expanded_path,
                prefix,
                group,
                default_included: src.default_included,
                exclude: src_excludes,
                sync_exclude: src_sync_excludes,
                plan,
                code_analyzer,
                max_file_mb: src.max_file_mb,
                sync_timeout_secs: src.sync_timeout.unwrap_or(300).clamp(10, 3600),
                canonical_root,
                source_idx,
                compiled_excludes,
            });
        }

        let compiled_global_excludes: Vec<CompiledGlob> = global_excludes
            .iter()
            .map(|pat| CompiledGlob::compile(pat))
            .collect();
        let overlapping_peers = compute_overlapping_peers(&sources);

        let mut groups: Vec<GroupDef> = raw
            .groups
            .into_iter()
            .map(|g| GroupDef {
                key: g.key.trim().to_string(),
                label: g.label.trim().to_string(),
            })
            .collect();
        for src in &sources {
            if !groups.iter().any(|g| g.key == src.group) {
                groups.push(GroupDef {
                    key: src.group.clone(),
                    label: src.group.clone(),
                });
            }
        }

        let vocab_file = raw
            .query
            .vocab_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(expand_tilde);

        let mut vocab_terms: Vec<String> = raw.query.pinyin_seeds;
        for src in &sources {
            for span in extract_cjk_name_spans(&src.name) {
                vocab_terms.push(span);
            }
        }
        if let Some(ref vf) = vocab_file {
            vocab_terms.extend(load_vocab_terms(vf));
        }
        let pinyin_vocab = PinyinVocab::build(vocab_terms.iter().map(String::as_str));

        Ok(Self {
            config_path: path.to_path_buf(),
            endpoint,
            xerj_bin,
            global_excludes,
            allow_passage_read: raw.security.allow_passage_read.unwrap_or(true),
            max_read_lines: raw.security.max_read_lines.unwrap_or(80).clamp(5, 400),
            default_scope,
            enable_cjk_enhance: raw.query.enable_cjk_enhance.unwrap_or(true),
            enable_fuzzy_fallback: raw.query.enable_fuzzy_fallback.unwrap_or(true),
            synonym_groups,
            pinyin_vocab,
            vocab_file,
            groups,
            sources,
            compiled_global_excludes,
            overlapping_peers,
        })
    }

    pub(crate) fn group_label<'a>(&'a self, key: &'a str) -> &'a str {
        self.groups
            .iter()
            .find(|g| g.key == key)
            .map_or(key, |g| g.label.as_str())
    }

    pub(crate) fn match_index_owner(&self, index_name: &str) -> Option<&SourceConfig> {
        let mut best: Option<&SourceConfig> = None;
        let mut best_len: usize = 0;
        for src in &self.sources {
            if let Some(rest) = index_name.strip_prefix(&src.prefix) {
                if rest.starts_with('-') && src.prefix.len() >= best_len {
                    best = Some(src);
                    best_len = src.prefix.len();
                }
            }
        }
        best
    }

    /// Return the deduplicated union of `global_excludes`, `src.exclude`, `src.sync_exclude`,
    /// and automatic root-anchored `<child_rel>/**` carving patterns for every other configured
    /// child source whose path resides strictly inside `src.path`.
    ///
    /// Security & scoping invariant:
    /// - `xerj autoindex --exclude "<child_rel>/**"` is root-anchored (carving only
    ///   `<parent>/<child_rel>/` while preserving deeper same-name directories such as
    ///   `<parent>/nested/<child_rel>/...`).
    /// - `sync_exclude` and auto-carved child patterns apply ONLY to `kbwall sync` and NEVER
    ///   enter `src.exclude` / `compiled_excludes` / `is_hit_path_blocked` / `validate_read_path`
    ///   (whereas explicit user `exclude` rules intentionally keep any-depth `CompiledGlob`
    ///   semantics for fail-closed security filtering).
    #[allow(dead_code)]
    pub(crate) fn effective_sync_excludes(&self, src: &SourceConfig) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(
            self.global_excludes
                .len()
                .saturating_add(src.exclude.len())
                .saturating_add(src.sync_exclude.len()),
        );
        for pat in self
            .global_excludes
            .iter()
            .chain(src.exclude.iter())
            .chain(src.sync_exclude.iter())
        {
            if seen.insert(pat.clone()) {
                out.push(pat.clone());
            }
        }

        for child in &self.sources {
            if child.key == src.key {
                continue;
            }
            if let Some(rel_child) = relative_strict_child_path(src, child) {
                let carved = format!("{rel_child}/**");
                if validate_cli_safe_arg(&carved, "auto_carve_sync_exclude").is_ok()
                    && seen.insert(carved.clone())
                {
                    out.push(carved);
                }
            }
        }
        out
    }

    /// Check whether a search-hit relative path is excluded by built-in secret rules,
    /// global exclusions, or the owning (or any nested) source's exclusion rules.
    /// Also rejects absolute paths or `..` traversal components (P0-2 firewall guard).
    pub(crate) fn is_hit_path_blocked(&self, owner: Option<&SourceConfig>, rel_path: &str) -> bool {
        let trimmed = rel_path.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.starts_with('/') || trimmed.starts_with('\\') {
            return true;
        }
        let normalized_cow: std::borrow::Cow<'_, str> = if trimmed.contains('\\') {
            std::borrow::Cow::Owned(trimmed.replace('\\', "/"))
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        let normalized = normalized_cow.as_ref();
        let p = Path::new(normalized);
        if p.is_absolute()
            || p.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return true;
        }
        let file_name = normalized.rsplit('/').next().unwrap_or(normalized);

        // `self.compiled_global_excludes` already starts with deduplicated `BUILTIN_SECRET_EXCLUDES`.
        for pat in &self.compiled_global_excludes {
            if pat.matches(normalized, file_name) {
                return true;
            }
        }
        if let Some(src) = owner {
            for pat in &src.compiled_excludes {
                if pat.matches(normalized, file_name) {
                    return true;
                }
            }
            let resolved_idx = self
                .sources
                .get(src.source_idx)
                .filter(|s| s.key == src.key)
                .map(|_| src.source_idx)
                .or_else(|| self.sources.iter().position(|s| s.key == src.key));

            if let Some(peers) = resolved_idx.and_then(|idx| self.overlapping_peers.get(idx)) {
                if !peers.is_empty() {
                    let candidate_abs = src.path.join(p);
                    let candidate_canon = src.canonical_root.as_ref().map(|r| r.join(p));
                    for &peer_idx in peers {
                        let Some(other) = self.sources.get(peer_idx) else {
                            continue;
                        };
                        let other_rel =
                            candidate_abs.strip_prefix(&other.path).ok().or_else(|| {
                                match (candidate_canon.as_ref(), other.canonical_root.as_ref()) {
                                    (Some(cc), Some(oc)) => cc.strip_prefix(oc).ok(),
                                    _ => None,
                                }
                            });
                        if let Some(rel_in_other) = other_rel {
                            let other_rel_lossy = rel_in_other.to_string_lossy();
                            for pat in &other.compiled_excludes {
                                if pat.matches(&other_rel_lossy, file_name) {
                                    return true;
                                }
                            }
                        }
                    }
                }
            }
        }
        false
    }

    /// Detect misconfigurations where a parent source's `exclude` rule shadows an entire
    /// nested child source's root directory (causing silent 0-hit search results due to
    /// deny-wins overlapping-source enforcement).
    #[allow(dead_code)]
    pub(crate) fn shadowed_source_warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        for child in &self.sources {
            for parent in &self.sources {
                if parent.key == child.key || child.path == parent.path {
                    continue;
                }
                let Some(rel_child) = relative_strict_child_path(parent, child) else {
                    continue;
                };
                let probe_rel = format!("{rel_child}/__kbwall_probe__.md");
                for pat in &parent.compiled_excludes {
                    if pat.matches(&probe_rel, "__kbwall_probe__.md") {
                        warnings.push(format!(
                            "source '{}' ({}) is shadowed by parent source '{}' exclude '{}' — hits in '{}' will be dropped by deny-wins firewall; move partitioning rules from `exclude` to `sync_exclude` (or omit them, as `kbwall sync` auto-carves nested child sources)",
                            child.key,
                            child.path.display(),
                            parent.key,
                            pat.raw(),
                            child.key,
                        ));
                        break;
                    }
                }
            }
        }
        warnings
    }

    /// Resolve a requested file path for read-only passage inspection (`kb_read`).
    /// Enforces:
    /// 1. `allow_passage_read` is enabled;
    /// 2. canonical path resides strictly inside at least one configured source root;
    /// 3. ALL matching (parent and nested child) source exclusion rules + built-in/global
    ///    secret exclusions allow the file (defeating nested-source exclusion bypass).
    pub(crate) fn validate_read_path(
        &self,
        requested: &Path,
    ) -> Result<(PathBuf, &SourceConfig), String> {
        if !self.allow_passage_read {
            return Err(
                "Passage reading (kb_read) is disabled by security.allow_passage_read = false"
                    .to_string(),
            );
        }
        let canonical = fs::canonicalize(requested)
            .map_err(|e| format!("Cannot resolve file '{}': {e}", requested.display()))?;

        let mut matching_sources: Vec<(&SourceConfig, PathBuf, usize)> = Vec::new();
        for src in &self.sources {
            // Re-canonicalize each configured source root live on every read check so symlink
            // retargeting or root removal takes effect immediately; cached `canonical_root` is
            // reserved for fast search-hit path comparison in `is_hit_path_blocked`.
            let Ok(root_canon) = fs::canonicalize(&src.path) else {
                continue;
            };
            if let Ok(rel) = canonical.strip_prefix(&root_canon) {
                matching_sources.push((src, rel.to_path_buf(), root_canon.as_os_str().len()));
            }
        }
        if matching_sources.is_empty() {
            return Err(format!(
                "Access denied: '{}' is outside all configured kb.toml source directories",
                requested.display()
            ));
        }

        let file_name = canonical
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();

        // Check deduplicated global/built-in AND every matching source's exclusions (union = deny-wins).
        // `sync_exclude` and auto-carved child roots are intentionally excluded here so nested child
        // sources remain readable while security exclusions stay fail-closed.
        for (src, rel_path, _) in &matching_sources {
            let rel_str = rel_path.to_string_lossy().replace('\\', "/");
            for pat in &self.compiled_global_excludes {
                if pat.matches(&rel_str, &file_name) {
                    return Err(format!(
                        "Access denied: '{rel_str}' matches security exclusion pattern '{}'",
                        pat.raw()
                    ));
                }
            }
            for pat in &src.compiled_excludes {
                if pat.matches(&rel_str, &file_name) {
                    return Err(format!(
                        "Access denied: '{rel_str}' matches security exclusion pattern '{}'",
                        pat.raw()
                    ));
                }
            }
        }

        // Pick the most-specific (longest canonical root) source for display attribution.
        matching_sources.sort_by_key(|&(_, _, root_len)| std::cmp::Reverse(root_len));
        let owner = matching_sources
            .first()
            .map(|(s, _, _)| *s)
            .ok_or_else(|| "No matching source".to_string())?;
        Ok((canonical, owner))
    }

    pub(crate) fn read_passage(
        &self,
        requested: &Path,
        start_line: usize,
        end_line: Option<usize>,
    ) -> Result<String, String> {
        let (canonical, src) = self.validate_read_path(requested)?;
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            // O_NOFOLLOW defeats TOCTOU symlink swap; O_NONBLOCK prevents blocking on FIFOs.
            // Using standard POSIX numeric constants keeps `#![forbid(unsafe_code)]` with zero libc dep.
            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd"
            ))]
            const FLAGS: i32 = 0x0100 | 0x0004; // O_NOFOLLOW | O_NONBLOCK on BSD/macOS
            #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
            const FLAGS: i32 = 0o400_000 | 0o004_000; // O_NOFOLLOW | O_NONBLOCK on Linux x86/x86_64
            #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
            const FLAGS: i32 = 0o100_000 | 0o004_000; // O_NOFOLLOW | O_NONBLOCK on Linux arm/aarch64
            #[cfg(not(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
                all(
                    target_os = "linux",
                    any(
                        target_arch = "x86_64",
                        target_arch = "x86",
                        target_arch = "aarch64",
                        target_arch = "arm"
                    )
                )
            )))]
            const FLAGS: i32 = 0;
            if FLAGS != 0 {
                opts.custom_flags(FLAGS);
            }
        }
        let file = opts
            .open(&canonical)
            .map_err(|e| format!("Failed to open '{}': {e}", canonical.display()))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("Failed to stat '{}': {e}", canonical.display()))?;
        if !meta.is_file() {
            return Err(format!(
                "Requested path '{}' is not a regular file",
                canonical.display()
            ));
        }
        if meta.len() > MAX_READ_FILE_BYTES {
            return Err("Refused to read file larger than 20 MiB".to_string());
        }

        let req_start = start_line.max(1);
        let req_max_end = req_start.saturating_add(self.max_read_lines.saturating_sub(1));
        let req_end = end_line
            .unwrap_or(req_start.saturating_add(39))
            .max(req_start)
            .min(req_max_end);

        let mut reader = BufReader::with_capacity(STREAM_READ_BUF_BYTES, file);
        let streamed = stream_scan_passage(&mut reader, &canonical, req_start, req_end)?;
        if streamed.total_lines == 0 {
            return Ok(format!(
                "File: {} [{}] (empty file)\n",
                canonical.display(),
                src.name
            ));
        }

        let total_lines = streamed.total_lines;
        let start = req_start.min(total_lines);
        let max_end = start.saturating_add(self.max_read_lines.saturating_sub(1));
        let end = end_line
            .unwrap_or(start.saturating_add(39))
            .max(start)
            .min(max_end)
            .min(total_lines);

        let selected = if req_start <= total_lines {
            streamed.selected
        } else {
            // Requested `start_line` exceeded `total_lines`; seek back once to read just the
            // clamped final line (`start == end == total_lines`).
            vec![read_single_line_at(
                &mut reader,
                &canonical,
                streamed.final_line_offset,
            )?]
        };

        let mut out = format!(
            "File: {} [{}] (lines {}-{} of {})\n```\n",
            canonical.display(),
            src.name,
            start,
            end,
            total_lines
        );
        let mut truncated_bytes = false;
        let count = end.saturating_sub(start).saturating_add(1);
        for (offset, entry) in selected.into_iter().take(count).enumerate() {
            let Some(line_bytes) = entry else {
                truncated_bytes = true;
                break;
            };
            let line = String::from_utf8_lossy(&line_bytes);
            let formatted = format!("{:>5} | {line}\n", start + offset);
            if out.len().saturating_add(formatted.len()) > MAX_PASSAGE_OUTPUT_BYTES {
                truncated_bytes = true;
                break;
            }
            if write!(out, "{formatted}").is_err() {
                break;
            }
        }
        if truncated_bytes {
            out.push_str("... [truncated at 128 KiB output safety cap]\n");
        }
        out.push_str("```\n");
        Ok(out)
    }
}

struct StreamedPassage {
    total_lines: usize,
    final_line_offset: u64,
    /// `Some(bytes)` for lines fitting within output cap; `None` if the line/batch overflowed
    /// `MAX_PASSAGE_OUTPUT_BYTES` (guaranteeing O(128 KiB) bounded heap usage even on 19 MiB lines).
    selected: Vec<Option<Vec<u8>>>,
}

fn stream_scan_passage<R: BufRead>(
    reader: &mut R,
    canonical: &Path,
    req_start: usize,
    req_end: usize,
) -> Result<StreamedPassage, String> {
    let mut total_bytes: u64 = 0;
    let mut cur_line_no: usize = 1;
    let mut cur_line_start_offset: u64 = 0;
    let mut last_completed_line_start_offset: u64 = 0;

    let mut selected: Vec<Option<Vec<u8>>> = Vec::new();
    let mut retained_bytes: usize = 0;
    let mut budget_exhausted = false;
    let mut cur_line_buf: Vec<u8> = Vec::new();
    let mut cur_line_overflowed = false;

    loop {
        let chunk_len = {
            let buf = reader
                .fill_buf()
                .map_err(|e| format!("Failed to read '{}': {e}", canonical.display()))?;
            if buf.is_empty() {
                break;
            }

            let prev_total = total_bytes;
            total_bytes = total_bytes.saturating_add(buf.len() as u64);
            if total_bytes > MAX_READ_FILE_BYTES {
                return Err("Refused to read file larger than 20 MiB".to_string());
            }
            if prev_total < BINARY_SNIFF_BYTES {
                let sniff_len = ((BINARY_SNIFF_BYTES - prev_total) as usize).min(buf.len());
                if buf.get(..sniff_len).is_some_and(|s| s.contains(&0)) {
                    return Err(format!(
                        "Refused to read binary file '{}' via text passage reader",
                        canonical.display()
                    ));
                }
            }

            let mut seg_start = 0usize;
            while let Some(rel_nl) = buf
                .get(seg_start..)
                .and_then(|s| s.iter().position(|&b| b == b'\n'))
            {
                let nl_idx = seg_start + rel_nl;
                if (req_start..=req_end).contains(&cur_line_no) {
                    if budget_exhausted || cur_line_overflowed {
                        selected.push(None);
                    } else if let Some(part) = buf.get(seg_start..nl_idx) {
                        if cur_line_buf.len().saturating_add(part.len())
                            <= MAX_PASSAGE_OUTPUT_BYTES + 2
                        {
                            cur_line_buf.extend_from_slice(part);
                            if cur_line_buf.last() == Some(&b'\r') {
                                cur_line_buf.pop();
                            }
                            retained_bytes = retained_bytes.saturating_add(cur_line_buf.len());
                            if retained_bytes > MAX_PASSAGE_OUTPUT_BYTES {
                                budget_exhausted = true;
                            }
                            selected.push(Some(std::mem::take(&mut cur_line_buf)));
                        } else {
                            cur_line_buf.clear();
                            budget_exhausted = true;
                            selected.push(None);
                        }
                    }
                    cur_line_overflowed = false;
                }

                last_completed_line_start_offset = cur_line_start_offset;
                cur_line_no = cur_line_no.saturating_add(1);
                cur_line_start_offset = prev_total + (nl_idx as u64) + 1;
                seg_start = nl_idx + 1;
            }

            if seg_start < buf.len() && (req_start..=req_end).contains(&cur_line_no) {
                if budget_exhausted {
                    cur_line_overflowed = true;
                } else if !cur_line_overflowed {
                    if let Some(rem) = buf.get(seg_start..) {
                        if cur_line_buf.len().saturating_add(rem.len())
                            <= MAX_PASSAGE_OUTPUT_BYTES + 2
                        {
                            cur_line_buf.extend_from_slice(rem);
                        } else {
                            cur_line_buf.clear();
                            cur_line_overflowed = true;
                            budget_exhausted = true;
                        }
                    }
                }
            }

            buf.len()
        };
        reader.consume(chunk_len);
    }

    if total_bytes == 0 {
        return Ok(StreamedPassage {
            total_lines: 0,
            final_line_offset: 0,
            selected,
        });
    }

    let (total_lines, final_line_offset) = if cur_line_start_offset < total_bytes {
        // File did not end with `\n`: finalize the trailing unterminated line (preserving any
        // trailing `\r` when not followed by `\n`, matching `str::lines()`).
        if (req_start..=req_end).contains(&cur_line_no) {
            if budget_exhausted || cur_line_overflowed {
                selected.push(None);
            } else {
                selected.push(Some(cur_line_buf));
            }
        }
        (cur_line_no, cur_line_start_offset)
    } else {
        (
            cur_line_no.saturating_sub(1),
            last_completed_line_start_offset,
        )
    };

    Ok(StreamedPassage {
        total_lines,
        final_line_offset,
        selected,
    })
}

fn read_single_line_at<R: BufRead + Seek>(
    reader: &mut R,
    canonical: &Path,
    offset: u64,
) -> Result<Option<Vec<u8>>, String> {
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(|e| format!("Failed to seek '{}': {e}", canonical.display()))?;
    let mut line_buf = Vec::new();
    loop {
        let (consume_len, hit_nl) = {
            let buf = reader
                .fill_buf()
                .map_err(|e| format!("Failed to read '{}': {e}", canonical.display()))?;
            if buf.is_empty() {
                break;
            }
            if let Some(nl_idx) = buf.iter().position(|&b| b == b'\n') {
                if let Some(part) = buf.get(..nl_idx) {
                    if line_buf.len().saturating_add(part.len()) > MAX_PASSAGE_OUTPUT_BYTES + 2 {
                        return Ok(None);
                    }
                    line_buf.extend_from_slice(part);
                }
                (nl_idx + 1, true)
            } else {
                if line_buf.len().saturating_add(buf.len()) > MAX_PASSAGE_OUTPUT_BYTES + 2 {
                    return Ok(None);
                }
                line_buf.extend_from_slice(buf);
                (buf.len(), false)
            }
        };
        reader.consume(consume_len);
        if hit_nl {
            if line_buf.last() == Some(&b'\r') {
                line_buf.pop();
            }
            break;
        }
    }
    Ok(Some(line_buf))
}

fn relative_strict_child_path(parent: &SourceConfig, child: &SourceConfig) -> Option<String> {
    let rel = child
        .path
        .strip_prefix(&parent.path)
        .ok()
        .filter(|r| !r.as_os_str().is_empty())
        .or_else(|| match (&parent.canonical_root, &child.canonical_root) {
            (Some(pc), Some(cc)) => cc
                .strip_prefix(pc)
                .ok()
                .filter(|r| !r.as_os_str().is_empty()),
            _ => None,
        })?;
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let seg = os.to_string_lossy();
                if seg.is_empty() {
                    return None;
                }
                segments.push(seg.into_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

fn paths_overlap(a: &SourceConfig, b: &SourceConfig) -> bool {
    if a.path.starts_with(&b.path) || b.path.starts_with(&a.path) {
        return true;
    }
    match (&a.canonical_root, &b.canonical_root) {
        (Some(ca), Some(cb)) => ca.starts_with(cb) || cb.starts_with(ca),
        _ => false,
    }
}

fn compute_overlapping_peers(sources: &[SourceConfig]) -> Vec<Vec<usize>> {
    let mut peers = vec![Vec::new(); sources.len()];
    for (i, src) in sources.iter().enumerate() {
        let mut list = Vec::new();
        for (j, other) in sources.iter().enumerate() {
            if i == j || other.compiled_excludes.is_empty() {
                continue;
            }
            if paths_overlap(src, other) {
                list.push(j);
            }
        }
        if let Some(slot) = peers.get_mut(i) {
            *slot = list;
        }
    }
    peers
}

fn extract_cjk_name_spans(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in name.chars() {
        if crate::cjk::is_cjk_ideograph(ch) {
            cur.push(ch);
        } else {
            let len = cur.chars().count();
            if (2..=6).contains(&len) {
                out.push(cur.clone());
            }
            cur.clear();
        }
    }
    let len = cur.chars().count();
    if (2..=6).contains(&len) {
        out.push(cur);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CompiledSeg {
    DoubleStar,
    Pattern(String),
}

#[derive(Debug, Clone)]
enum GlobMatcher {
    Empty,
    SingleSegment(String),
    MultiSegment {
        segments: Vec<CompiledSeg>,
        double_star_mask: u128,
    },
}

/// Pre-compiled, zero-allocation segment-aware Unicode case-insensitive glob matcher.
#[derive(Debug, Clone)]
pub(crate) struct CompiledGlob {
    raw: String,
    matcher: GlobMatcher,
}

impl CompiledGlob {
    pub(crate) fn compile(pattern: &str) -> Self {
        let mut pat = pattern.trim().replace('\\', "/").to_lowercase();
        while let Some(stripped) = pat.strip_prefix("./") {
            pat = stripped.to_string();
        }
        pat = pat.trim_start_matches('/').to_string();
        if pat.is_empty() {
            return Self {
                raw: pattern.to_string(),
                matcher: GlobMatcher::Empty,
            };
        }
        if pat.ends_with('/') {
            pat.push_str("**");
        }

        if !pat.contains('/') {
            return Self {
                raw: pattern.to_string(),
                matcher: GlobMatcher::SingleSegment(pat),
            };
        }

        let mut parts: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
        // Directory globs ending in `/**` (like `dir/**` or `*private*/**`) also match nested
        // occurrences anywhere in the tree (`**/dir/**`). Prepending `**` once at compile time
        // unifies both passes into a single `u128` bitmask transition.
        if parts.last() == Some(&"**") && parts.first() != Some(&"**") {
            parts.insert(0, "**");
        }

        let mut segments: Vec<CompiledSeg> = Vec::with_capacity(parts.len());
        for part in parts {
            if part == "**" {
                if segments.last() != Some(&CompiledSeg::DoubleStar) {
                    segments.push(CompiledSeg::DoubleStar);
                }
            } else {
                segments.push(CompiledSeg::Pattern(part.to_string()));
            }
        }

        let mut double_star_mask: u128 = 0;
        if segments.len() < 128 {
            for (idx, seg) in segments.iter().enumerate() {
                if *seg == CompiledSeg::DoubleStar {
                    double_star_mask |= 1u128 << (idx + 1);
                }
            }
        }

        Self {
            raw: pattern.to_string(),
            matcher: GlobMatcher::MultiSegment {
                segments,
                double_star_mask,
            },
        }
    }

    pub(crate) fn raw(&self) -> &str {
        &self.raw
    }

    /// Match against `(rel_path, file_name)` with zero heap allocations on the hot path.
    pub(crate) fn matches(&self, rel_path: &str, file_name: &str) -> bool {
        match &self.matcher {
            GlobMatcher::Empty => false,
            GlobMatcher::SingleSegment(pat_lower) => {
                match_single_segment_glob(pat_lower, rel_path, file_name)
            }
            GlobMatcher::MultiSegment {
                segments,
                double_star_mask,
            } => match_multi_segment_glob(segments, *double_star_mask, rel_path),
        }
    }
}

/// Segment-aware Unicode case-insensitive glob matcher supporting `*`, `?`,
/// trailing `/` directories, leading `./`/`/`, and arbitrary `**` (0..N segments).
pub(crate) fn path_matches_glob(rel_path: &str, file_name: &str, pattern: &str) -> bool {
    // Fast zero-allocation path for already-lowercased single-segment patterns (such as
    // `BUILTIN_SECRET_EXCLUDES`).
    let trimmed = pattern.trim();
    if !trimmed.is_empty()
        && trimmed
            .bytes()
            .all(|b| !b.is_ascii_uppercase() && b != b'/' && b != b'\\')
        && trimmed.is_ascii()
    {
        return match_single_segment_glob(trimmed, rel_path, file_name);
    }
    CompiledGlob::compile(pattern).matches(rel_path, file_name)
}

fn strip_rel_path_prefixes(rel_path: &str) -> &str {
    let mut s = rel_path.trim();
    while let Some(rest) = s.strip_prefix("./").or_else(|| s.strip_prefix(".\\")) {
        s = rest;
    }
    s.trim_start_matches(['/', '\\'])
}

fn match_single_segment_glob(pat_lower: &str, rel_path: &str, file_name: &str) -> bool {
    if simple_glob_match_ci(pat_lower, file_name.trim()) {
        return true;
    }
    let rel = strip_rel_path_prefixes(rel_path);
    rel.split(['/', '\\'])
        .any(|seg| simple_glob_match_ci(pat_lower, seg))
}

fn propagate_double_stars(mut state: u128, segments: &[CompiledSeg]) -> u128 {
    for (idx, seg) in segments.iter().enumerate() {
        if *seg == CompiledSeg::DoubleStar && (state & (1u128 << idx)) != 0 {
            state |= 1u128 << (idx + 1);
        }
    }
    state
}

fn match_multi_segment_glob(
    segments: &[CompiledSeg],
    double_star_mask: u128,
    rel_path: &str,
) -> bool {
    let m = segments.len();
    let rel = strip_rel_path_prefixes(rel_path);
    if m >= 128 {
        return match_multi_segment_fallback(segments, rel);
    }

    let mut state: u128 = propagate_double_stars(1u128, segments);
    for t_seg in rel.split(['/', '\\']).filter(|s| !s.is_empty()) {
        let mut next: u128 = state & double_star_mask;
        for (idx, seg) in segments.iter().enumerate() {
            if let CompiledSeg::Pattern(p_seg) = seg {
                if (state & (1u128 << idx)) != 0 && simple_glob_match_ci(p_seg, t_seg) {
                    next |= 1u128 << (idx + 1);
                }
            }
        }
        if double_star_mask != 0 {
            next = propagate_double_stars(next, segments);
        }
        state = next;
        if state == 0 {
            return false;
        }
    }
    (state & (1u128 << m)) != 0
}

fn match_multi_segment_fallback(segments: &[CompiledSeg], rel: &str) -> bool {
    let m = segments.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    if let Some(c0) = prev.first_mut() {
        *c0 = true;
    }
    for i in 1..=m {
        if segments.get(i - 1) == Some(&CompiledSeg::DoubleStar) {
            let p = prev.get(i - 1).copied().unwrap_or(false);
            if let Some(cell) = prev.get_mut(i) {
                *cell = p;
            }
        }
    }
    for t_seg in rel.split(['/', '\\']).filter(|s| !s.is_empty()) {
        curr.fill(false);
        for i in 1..=m {
            let matched = match segments.get(i - 1) {
                Some(CompiledSeg::DoubleStar) => {
                    curr.get(i - 1).copied().unwrap_or(false)
                        || prev.get(i).copied().unwrap_or(false)
                }
                Some(CompiledSeg::Pattern(p_seg)) => {
                    prev.get(i - 1).copied().unwrap_or(false) && simple_glob_match_ci(p_seg, t_seg)
                }
                None => false,
            };
            if let Some(cell) = curr.get_mut(i) {
                *cell = matched;
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev.get(m).copied().unwrap_or(false)
}

fn simple_glob_match_ci(pat_lower: &str, text: &str) -> bool {
    if pat_lower.is_ascii() && text.is_ascii() {
        return simple_glob_match_ascii_ci(pat_lower.as_bytes(), text.as_bytes());
    }
    simple_glob_match_unicode_ci(pat_lower, text)
}

fn simple_glob_match_ascii_ci(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < t.len() {
        let tb = t.get(ti).copied().unwrap_or(0).to_ascii_lowercase();
        let pb = p.get(pi).copied();
        if pb == Some(b'?') || pb == Some(tb) {
            pi += 1;
            ti += 1;
        } else if pb == Some(b'*') {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while p.get(pi) == Some(&b'*') {
        pi += 1;
    }
    pi == p.len()
}

fn simple_glob_match_unicode_ci(pat_lower: &str, text: &str) -> bool {
    // Full-string lowercasing preserves context-sensitive Unicode mappings (e.g. Greek word-final
    // Σ -> ς vs non-final Σ -> σ), keeping `CompiledGlob` 100% equivalent to full-string
    // `to_lowercase()` matching while pure-ASCII inputs stay on the zero-allocation fast path.
    let text_lower = text.to_lowercase();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star: Option<(usize, usize)> = None;

    while let Some(tch) = text_lower.get(ti..).and_then(|s| s.chars().next()) {
        let pch = pat_lower.get(pi..).and_then(|s| s.chars().next());
        if let Some(p) = pch {
            if p == '?' || p == tch {
                pi += p.len_utf8();
                ti += tch.len_utf8();
                continue;
            }
            if p == '*' {
                let after_star = pi + p.len_utf8();
                star = Some((after_star, ti));
                pi = after_star;
                continue;
            }
        }
        if let Some((after_star, star_ti)) = star {
            let Some(star_ch) = text_lower.get(star_ti..).and_then(|s| s.chars().next()) else {
                return false;
            };
            let next_star_ti = star_ti + star_ch.len_utf8();
            star = Some((after_star, next_star_ti));
            pi = after_star;
            ti = next_star_ti;
        } else {
            return false;
        }
    }

    while let Some(p) = pat_lower.get(pi..).and_then(|s| s.chars().next()) {
        if p == '*' {
            pi += p.len_utf8();
        } else {
            break;
        }
    }
    pi == pat_lower.len()
}

pub(crate) fn starter_config_template() -> &'static str {
    r#"# kbwall configuration — Air-gapped Read-Only MCP Firewall for XERJ / Elasticsearch
# Docs: https://github.com/wasabihu/kbwall

[engine]
# Loopback-only by default (127.0.0.1 / localhost / [::1]).
# HTTPS and remote hosts are blocked unless allow_non_loopback = true.
url = "http://127.0.0.1:9200"
# Optional explicit path to local `xerj` binary (auto-detected if empty)
xerj_bin = ""

[security]
# Built-in secret exclusions (.env, *.env, *.key, *.pem, *secret*, *credential*, *token*.json, *.sqlite*)
# are ALWAYS enforced and cannot be weakened. Add any extra exclusions below:
exclude = [
  "archive/**",
  "private/**"
]
allow_passage_read = true
max_read_lines = 80

[query]
default_scope = "docs"          # docs | code | all
enable_cjk_enhance = true       # Auto-activates only on CJK/mixed queries (zero overhead for pure Latin/other scripts)
enable_fuzzy_fallback = true    # Auto-retries with fuzziness=AUTO on 0-hit queries
# Optional external synonyms file (TOML with `groups = [["termA", "termB"]]` or JSON list)
synonyms_file = ""
# Optional local vocabulary JSON for CJK homophone snapping (auto-updated by `kbwall sync`)
vocab_file = "~/.config/kbwall/vocab.json"

[[groups]]
key = "notes"
label = "Notes & Docs"

[[groups]]
key = "research"
label = "Research & PDFs"

[[groups]]
key = "code"
label = "Codebases"

[[sources]]
key = "my_notes"
name = "Personal Notes"
path = "~/Documents/notes"
prefix = "kb-notes"
group = "notes"
default_included = true
exclude = ["drafts/private/**"]
# Optional per-source analyzer override for `kbwall sync`:
# code_analyzer = "code"      # default: auto-enabled for group = "code" (or code plans), standard for doc sources
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_nested_sources_and_blocks_secrets_and_flag_injection() {
        let tmp = env::temp_dir().join(format!("kbwall_cfg_test_{}", std::process::id()));
        let parent_dir = tmp.join("docs");
        let child_dir = parent_dir.join("work");
        let payroll_dir = child_dir.join("payroll");
        let outside = tmp.join("outside");
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&payroll_dir).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let good_doc = child_dir.join("guide.md");
        fs::write(&good_doc, "# Hello\nLine 2\nLine 3\n").unwrap();
        let payroll_doc = payroll_dir.join("salaries.md");
        fs::write(&payroll_doc, "confidential").unwrap();
        let prod_env = parent_dir.join("prod.env");
        fs::write(&prod_env, "API_KEY=topsecret").unwrap();
        let outside_doc = outside.join("leak.txt");
        fs::write(&outside_doc, "outside secret").unwrap();

        let toml_cfg = format!(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "parent"
name = "Parent Docs"
path = "{}"
prefix = "kb-parent"
group = "notes"

[[sources]]
key = "work"
name = "Work Docs"
path = "{}"
prefix = "kb-work"
group = "notes"
exclude = ["payroll/**"]
"#,
            parent_dir.display().to_string().replace('\\', "\\\\"),
            child_dir.display().to_string().replace('\\', "\\\\")
        );
        let cfg = KbConfig::parse_toml(&toml_cfg, Path::new("test.toml")).unwrap();

        let passage = cfg.read_passage(&good_doc, 1, Some(3)).unwrap();
        assert!(passage.contains("# Hello"));
        assert!(passage.contains("Line 3"));

        // Nested child exclusion MUST still block even when parent source appears first!
        let err_nested = cfg.validate_read_path(&payroll_doc).unwrap_err();
        assert!(err_nested.contains("payroll/**"));

        // `*.env` built-in secret exclusion must block `prod.env`!
        let err_env = cfg.validate_read_path(&prod_env).unwrap_err();
        assert!(err_env.contains("exclusion pattern"));

        // Search hit firewall must also block `prod.env`, `payroll/salaries.md`, and `../escape`!
        let parent_src = cfg.sources.first();
        assert!(cfg.is_hit_path_blocked(parent_src, "prod.env"));
        assert!(cfg.is_hit_path_blocked(parent_src, "work/payroll/salaries.md"));
        assert!(cfg.is_hit_path_blocked(parent_src, "/etc/passwd"));
        assert!(cfg.is_hit_path_blocked(parent_src, "../outside/leak.txt"));
        assert!(!cfg.is_hit_path_blocked(parent_src, "work/guide.md"));

        let err_out = cfg.validate_read_path(&outside_doc).unwrap_err();
        assert!(err_out.contains("outside all configured"));

        // Leading `-` in prefix or exclude must be rejected (flag injection guard).
        let bad_prefix = toml_cfg.replace("kb-work", "--evil");
        assert!(KbConfig::parse_toml(&bad_prefix, Path::new("bad.toml")).is_err());

        let bad_excl = toml_cfg.replace("payroll/**", "--delete-all");
        assert!(KbConfig::parse_toml(&bad_excl, Path::new("bad2.toml")).is_err());

        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn segment_glob_handles_arbitrary_double_star_wildcards_and_trailing_slashes() {
        assert!(path_matches_glob(".env.local", ".env.local", ".env.*"));
        assert!(path_matches_glob("prod.env", "prod.env", "*.env"));
        assert!(path_matches_glob(
            "sub/my_secret_key.txt",
            "my_secret_key.txt",
            "*secret*"
        ));
        assert!(path_matches_glob(
            "my-private-dir/a.md",
            "a.md",
            "*private*/**"
        ));
        assert!(path_matches_glob(
            "docs/secret.md",
            "secret.md",
            "docs/**/secret.md"
        ));
        assert!(path_matches_glob(
            "docs/a/b/secret.md",
            "secret.md",
            "docs/**/secret.md"
        ));
        assert!(path_matches_glob("private/notes/a.md", "a.md", "private/"));
        assert!(path_matches_glob(
            "private/notes/a.md",
            "a.md",
            "./private/**"
        ));
        assert!(path_matches_glob(
            "法库/机密_SECRET_档案/a.md",
            "a.md",
            "法库/*secret*/*"
        ));
        assert!(!path_matches_glob("docs/guide.md", "guide.md", "*.key"));
    }

    #[test]
    fn negative_control_symlink_escape_immutable_secrets_and_read_toggle() {
        let tmp = env::temp_dir().join(format!("kbwall_neg_ctrl_{}_{}", std::process::id(), "sec"));
        let root = tmp.join("allowed");
        let outside = tmp.join("outside");
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let normal_file = root.join("readme.md");
        fs::write(&normal_file, "safe content\n").unwrap();
        let outside_secret = outside.join("vault.txt");
        fs::write(&outside_secret, "top secret outside root\n").unwrap();

        // Create built-in secret files inside the allowed root.
        let built_in_targets = [
            ".env",
            "server.key",
            "cert.pem",
            "id_ed25519",
            "my_secret_notes.txt",
            "state.sqlite",
        ];
        for name in built_in_targets {
            fs::write(root.join(name), "SECRET=1\n").unwrap();
        }

        let make_cfg = |allow_read: bool| {
            let toml_cfg = format!(
                r#"
[engine]
url = "http://127.0.0.1:9200"

[security]
exclude = []
allow_passage_read = {allow_read}

[[sources]]
key = "allowed"
name = "Allowed"
path = "{}"
prefix = "kb-allowed"
group = "notes"
"#,
                root.display().to_string().replace('\\', "\\\\")
            );
            KbConfig::parse_toml(&toml_cfg, Path::new("ctrl.toml")).unwrap()
        };

        // Control pair 1: `allow_passage_read` toggles reading of normal files.
        let cfg_on = make_cfg(true);
        let cfg_off = make_cfg(false);
        assert!(cfg_on.read_passage(&normal_file, 1, Some(5)).is_ok());
        let err_off = cfg_off.read_passage(&normal_file, 1, Some(5)).unwrap_err();
        assert!(err_off.contains("allow_passage_read = false"));

        // Control pair 2: built-in secret excludes CANNOT be weakened by `security.exclude = []`.
        let src_ref = cfg_on.sources.first();
        for name in built_in_targets {
            let p = root.join(name);
            assert!(
                cfg_on.validate_read_path(&p).is_err(),
                "built-in secret file {name} must stay blocked even with empty user exclude"
            );
            assert!(
                cfg_on.is_hit_path_blocked(src_ref, name),
                "search-hit firewall must also block built-in secret {name}"
            );
        }
        assert!(!cfg_on.is_hit_path_blocked(src_ref, "readme.md"));

        // Control pair 3 (Unix): symlink pointing outside root is blocked, while normal file passes.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let escape_link = root.join("innocent.md");
            symlink(&outside_secret, &escape_link).unwrap();
            let err_link = cfg_on.validate_read_path(&escape_link).unwrap_err();
            assert!(
                err_link.contains("outside all configured"),
                "symlink escaping source root must be blocked, got: {err_link}"
            );
            assert!(
                cfg_on.read_passage(&escape_link, 1, Some(5)).is_err(),
                "read_passage must fail closed on escaping symlink"
            );
        }

        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn parses_code_analyzer_policy_and_rejects_invalid_values_fail_closed() {
        let cfg = KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "doc_notes"
name = "Doc Notes"
path = "/tmp"
prefix = "kb-notes"
group = "notes"

[[sources]]
key = "code_repo"
name = "Code Repo"
path = "/tmp"
prefix = "kb-code"
group = "code"

[[sources]]
key = "code_opt_out"
name = "Code Opt Out"
path = "/tmp"
prefix = "kb-code-std"
group = "code"
code_analyzer = "standard"

[[sources]]
key = "mixed_opt_in"
name = "Mixed Opt In"
path = "/tmp"
prefix = "kb-mixed"
group = "research"
code_analyzer = "code"

[[sources]]
key = "plan_code"
name = "Plan Code"
path = "/tmp"
prefix = "kb-plan"
group = "general"
plan = "code-and-docs"

[[sources]]
key = "deps_repo"
name = "Upstream Deps"
path = "/tmp"
prefix = "kb-deps"
group = "deps"
default_included = false
"#,
            Path::new("analyzer.toml"),
        )
        .unwrap();

        let by_key = |k: &str| cfg.sources.iter().find(|s| s.key == k).unwrap();
        assert!(!by_key("doc_notes").uses_code_analyzer());
        assert!(by_key("code_repo").uses_code_analyzer());
        assert!(!by_key("code_opt_out").uses_code_analyzer());
        assert!(by_key("mixed_opt_in").uses_code_analyzer());
        assert!(by_key("plan_code").uses_code_analyzer());
        assert!(by_key("deps_repo").uses_code_analyzer());

        for bad in ["unknown", "--evil", "code;rm -rf /"] {
            let bad_toml = format!(
                r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "bad"
name = "Bad"
path = "/tmp"
prefix = "kb-bad"
code_analyzer = "{bad}"
"#
            );
            let err = KbConfig::parse_toml(&bad_toml, Path::new("bad.toml")).unwrap_err();
            assert!(
                err.contains("sources.code_analyzer"),
                "expected code_analyzer rejection for '{bad}', got: {err}"
            );
        }
    }

    #[test]
    fn detects_parent_exclude_shadowing_child_source() {
        let cfg = KbConfig::parse_toml(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "parent_proj"
name = "Parent"
path = "/tmp/legal"
prefix = "p25"
exclude = ["corpora/**", "cases/**"]

[[sources]]
key = "child_law"
name = "Child Law"
path = "/tmp/legal/corpora/cn-law"
prefix = "lawnat"
exclude = ["MANIFEST.tsv"]
"#,
            Path::new("shadow.toml"),
        )
        .unwrap();
        let warnings = cfg.shadowed_source_warnings();
        assert_eq!(warnings.len(), 1);
        let first = warnings.first().unwrap();
        assert!(first.contains("child_law"));
        assert!(first.contains("parent_proj"));
        assert!(first.contains("corpora/**"));
        assert!(first.contains("sync_exclude"));
    }

    #[test]
    fn negative_control_sync_exclude_and_auto_carving_preserve_child_hits_and_secret_firewall() {
        let tmp = env::temp_dir().join(format!("kbwall_sync_excl_ctrl_{}", std::process::id()));
        let parent_dir = tmp.join("legal_proj");
        let child_dir = parent_dir.join("corpora").join("cn-law");
        let sync_only_dir = parent_dir.join("raw_dumps");
        let parent_restricted = parent_dir.join("restricted");
        let child_internal = child_dir.join("internal");
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&child_internal).unwrap();
        fs::create_dir_all(&sync_only_dir).unwrap();
        fs::create_dir_all(&parent_restricted).unwrap();

        let law_doc = child_dir.join("civil_code.md");
        fs::write(&law_doc, "# 第585条 违约金\n").unwrap();
        let sync_only_doc = sync_only_dir.join("staging.md");
        fs::write(&sync_only_doc, "staging notes\n").unwrap();
        let child_env = child_dir.join(".env");
        fs::write(&child_env, "SECRET=1\n").unwrap();
        let sync_only_key = sync_only_dir.join("private.key");
        fs::write(&sync_only_key, "KEY=1\n").unwrap();
        let restricted_doc = parent_restricted.join("board.md");
        fs::write(&restricted_doc, "restricted\n").unwrap();
        let child_internal_doc = child_internal.join("draft.md");
        fs::write(&child_internal_doc, "internal draft\n").unwrap();

        let toml_cfg = format!(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[security]
exclude = ["global_secret_dir/**"]

[[sources]]
key = "parent_proj"
name = "Legal Project"
path = "{}"
prefix = "p25"
group = "code"
exclude = ["restricted/**"]
sync_exclude = ["raw_dumps/**"]

[[sources]]
key = "child_law"
name = "National Law"
path = "{}"
prefix = "lawnat"
group = "law"
default_included = false
exclude = ["internal/**"]
"#,
            parent_dir.display().to_string().replace('\\', "\\\\"),
            child_dir.display().to_string().replace('\\', "\\\\"),
        );
        let cfg = KbConfig::parse_toml(&toml_cfg, Path::new("carve.toml")).unwrap();
        let parent_src = cfg.sources.iter().find(|s| s.key == "parent_proj").unwrap();
        let child_src = cfg.sources.iter().find(|s| s.key == "child_law").unwrap();

        // 1. `effective_sync_excludes` includes explicit `sync_exclude` AND auto-carved `<child_rel>/**`.
        let parent_sync_ex = cfg.effective_sync_excludes(parent_src);
        assert!(parent_sync_ex.iter().any(|p| p == "raw_dumps/**"));
        assert!(parent_sync_ex.iter().any(|p| p == "corpora/cn-law/**"));
        assert!(parent_sync_ex.iter().any(|p| p == "restricted/**"));
        let child_sync_ex = cfg.effective_sync_excludes(child_src);
        assert!(!child_sync_ex.iter().any(|p| p == "corpora/cn-law/**"));

        // 2. Neither `sync_exclude` nor auto-carved child roots trigger `shadowed_source_warnings`
        //    or block legitimate hits / `kb_read` in child or `sync_exclude` directories.
        assert_eq!(cfg.shadowed_source_warnings().len(), 0);
        assert_eq!(
            cfg.compiled_global_excludes.len(),
            cfg.global_excludes.len(),
            "compiled global excludes must deduplicate BUILTIN_SECRET_EXCLUDES"
        );
        assert!(!cfg.is_hit_path_blocked(Some(child_src), "civil_code.md"));
        assert!(!cfg.is_hit_path_blocked(Some(parent_src), "corpora/cn-law/civil_code.md"));
        assert!(!cfg.is_hit_path_blocked(Some(parent_src), "raw_dumps/staging.md"));
        assert!(cfg.validate_read_path(&law_doc).is_ok());
        assert!(cfg.validate_read_path(&sync_only_doc).is_ok());

        // 3. Negative control: built-in secrets, global excludes, parent `exclude`, and child `exclude`
        //    MUST still fail closed (deny-wins) across all overlapping sources!
        assert!(cfg.is_hit_path_blocked(Some(child_src), ".env"));
        assert!(cfg.is_hit_path_blocked(Some(parent_src), "corpora/cn-law/.env"));
        assert!(cfg.is_hit_path_blocked(Some(parent_src), "raw_dumps/private.key"));
        assert!(cfg.is_hit_path_blocked(Some(child_src), "global_secret_dir/a.md"));
        assert!(cfg.is_hit_path_blocked(Some(parent_src), "restricted/board.md"));
        assert!(cfg.is_hit_path_blocked(Some(parent_src), "corpora/cn-law/internal/draft.md"));
        assert!(cfg.validate_read_path(&child_env).is_err());
        assert!(cfg.validate_read_path(&sync_only_key).is_err());
        assert!(cfg.validate_read_path(&restricted_doc).is_err());
        assert!(cfg.validate_read_path(&child_internal_doc).is_err());

        // 4. Flag injection in `sync_exclude` must be rejected at parse time.
        let bad_sync_ex = toml_cfg.replace("raw_dumps/**", "--evil-flag");
        let err = KbConfig::parse_toml(&bad_sync_ex, Path::new("bad_sync.toml")).unwrap_err();
        assert!(err.contains("sources.sync_exclude"));

        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn streaming_read_passage_matches_exact_format_and_enforces_binary_and_size_caps() {
        use std::io::Write as _;

        let tmp = env::temp_dir().join(format!("kbwall_stream_read_{}", std::process::id()));
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&tmp).unwrap();

        let toml_cfg = format!(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[security]
max_read_lines = 80

[[sources]]
key = "docs"
name = "Docs"
path = "{}"
prefix = "kb-docs"
"#,
            tmp.display().to_string().replace('\\', "\\\\")
        );
        let cfg = KbConfig::parse_toml(&toml_cfg, Path::new("stream.toml")).unwrap();

        // 1. Empty file formatting.
        let empty_f = tmp.join("empty.txt");
        fs::write(&empty_f, b"").unwrap();
        let empty_out = cfg.read_passage(&empty_f, 1, Some(5)).unwrap();
        assert!(empty_out.ends_with("[Docs] (empty file)\n"));

        // 2. CRLF + unterminated final line + out-of-bounds `start_line` clamping.
        let crlf_f = tmp.join("crlf.md");
        fs::write(&crlf_f, b"Alpha\r\nBeta\r\nGamma").unwrap();
        let p_all = cfg.read_passage(&crlf_f, 1, Some(10)).unwrap();
        assert!(p_all.contains("(lines 1-3 of 3)\n```\n"));
        assert!(p_all.contains("    1 | Alpha\n    2 | Beta\n    3 | Gamma\n```\n"));
        let p_clamped = cfg.read_passage(&crlf_f, 999, None).unwrap();
        assert!(p_clamped.contains("(lines 3-3 of 3)\n```\n    3 | Gamma\n```\n"));

        // 3. Large multi-megabyte file (> 2 MiB, 40,000 lines) + single line > 128 KiB truncation.
        let big_f = tmp.join("large.log");
        {
            let mut f = fs::File::create(&big_f).unwrap();
            for idx in 1..=40_000usize {
                writeln!(
                    f,
                    "row-{idx:05}: payload_segment_for_streaming_reader_verification"
                )
                .unwrap();
            }
        }
        let big_head = cfg.read_passage(&big_f, 1, Some(3)).unwrap();
        assert!(big_head.contains("(lines 1-3 of 40000)\n```\n"));
        assert!(big_head.contains("    1 | row-00001:"));
        assert!(big_head.contains("    3 | row-00003:"));
        assert!(!big_head.contains("row-00004:"));

        let huge_line_f = tmp.join("minified.json");
        let single_200k = vec![b'x'; 200 * 1024];
        fs::write(&huge_line_f, &single_200k).unwrap();
        let trunc_out = cfg.read_passage(&huge_line_f, 1, Some(5)).unwrap();
        assert!(trunc_out.contains("(lines 1-1 of 1)\n```\n"));
        assert!(trunc_out.contains("... [truncated at 128 KiB output safety cap]\n```\n"));

        // 4. Negative controls: binary file with NUL in first 4 KiB and > 20 MiB file rejected.
        let binary_file = tmp.join("blob.txt");
        let mut binary_bytes = b"header\n".to_vec();
        binary_bytes.push(0);
        binary_bytes.extend_from_slice(b"tail\n");
        fs::write(&binary_file, &binary_bytes).unwrap();
        let binary_err = cfg.read_passage(&binary_file, 1, Some(5)).unwrap_err();
        assert!(binary_err.contains("binary file"));

        let over_cap_f = tmp.join("oversize.txt");
        {
            let f = fs::File::create(&over_cap_f).unwrap();
            f.set_len(MAX_READ_FILE_BYTES + 1).unwrap();
        }
        let cap_err = cfg.read_passage(&over_cap_f, 1, Some(5)).unwrap_err();
        assert!(cap_err.contains("larger than 20 MiB"));

        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn config_watcher_hot_reloads_valid_changes_and_fails_closed_on_invalid_or_unsafe_toml() {
        let tmp = env::temp_dir().join(format!("kbwall_watcher_test_{}", std::process::id()));
        let docs_dir = tmp.join("docs");
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&docs_dir).unwrap();

        let cfg_file = tmp.join("kb.toml");
        let vocab_file = tmp.join("vocab.json");
        fs::write(&vocab_file, r#"["商誉减值"]"#).unwrap();

        let valid_v1 = format!(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[security]
exclude = ["private_v1/**"]

[query]
vocab_file = "{}"

[[sources]]
key = "docs"
name = "Docs V1"
path = "{}"
prefix = "kb-docs"
"#,
            vocab_file.display().to_string().replace('\\', "\\\\"),
            docs_dir.display().to_string().replace('\\', "\\\\"),
        );
        fs::write(&cfg_file, &valid_v1).unwrap();

        let initial = KbConfig::load_from_path(&cfg_file).unwrap();
        let mut watcher = ConfigWatcher::new(initial);
        assert_eq!(watcher.generation(), 0);
        assert!(watcher
            .get_or_reload()
            .is_hit_path_blocked(None, "private_v1/notes.md"));
        assert_eq!(watcher.generation(), 0, "unchanged files must not reload");

        // 1. Valid update to `kb.toml` that removes `private_v1/**` waits for stability
        //    (first hot observation defers; second consecutive identical observation reloads).
        let valid_v2 = format!("{valid_v1}\n# updated exclusion\n")
            .replace("private_v1/**", "private_v2_updated/**");
        fs::write(&cfg_file, &valid_v2).expect("write valid_v2");
        assert!(
            watcher
                .get_or_reload()
                .is_hit_path_blocked(None, "private_v1/notes.md"),
            "first hot observation of an exclude-removing edit must defer until settled"
        );
        assert_eq!(watcher.generation(), 0);
        {
            let reloaded = watcher.get_or_reload();
            assert!(reloaded.is_hit_path_blocked(None, "private_v2_updated/notes.md"));
            assert!(!reloaded.is_hit_path_blocked(None, "private_v1/notes.md"));
            assert!(
                reloaded.is_hit_path_blocked(None, "private_v1/my_secret.md"),
                "immutable built-in *secret* rule must remain enforced after reload"
            );
        }
        assert_eq!(watcher.generation(), 1);

        // 2. Valid update to `vocab_file` also triggers hot-reload once settled.
        fs::write(&vocab_file, r#"["商誉减值", "资产负债表", "自由现金流"]"#)
            .expect("write vocab_file");
        let _ = watcher.get_or_reload();
        assert_eq!(watcher.generation(), 1);
        let _ = watcher.get_or_reload();
        assert_eq!(watcher.generation(), 2);

        // 3. Fail-closed negative controls: malformed TOML AND unsafe flag injection (`--evil`)
        //    MUST be rejected (both during debounce and once settled) while preserving the
        //    previous `private_v2_updated/**` firewall!
        fs::write(&cfg_file, "this is [[[ broken toml").expect("write broken toml");
        for _ in 0..2 {
            let preserved = watcher.get_or_reload();
            assert!(
                preserved.is_hit_path_blocked(None, "private_v2_updated/notes.md"),
                "malformed TOML reload must preserve previous valid firewall"
            );
        }
        assert_eq!(watcher.generation(), 2);

        let unsafe_flag = valid_v2.replace("private_v2_updated/**", "--evil-injected-flag");
        fs::write(&cfg_file, &unsafe_flag).expect("write unsafe_flag");
        for _ in 0..2 {
            let preserved2 = watcher.get_or_reload();
            assert!(
                preserved2.is_hit_path_blocked(None, "private_v2_updated/notes.md"),
                "flag-injected reload must fail closed and preserve previous valid firewall"
            );
        }
        assert_eq!(watcher.generation(), 2);

        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn glob_greek_final_sigma_and_unicode_full_string_lowercase_equivalence() {
        const PAT_ALPHA: &[&str] = &[
            "a", "A", "b", ".", "*", "?", "/", "\\", "**", "**/", "./", " ", "Σ", "σ", "ς", "İ",
            "i", "ß", "\u{212A}", "k", "é", "E\u{301}", "-", "_",
        ];
        const TXT_ALPHA: &[&str] = &[
            "a", "A", "b", ".", "/", "\\", "./", " ", "Σ", "σ", "ς", "İ", "i", "ß", "\u{212A}",
            "k", "é", "E\u{301}", "-", "*", "?",
        ];

        fn ref_simple(pattern: &str, text: &str) -> bool {
            let p: Vec<char> = pattern.chars().collect();
            let t: Vec<char> = text.chars().collect();
            let (mut pi, mut ti) = (0usize, 0usize);
            let (mut star_p, mut star_t) = (None, 0usize);
            while ti < t.len() {
                if pi < p.len() && (p.get(pi) == Some(&'?') || p.get(pi) == t.get(ti)) {
                    pi += 1;
                    ti += 1;
                } else if pi < p.len() && p.get(pi) == Some(&'*') {
                    star_p = Some(pi);
                    star_t = ti;
                    pi += 1;
                } else if let Some(sp) = star_p {
                    pi = sp + 1;
                    star_t += 1;
                    ti = star_t;
                } else {
                    return false;
                }
            }
            while pi < p.len() && p.get(pi) == Some(&'*') {
                pi += 1;
            }
            pi == p.len()
        }

        fn ref_match_segments(pat: &[&str], path: &[&str]) -> bool {
            let (m, n) = (pat.len(), path.len());
            let mut dp = vec![vec![false; n + 1]; m + 1];
            if let Some(cell) = dp.first_mut().and_then(|r| r.first_mut()) {
                *cell = true;
            }
            for i in 1..=m {
                if pat.get(i - 1) == Some(&"**") {
                    let prev = dp
                        .get(i - 1)
                        .and_then(|r| r.first())
                        .copied()
                        .unwrap_or(false);
                    if let Some(cell) = dp.get_mut(i).and_then(|r| r.first_mut()) {
                        *cell = prev;
                    }
                }
            }
            for i in 1..=m {
                let p_seg = pat.get(i - 1).copied().unwrap_or("");
                for j in 1..=n {
                    let matched = if p_seg == "**" {
                        dp.get(i - 1)
                            .and_then(|r| r.get(j))
                            .copied()
                            .unwrap_or(false)
                            || dp
                                .get(i)
                                .and_then(|r| r.get(j - 1))
                                .copied()
                                .unwrap_or(false)
                    } else {
                        let t_seg = path.get(j - 1).copied().unwrap_or("");
                        dp.get(i - 1)
                            .and_then(|r| r.get(j - 1))
                            .copied()
                            .unwrap_or(false)
                            && ref_simple(p_seg, t_seg)
                    };
                    if let Some(cell) = dp.get_mut(i).and_then(|r| r.get_mut(j)) {
                        *cell = matched;
                    }
                }
            }
            dp.get(m).and_then(|r| r.get(n)).copied().unwrap_or(false)
        }

        fn ref_path_matches_glob(rel_path: &str, file_name: &str, pattern: &str) -> bool {
            let mut pat = pattern.trim().replace('\\', "/").to_lowercase();
            while let Some(stripped) = pat.strip_prefix("./") {
                pat = stripped.to_string();
            }
            pat = pat.trim_start_matches('/').to_string();
            if pat.is_empty() {
                return false;
            }
            if pat.ends_with('/') {
                pat.push_str("**");
            }
            let rel_norm = rel_path
                .trim()
                .replace('\\', "/")
                .trim_start_matches("./")
                .trim_start_matches('/')
                .to_lowercase();
            let name_norm = file_name.trim().to_lowercase();
            if !pat.contains('/') {
                if ref_simple(&pat, &name_norm) {
                    return true;
                }
                return rel_norm.split('/').any(|seg| ref_simple(&pat, seg));
            }
            let pattern_parts: Vec<&str> = pat.split('/').filter(|s| !s.is_empty()).collect();
            let target_parts: Vec<&str> = rel_norm.split('/').filter(|s| !s.is_empty()).collect();
            if ref_match_segments(&pattern_parts, &target_parts) {
                return true;
            }
            if pattern_parts.last() == Some(&"**") && pattern_parts.first() != Some(&"**") {
                let mut with_prefix = Vec::with_capacity(pattern_parts.len() + 1);
                with_prefix.push("**");
                with_prefix.extend_from_slice(&pattern_parts);
                return ref_match_segments(&with_prefix, &target_parts);
            }
            false
        }

        // Exact regression cases for Greek word-final Σ -> ς vs non-final Σ -> σ.
        for (pat, rel, name) in [
            ("ΑΡΧΕΙΟΣ/", "ΑΡΧΕΙΟΣ/x.md", "x.md"),
            ("λογος", "notes/ΛΟΓΟΣ", "ΛΟΓΟΣ"),
            ("*ΟΣ.md", "notes/ΛΟΓΟΣ.md", "ΛΟΓΟΣ.md"),
            ("ΛΟΓΟΣ.md", "ΛΟΓΟΣ.md", "ΛΟΓΟΣ.md"),
        ] {
            assert!(
                path_matches_glob(rel, name, pat),
                "path_matches_glob must match pat={pat:?} rel={rel:?}"
            );
            assert!(
                CompiledGlob::compile(pat).matches(rel, name),
                "CompiledGlob must match pat={pat:?} rel={rel:?}"
            );
        }

        // End-to-end firewall regression: `exclude = ["ΑΡΧΕΙΟΣ/"]` must block both search hits
        // and `validate_read_path`.
        let tmp = env::temp_dir().join(format!("kbwall_sigma_test_{}", std::process::id()));
        let arch = tmp.join("ΑΡΧΕΙΟΣ");
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&arch).expect("create greek dir");
        let secret_md = arch.join("x.md");
        fs::write(&secret_md, "top secret\n").expect("write greek file");
        let toml_cfg = format!(
            r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "gr"
name = "Greek"
path = "{}"
prefix = "kb-gr"
exclude = ["ΑΡΧΕΙΟΣ/"]
"#,
            tmp.display().to_string().replace('\\', "\\\\")
        );
        let cfg = KbConfig::parse_toml(&toml_cfg, Path::new("greek.toml")).expect("parse config");
        assert!(cfg.is_hit_path_blocked(cfg.sources.first(), "ΑΡΧΕΙΟΣ/x.md"));
        assert!(cfg.validate_read_path(&secret_md).is_err());
        drop(fs::remove_dir_all(&tmp));

        // Differential equivalence against full-string `to_lowercase()` reference matcher across
        // Unicode edge cases (Σ/σ/ς, İ/i, ß, Kelvin sign U+212A, combining accents).
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next_below = |n: usize| -> usize {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % (n as u64)) as usize
        };

        for _ in 0..25_000 {
            let plen = next_below(9);
            let mut pat = String::new();
            for _ in 0..plen {
                if let Some(tok) = PAT_ALPHA.get(next_below(PAT_ALPHA.len())) {
                    pat.push_str(tok);
                }
            }
            let tlen = next_below(11);
            let mut rel = String::new();
            for _ in 0..tlen {
                if let Some(tok) = TXT_ALPHA.get(next_below(TXT_ALPHA.len())) {
                    rel.push_str(tok);
                }
            }
            let name = rel.rsplit(['/', '\\']).next().unwrap_or("");
            let expected = ref_path_matches_glob(&rel, name, &pat);
            assert_eq!(
                path_matches_glob(&rel, name, &pat),
                expected,
                "path_matches_glob diverged for pat={pat:?} rel={rel:?}"
            );
            assert_eq!(
                CompiledGlob::compile(&pat).matches(&rel, name),
                expected,
                "CompiledGlob diverged for pat={pat:?} rel={rel:?}"
            );
        }
    }

    #[test]
    fn config_watcher_defers_truncated_partial_write_and_reloads_same_len_same_mtime_edits() {
        let tmp = env::temp_dir().join(format!("kbwall_watcher_p2_{}", std::process::id()));
        let docs = tmp.join("docs");
        let priv_dir = docs.join("private");
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&priv_dir).expect("create private dir");
        let secret_file = priv_dir.join("plan.md");
        fs::write(&secret_file, "secret plan\n").expect("write secret plan");
        let cfg_file = tmp.join("kb.toml");

        // --- Part 1 (P2-1): truncated valid TOML prefix dropping `exclude` must NOT reload ---
        let full = format!(
            "[[sources]]\nkey = \"docs\"\nname = \"Docs\"\npath = \"{}\"\nprefix = \"kb-docs\"\nexclude = [\"private/**\"]\n# trailing comment v2\n",
            docs.display().to_string().replace('\\', "\\\\")
        );
        let v1 = full.replace("# trailing comment v2\n", "");
        fs::write(&cfg_file, &v1).expect("write v1");
        let mut watcher = ConfigWatcher::new(KbConfig::load_from_path(&cfg_file).expect("load v1"));
        {
            let cur = watcher.get_or_reload();
            assert!(cur.is_hit_path_blocked(cur.sources.first(), "private/plan.md"));
        }

        let cut = full.find("exclude").expect("locate exclude line");
        let truncated = full.get(..cut).expect("slice truncated prefix");
        fs::write(&cfg_file, truncated).expect("write truncated prefix");
        {
            let cfg_mid = watcher.get_or_reload();
            assert!(
                cfg_mid.is_hit_path_blocked(cfg_mid.sources.first(), "private/plan.md"),
                "truncated partial write must NOT drop active exclude during write window"
            );
            assert!(
                cfg_mid.read_passage(&secret_file, 1, None).is_err(),
                "kb_read must stay blocked during partial-write window"
            );
        }
        assert_eq!(watcher.generation(), 0);

        // Writer finishes full file; stays protected and reloads once settled.
        fs::write(&cfg_file, &full).expect("write full");
        let _ = watcher.get_or_reload();
        let after = watcher.get_or_reload();
        assert!(after.is_hit_path_blocked(after.sources.first(), "private/plan.md"));
        assert_eq!(watcher.generation(), 1);

        // Repeat partial-write window after reload: still blocked!
        fs::write(&cfg_file, truncated).expect("write truncated again");
        assert!(watcher
            .get_or_reload()
            .read_passage(&secret_file, 1, None)
            .is_err());
        assert_eq!(watcher.generation(), 1);

        // Aged mtime (>= 200ms) settles on first observation without needing a second call.
        fs::write(&cfg_file, &full).expect("restore full");
        let settled_mtime = SystemTime::now()
            .checked_sub(Duration::from_secs(2))
            .expect("past timestamp");
        fs::File::options()
            .write(true)
            .open(&cfg_file)
            .expect("open cfg_file")
            .set_modified(settled_mtime)
            .expect("backdate mtime");
        // Clear pending via restoring full, then write an aged relaxing edit and verify 1-call reload.
        let _ = watcher.get_or_reload();
        let _ = watcher.get_or_reload();
        let gen_before_aged = watcher.generation();
        fs::write(&cfg_file, truncated).expect("write aged edit");
        fs::File::options()
            .write(true)
            .open(&cfg_file)
            .expect("open cfg_file")
            .set_modified(settled_mtime)
            .expect("backdate mtime");
        let aged_cfg = watcher.get_or_reload();
        assert!(
            !aged_cfg.is_hit_path_blocked(aged_cfg.sources.first(), "private/plan.md"),
            "edit with mtime >= 200ms old must reload on first observation"
        );
        assert_eq!(watcher.generation(), gen_before_aged + 1);

        // Strictly security-tightening edit (re-adding `private/**`) takes effect immediately.
        fs::write(&cfg_file, &full).expect("write tightening edit");
        let tightened = watcher.get_or_reload();
        assert!(
            tightened.is_hit_path_blocked(tightened.sources.first(), "private/plan.md"),
            "strictly security-tightening edit must apply immediately"
        );
        assert_eq!(watcher.generation(), gen_before_aged + 2);

        // --- Part 2 (P2-2): same-length, same-mtime edit MUST be detected and reloaded ---
        let mk_same_len = |pat: &str| {
            format!(
                "[security]\nexclude = [\"{pat}\"]\n[[sources]]\nkey = \"docs\"\nname = \"Docs\"\npath = \"{}\"\nprefix = \"kb-docs\"\n",
                docs.display().to_string().replace('\\', "\\\\")
            )
        };
        let same_v1 = mk_same_len("aaaaaaa/**");
        let same_v2 = mk_same_len("private/**");
        assert_eq!(same_v1.len(), same_v2.len());
        fs::write(&cfg_file, &same_v1).expect("write same_v1");
        let preserved_mtime = SystemTime::now()
            .checked_sub(Duration::from_secs(2))
            .expect("past timestamp");
        fs::File::options()
            .write(true)
            .open(&cfg_file)
            .expect("open cfg_file")
            .set_modified(preserved_mtime)
            .expect("set mtime v1");
        let mut w2 = ConfigWatcher::new(KbConfig::load_from_path(&cfg_file).expect("load same_v1"));
        let stamp_v1 = observe_file_stamp(&cfg_file).expect("stamp v1");

        // Overwrite with identical length and identical mtime (`cp -p` / `touch -r` / coarse FS).
        fs::write(&cfg_file, &same_v2).expect("write same_v2");
        fs::File::options()
            .write(true)
            .open(&cfg_file)
            .expect("open cfg_file")
            .set_modified(preserved_mtime)
            .expect("restore identical mtime");
        let stamp_v2 = observe_file_stamp(&cfg_file).expect("stamp v2");
        assert_eq!(stamp_v1.len, stamp_v2.len);
        assert_eq!(stamp_v1.mtime, stamp_v2.mtime);
        assert_ne!(
            stamp_v1.content_hash, stamp_v2.content_hash,
            "content hash must distinguish same-length same-mtime edits"
        );
        assert!(
            w2.get_or_reload()
                .is_hit_path_blocked(None, "private/plan.md"),
            "same-length same-mtime edit must trigger hot reload"
        );
        assert_eq!(w2.generation(), 1);

        // Fresh (un-aged) same-length same-mtime edit also reloads once settled on 2nd observation.
        let same_v3 = mk_same_len("secrets/**");
        assert_eq!(same_v2.len(), same_v3.len());
        fs::write(&cfg_file, &same_v2).expect("write fresh same_v2");
        let fresh_mtime = fs::metadata(&cfg_file)
            .expect("stat fresh")
            .modified()
            .expect("fresh mtime");
        let mut w3 =
            ConfigWatcher::new(KbConfig::load_from_path(&cfg_file).expect("load fresh v2"));
        fs::write(&cfg_file, &same_v3).expect("write fresh same_v3");
        fs::File::options()
            .write(true)
            .open(&cfg_file)
            .expect("open cfg_file")
            .set_modified(fresh_mtime)
            .expect("restore fresh mtime");
        let _ = w3.get_or_reload();
        assert!(w3
            .get_or_reload()
            .is_hit_path_blocked(None, "secrets/plan.md"));
        assert_eq!(w3.generation(), 1);

        drop(fs::remove_dir_all(&tmp));
    }

    #[cfg(unix)]
    #[test]
    fn validate_read_path_re_canonicalizes_live_after_source_symlink_retarget() {
        use std::os::unix::fs::symlink;

        let tmp = env::temp_dir().join(format!("kbwall_symlink_retarget_{}", std::process::id()));
        let vault_a = tmp.join("vault_a");
        let vault_b = tmp.join("vault_b");
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&vault_a).expect("create vault_a");
        fs::create_dir_all(&vault_b).expect("create vault_b");
        let old_doc = vault_a.join("old.md");
        let new_doc = vault_b.join("new.md");
        fs::write(&old_doc, "A-old\n").expect("write old.md");
        fs::write(&new_doc, "B-new\n").expect("write new.md");

        let link = tmp.join("notes");
        symlink(&vault_a, &link).expect("symlink notes -> vault_a");

        let toml_cfg = format!(
            "[[sources]]\nkey = \"n\"\nname = \"N\"\npath = \"{}\"\nprefix = \"kb-n\"\n",
            link.display()
        );
        let cfg = KbConfig::parse_toml(&toml_cfg, Path::new("symlink.toml")).expect("parse cfg");
        assert!(cfg.read_passage(&old_doc, 1, None).is_ok());
        assert!(cfg.read_passage(&new_doc, 1, None).is_err());

        // Retarget symlink from vault_a to vault_b without reloading config.
        fs::remove_file(&link).expect("remove old symlink");
        symlink(&vault_b, &link).expect("symlink notes -> vault_b");

        let err_old = cfg
            .read_passage(&old_doc, 1, None)
            .expect_err("retargeted old vault_a path must be denied immediately");
        assert!(err_old.contains("outside all configured"));
        let ok_new = cfg
            .read_passage(&link.join("new.md"), 1, None)
            .expect("retargeted new vault_b path must be readable immediately");
        assert!(ok_new.contains("B-new"));

        // Removing the symlink entirely must fail closed for both targets.
        fs::remove_file(&link).expect("remove symlink");
        assert!(cfg.validate_read_path(&old_doc).is_err());
        assert!(cfg.validate_read_path(&new_doc).is_err());

        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn nested_child_auto_carving_is_root_anchored_and_preserves_deep_same_name_parent_dirs() {
        let tmp = env::temp_dir().join(format!("kbwall_nested_anchor_{}", std::process::id()));
        let parent_dir = tmp.join("vault");
        let child_dir = parent_dir.join("child");
        let child_internal = child_dir.join("internal");
        let deep_same_name = parent_dir.join("nested").join("child");
        let deep_same_name_internal = deep_same_name.join("internal");
        let sibling_prefix = parent_dir.join("child_other").join("internal");
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&child_internal).expect("create child_internal");
        fs::create_dir_all(&deep_same_name_internal).expect("create deep_same_name_internal");
        fs::create_dir_all(&sibling_prefix).expect("create sibling_prefix");

        let child_pub = child_dir.join("public.md");
        let child_hidden_doc = child_internal.join("hidden.md");
        let deep_doc = deep_same_name.join("deep.md");
        let deep_int_doc = deep_same_name_internal.join("deep_ok.md");
        let sibling_doc = sibling_prefix.join("sib.md");
        let deep_env = deep_same_name.join(".env");
        fs::write(&child_pub, "child public\n").expect("write child_pub");
        fs::write(&child_hidden_doc, "child internal\n").expect("write child_hidden_doc");
        fs::write(&deep_doc, "parent deep doc\n").expect("write deep_doc");
        fs::write(&deep_int_doc, "parent deep non-child doc\n").expect("write deep_int_doc");
        fs::write(&sibling_doc, "parent sibling doc\n").expect("write sibling_doc");
        fs::write(&deep_env, "SECRET=1\n").expect("write deep_env");

        let mk_toml = |parent_exclude: &str| {
            format!(
                r#"
[engine]
url = "http://127.0.0.1:9200"

[[sources]]
key = "parent"
name = "Parent"
path = "{}"
prefix = "kb-parent"
exclude = {parent_exclude}

[[sources]]
key = "child"
name = "Child"
path = "{}"
prefix = "kb-child"
exclude = ["internal/**"]
"#,
                parent_dir.display().to_string().replace('\\', "\\\\"),
                child_dir.display().to_string().replace('\\', "\\\\"),
            )
        };

        // 1. Default auto-carving (no user `parent.exclude`): emits root-anchored `child/**`
        //    ONLY in `effective_sync_excludes`, never shadowing child or parent's deeper
        //    `nested/child/...` directory.
        let cfg = KbConfig::parse_toml(&mk_toml("[]"), Path::new("auto_carve.toml"))
            .expect("parse auto_carve");
        let parent_src = cfg
            .sources
            .iter()
            .find(|s| s.key == "parent")
            .expect("find parent");
        let child_src = cfg
            .sources
            .iter()
            .find(|s| s.key == "child")
            .expect("find child");

        let sync_ex = cfg.effective_sync_excludes(parent_src);
        assert!(sync_ex.iter().any(|p| p == "child/**"));
        assert!(!cfg
            .effective_sync_excludes(child_src)
            .iter()
            .any(|p| p == "child/**"));
        assert_eq!(parent_src.exclude.len(), 0);
        assert_eq!(cfg.shadowed_source_warnings().len(), 0);

        // Parent's deeper same-name dir (`nested/child/...`) and sibling (`child_other/...`)
        // MUST NOT be blocked by auto-carved `child/**` or child's `exclude = ["internal/**"]`.
        assert!(!cfg.is_hit_path_blocked(Some(parent_src), "nested/child/deep.md"));
        assert!(!cfg.is_hit_path_blocked(Some(parent_src), "nested/child/internal/deep_ok.md"));
        assert!(!cfg.is_hit_path_blocked(Some(parent_src), "child_other/internal/sib.md"));
        let (_, owner_deep) = cfg
            .validate_read_path(&deep_doc)
            .expect("parent deep doc readable");
        assert_eq!(owner_deep.key, "parent");
        let (_, owner_deep_int) = cfg
            .validate_read_path(&deep_int_doc)
            .expect("parent deep_int_doc readable");
        assert_eq!(owner_deep_int.key, "parent");
        assert!(cfg.validate_read_path(&sibling_doc).is_ok());

        // Actual child source: normal docs allowed, child's `internal/**` fail-closed under both
        // child and parent (deny-wins), and built-in `.env` blocked everywhere.
        assert!(!cfg.is_hit_path_blocked(Some(child_src), "public.md"));
        assert!(!cfg.is_hit_path_blocked(Some(parent_src), "child/public.md"));
        assert!(cfg.is_hit_path_blocked(Some(child_src), "internal/hidden.md"));
        assert!(cfg.is_hit_path_blocked(Some(parent_src), "child/internal/hidden.md"));
        assert!(cfg.is_hit_path_blocked(Some(parent_src), "nested/child/.env"));
        let (_, owner_child) = cfg
            .validate_read_path(&child_pub)
            .expect("child public readable");
        assert_eq!(owner_child.key, "child");
        assert!(cfg.validate_read_path(&child_hidden_doc).is_err());
        assert!(cfg.validate_read_path(&deep_env).is_err());

        // 2. Explicit user `exclude = ["child/**"]` retains any-depth `CompiledGlob` semantics
        //    and emits a `shadowed_source_warnings()` diagnostic.
        let cfg_user_ex =
            KbConfig::parse_toml(&mk_toml(r#"["child/**"]"#), Path::new("user_ex.toml"))
                .expect("parse user_ex");
        let parent_ex_src = cfg_user_ex
            .sources
            .iter()
            .find(|s| s.key == "parent")
            .expect("find parent_ex");
        assert!(cfg_user_ex.is_hit_path_blocked(Some(parent_ex_src), "child/public.md"));
        assert!(cfg_user_ex.is_hit_path_blocked(Some(parent_ex_src), "nested/child/deep.md"));
        assert_eq!(cfg_user_ex.shadowed_source_warnings().len(), 1);

        drop(fs::remove_dir_all(&tmp));
    }
}

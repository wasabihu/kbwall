use crate::cjk::is_cjk_ideograph;
use crate::config::{home_dir, safe_macos_user_home, KbConfig, SourceConfig};
use crate::http_loopback::ReadOnlyHttpClient;
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const MAX_CHILD_OUTPUT_BYTES: u64 = 2 * 1024 * 1024;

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

pub(crate) fn sync_source(
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    src: &SourceConfig,
    dry_run: bool,
    recreate: bool,
) -> Value {
    let canonical_path = match fs::canonicalize(&src.path) {
        Ok(p) if p.is_dir() => p,
        Ok(p) => {
            return json!({
                "ok": false,
                "target": src.key,
                "prefix": src.prefix,
                "error": format!("Source path is not a directory: {}", p.display())
            });
        }
        Err(e) => {
            return json!({
                "ok": false,
                "target": src.key,
                "prefix": src.prefix,
                "error": format!("Directory does not exist or cannot be accessed ({}): {e}", src.path.display())
            });
        }
    };
    if canonical_path.to_string_lossy().starts_with('-') {
        return json!({
            "ok": false,
            "target": src.key,
            "prefix": src.prefix,
            "error": format!("Refusing source path starting with '-': {}", canonical_path.display())
        });
    }
    let binary = match find_xerj_binary(cfg) {
        Ok(b) => b,
        Err(e) => {
            return json!({ "ok": false, "target": src.key, "prefix": src.prefix, "error": e });
        }
    };
    if !client.health_check(Duration::from_secs(2)) {
        return json!({
            "ok": false,
            "target": src.key,
            "prefix": src.prefix,
            "error": format!("Search engine is offline at {}", client.url())
        });
    }

    let timeout = Duration::from_secs(src.sync_timeout_secs);
    if recreate && !dry_run {
        let mut rm_cmd = build_autoindex_remove_command(&binary, client.url(), &src.prefix);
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

    let excludes = collect_excludes(cfg, src);
    let run_once = |fresh: bool| -> Result<CommandOutcome, String> {
        let mut cmd = build_autoindex_command(
            &binary,
            &canonical_path,
            client.url(),
            src,
            &excludes,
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

/// Refresh the optional local CJK homophone vocabulary file from indexed document titles.
pub(crate) fn refresh_vocab_cache(cfg: &KbConfig, client: &ReadOnlyHttpClient) {
    let Some(ref vocab_path) = cfg.vocab_file else {
        return;
    };
    let prefixes: Vec<String> = cfg
        .sources
        .iter()
        .map(|s| format!("{}-*", s.prefix))
        .collect();
    if prefixes.is_empty() {
        return;
    }
    let path = format!(
        "/{}/_search?strict_unknown_fields=false&ignore_unavailable=true",
        prefixes.join(",")
    );
    let body = json!({
        "size": 400,
        "_source": ["title"],
        "query": { "match_all": {} }
    });
    let Ok(resp) = client.post_search_json(&path, &body, Duration::from_secs(10)) else {
        return;
    };
    let mut terms: BTreeSet<String> = BTreeSet::new();
    if let Some(hits) = resp.pointer("/hits/hits").and_then(Value::as_array) {
        for h in hits {
            if let Some(title) = h.pointer("/_source/title").and_then(Value::as_str) {
                let mut cur = String::new();
                for ch in title.chars() {
                    if is_cjk_ideograph(ch) {
                        cur.push(ch);
                    } else {
                        let len = cur.chars().count();
                        if (2..=5).contains(&len) {
                            terms.insert(cur.clone());
                        }
                        cur.clear();
                    }
                }
                let len = cur.chars().count();
                if (2..=5).contains(&len) {
                    terms.insert(cur);
                }
            }
        }
    }
    if terms.is_empty() {
        return;
    }
    if let Some(parent) = vocab_path.parent() {
        drop(fs::create_dir_all(parent));
    }
    let list: Vec<String> = terms.into_iter().take(2000).collect();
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
    use std::ffi::OsStr;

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
        .unwrap()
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
        let by_key = |k: &str| cfg.sources.iter().find(|s| s.key == k).unwrap();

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
        .unwrap();
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        let broken_src = cfg.sources.first().unwrap();
        let res = sync_source(&cfg, &client, broken_src, false, true);
        assert_eq!(res.get("ok").and_then(Value::as_bool), Some(false));
        let err = res.get("error").and_then(Value::as_str).unwrap_or("");
        assert!(
            err.contains("Directory does not exist"),
            "expected directory guard error before remove, got: {err}"
        );
    }
}

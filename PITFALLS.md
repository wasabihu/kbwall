# PITFALLS & Routed Verification Matrix

Short operational memory for `kbwall` (inspired by `FileSherlock/k15`). Keep entries to 1–2 lines; add when a mistake costs time, delete when no longer true.

## Routed Verification Matrix

| Touched area | Required commands |
|---|---|
| `src/http_loopback.rs` | `cargo test http_loopback::tests` |
| `src/config.rs` | `cargo test config::tests` |
| `src/sync.rs` | `cargo test sync::tests` |
| `src/mcp.rs` | `cargo test mcp::tests` |
| `src/query.rs` or `src/cjk.rs` | `cargo test query::tests && cargo test cjk::tests` |
| Any commit / pre-push gate | `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --no-fail-fast && ~/.local/bin/diffvet check --staged --format agent` |

## Pitfalls

- `kbwall` is a `#![forbid(unsafe_code)]`, zero-Tokio, zero-TLS air-gapped binary: never add `reqwest`/`tokio`/`libc` or enable HTTPS outbound calls.
- XERJ `hybrid` query hard rule: filters MUST be pushed down inside every sub-query branch; never wrap `hybrid` inside `bool{must, filter}` or mix `aggs` with `hybrid`.
- Every security boundary (`allow_non_loopback`, `allow_passage_read`, built-in secret globs, symlink canonicalization + `O_NOFOLLOW`, read-only `/_search` POST guard, fail-closed `zero_hits_reason` allowlist/secret filtering) must keep a **negative-control test pair** proving both enforcement and non-weakening.
- Never write diagnostics to `stdout` in MCP mode: `stdout` is strictly reserved for Content-Length / NDJSON JSON-RPC frames.
- XERJ FTS fast-path rule: `QueryNode::Terms` disables segment FTS projection and forces residual `_source` filtering — compile multi-value `ax_format`/`kind`/`language` filters as `bool.should[term]` (`minimum_should_match: 1`).
- `xerj autoindex` flag traps: `--quiet` suppresses `xerj-done` completely — invoke with `--progress plain --progress-interval 30`, parse `xerj-done` from `stderr` first, allowlist only benign `exit 3` statuses (`completed-with-junk`/`files-removed`/`unchanged`/`already-up-to-date`), and keep `--exclude` patterns root-anchored without leading `/` (`child/**`, not `/child/**`).
- Nested sources: put parent-only sync carve-outs in `sync_exclude` (configured child sources are auto-carved automatically); putting a child path in `exclude` shadows child hits at query/read time.
- Index ownership & sidecar routing: always verify `match_index_owner(idx).key` belongs to the requested `allowed_sources` (Fail-Closed) before normalizing hits or reading `context_lines`, and restrict parallel sidecar wildcard legs to verified `keyword`-only indices so large full-text non-`-docs` indices are never wildcard-scanned.
- `ConfigWatcher` hot reload & sync fingerprinting: debounce fresh config writes against partial TOML saves (except 0 ms fast path on strict security tightenings), invalidate sync fingerprint entries before running `xerj autoindex`, and fail closed to real `xerj` on `.gitignore` negation, nested `.gitignore`, `.xerjignore`, or >10,000-file repos.

## Tried and rejected

- Relying only on `tools/list` hiding `kb_read` when `allow_passage_read = false`: clients can invoke `tools/call` directly, so `kb_read` must also fail closed at dispatch and path-validation layers.
- Allowing user `security.exclude = []` to override secret globs: too easy to misconfigure; `BUILTIN_SECRET_EXCLUDES` is immutable and unioned with user excludes (deny-wins).

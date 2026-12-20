# Security Policy

`kbwall` is designed as a **least-privilege, read-only, air-gapped MCP firewall** in front of local search engines (such as XERJ or Elasticsearch-compatible nodes).

## Core Security Invariants

1. **Zero `unsafe` Rust (`#![forbid(unsafe_code)]`)**: Enforced at compile time in `Cargo.toml`.
2. **Air-Gapped by Construction**: `kbwall` intentionally links **zero TLS libraries** and restricts engine traffic to loopback HTTP (`127.0.0.1` / `localhost` / `::1`) unless `engine.allow_non_loopback = true` is explicitly configured. DNS resolution validates that **every** resolved socket address is loopback on every connection establishment (including pooled HTTP/1.1 keep-alive reconnects), defeating DNS rebinding and dual-stack bypass.
3. **Compile-Time Read-Only HTTP Client**: The internal HTTP client only exposes `GET` and `POST .../_search`, validates `base_path` and final request paths against traversal/query/fragment injection, and enforces strict response line/header/body size and wall-clock deadline caps. Write endpoints (`PUT`, `DELETE`, `/_bulk`, `/_doc`) cannot be invoked by the MCP server.
4. **No Outbound Telemetry or PR Submission**: `kbwall` never phones home, never registers feedback/PR tools in MCP, and always invokes `xerj autoindex` with `--disable-feedback` and `XERJ_DISABLE_FEEDBACK=true`.
5. **Strict Path, Source-Ownership & Secret Confinement (`kb_search`, `kb_def`, `kb_read` & `sync`)**: Immutable built-in secret exclusions (`.env`, `.env.*`, `*.env`, `*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.ppk`, `*secret*`, `*credential*`, `*token*.json/yml/yaml/toml`, SSH private keys, `.npmrc`, `.netrc`, `.pgpass`, `*.sqlite*`, `*.db*`) plus user `exclude` globs (with full Unicode case folding) are enforced across `kbwall sync`, `kb_search`/`kb_def` hit normalization (fail-closed index-to-source ownership verification plus dropping blocked/traversal paths before snippets or `context_lines` leave the server), and streaming `kb_read` (`8 KiB` buffer, binary NUL detection, live `fs::canonicalize`, single `O_NOFOLLOW | O_NONBLOCK` open, deny-wins across nested sources, 20 MiB file cap, and 128 KiB output cap). Setting `security.allow_passage_read = false` disables both `kb_read` and `kb_search` `context_lines`. Parent-only `sync_exclude` and automatic nested-child sync carving apply exclusively to `kbwall sync` and never weaken built-in or user `exclude` rules.
6. **Bounded MCP, Query Processing & Fail-Closed Hot Reload**: Queries are length-capped and wildcard-escaped before entering Elasticsearch DSL; MCP stdio supports both NDJSON and `Content-Length` framing with a 4 MiB frame cap and strict parameter/batch bounds (`queries` ≤ 6, `symbols` ≤ 8, `context_lines` ≤ 25). Long-lived `kbwall mcp` sessions monitor `kb.toml` and `vocab_file` with stability debouncing against half-written files, apply strict security tightenings immediately (0 ms debounce), and fail closed to the last valid configuration if a reload fails parsing or validation.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `wasabihu/kbwall` rather than opening a public issue.

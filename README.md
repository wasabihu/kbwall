# kbwall

[![CI](https://github.com/wasabihu/kbwall/actions/workflows/ci.yml/badge.svg)](https://github.com/wasabihu/kbwall/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Unsafe](https://img.shields.io/badge/unsafe-forbid-22c55e.svg)](Cargo.toml)
[![Zero TLS / Air-Gapped](https://img.shields.io/badge/network-loopback%20only-0ea5e9.svg)](SECURITY.md)
[![wasabihu/kbwall MCP server](https://glama.ai/mcp/servers/wasabihu/kbwall/badges/score.svg)](https://glama.ai/mcp/servers/wasabihu/kbwall)
[![Install in VS Code](https://img.shields.io/badge/VS%20Code-Install%20MCP-0098FF?logo=visualstudiocode&logoColor=white)](https://insiders.vscode.dev/redirect/mcp/install?name=kbwall&config=%7B%22type%22%3A%22stdio%22%2C%22command%22%3A%22kbwall%22%2C%22args%22%3A%5B%22mcp%22%5D%7D)

**English** · [简体中文](README.zh-CN.md) · [AI Install (`llms-install.md`)](llms-install.md) · [Security Model](SECURITY.md) · [Engineering Notes](https://wasabihu.github.io/blog/)

**An air-gapped, read-only Rust MCP firewall for [`xerj`](https://github.com/xerj-org/xerj) and Elasticsearch-compatible local knowledge bases — ~1.5 MB single binary, zero Tokio, zero TLS, multilingual out of the box with offline CJK enhancement.**

---

## Why `kbwall`?

Local search engines like [`xerj-org/xerj`](https://github.com/xerj-org/xerj) are remarkably fast at indexing Markdown, PDFs, Office files, and codebases in a single binary. Their full built-in MCP server is built for all-purpose developer workflows — including index writes/deletes, corpus feedback, and automated field-report PRs.

When pointing Claude Code, Cursor, Codex, or Antigravity at a machine holding **private notes, financial filings, legal contracts, and proprietary repositories**, you often want a **strict least-privilege, read-only boundary**:

| Guarantee | What `kbwall` Enforces |
| :--- | :--- |
| **Air-Gapped by Construction** | Ships with **zero TLS libraries** and restricts traffic to loopback HTTP (`127.0.0.1` / `localhost` / `::1`) by default — architecturally incapable of phoning home or submitting outbound PRs. |
| **Compile-Time Read-Only MCP** | Exposes only **4 read-only tools** (`kb_search`, `kb_def`, `kb_status`, optional `kb_read`). Its HTTP client only exposes `GET` and `POST .../_search` (no `PUT`, `DELETE`, or `/_bulk`). |
| **Immutable Secret Exclusions & Source Isolation** | Always blocks `.env`, `.env.*`, `*.key`, `*.pem`, `*secret*`, `*credential*`, `*token*.json`, SSH keys, and `*.sqlite*` across `kbwall sync`, `kb_search`/`kb_def` (with fail-closed index-to-source ownership checks), and `kb_read` (live canonicalization + `O_NOFOLLOW \| O_NONBLOCK` streaming). |
| **Multilingual + First-Class Offline CJK** | Native Unicode word tokenization + fuzzy fallback for English & European/non-Latin languages; when CJK characters appear, automatically activates an embedded offline BMP table covering **all 20,992 BMP CJK ideographs** (`U+4E00..=U+9FFF`) for Simplified↔Traditional folding, stratified homophone pinyin correction, and statutory clause variants (`第3条` ↔ `第三条`) identically on macOS, Linux, and Windows. |
| **Multi-Vault Noise Control & Nested Auto-Carving** | Organize dozens of folders into domain `groups`, filter `scope = "docs" \| "code" \| "all"`, keep chat/inbox folders opt-in (`default_included = false`), and isolate nested child sources cleanly via automatic parent→child sync carving (`sync_exclude`) without shadowing child hits. |
| **Fast Runtime & Fail-Closed Hot Reload** | ~1.5 MB stripped Rust binary (`#![forbid(unsafe_code)]`, zero Tokio), HTTP/1.1 loopback keep-alive pooling, 100% FTS-projectable query compilation, parallel dirty-fingerprint `kbwall sync`, and live `kb.toml` / vocab hot reload in `kbwall mcp`. |

---

## 60-Second Quickstart

### 1. Install `xerj` (the underlying search engine) & `kbwall`

```bash
# Install XERJ (if not already installed)
curl -fsSL https://xerj.org/get | sh
xerj --insecure --detach

# Option A: Install prebuilt ~1.5 MB binary (macOS & Linux, verifies SHA-256, no Rust needed)
curl -fsSL https://raw.githubusercontent.com/wasabihu/kbwall/main/install.sh | sh
# (Windows: download kbwall-x86_64-pc-windows-msvc.zip from GitHub Releases)

# Option B: Build from source (Rust >= 1.88)
cargo install --git https://github.com/wasabihu/kbwall
```

### 2. Initialize & Edit `~/.config/kbwall/kb.toml`

```bash
kbwall init
# Edit ~/.config/kbwall/kb.toml to declare your folders under [[sources]]
kbwall check
kbwall sync
```

### 3. Wire into Your AI Coding Agent

```bash
# Auto-detect & wire Antigravity / Claude Code / Cursor
kbwall setup

# Or wire Claude Code / Codex CLI directly
claude mcp add kbwall -- ~/.local/bin/kbwall mcp
codex mcp add kbwall -- ~/.local/bin/kbwall mcp
```

---

## Exposed MCP Tools (Strictly Read-Only)

1. **`kb_search`**: Search across configured sources with `query` or batch `queries` (`1..=6` concurrent queries fused via Reciprocal Rank Fusion / RRF), `scope` (`docs` / `code` / `all`), `group`, `target`, `limit` (`1..=15`), `mode` (`bm25` / `hybrid` with capability-aware routing, filter pushdown, and automatic BM25 fallback), and optional `context_lines` (`0..=25` surrounding file lines attached under `kb_read` confinement). Returns exact file paths, line ranges, PDF page numbers (`p.211/257`), canonical `xerj://` evidence handles (`cite`), and snippets.
2. **`kb_def`**: Go-to-definition across indexed local codebases and opt-in reference SDKs (`default_included = false`, e.g. `group = "deps"`). Resolves a single `symbol` (`build_autoindex_cmd`, `Sift::furnish`) or batch `symbols` (`1..=8` resolved concurrently) with optional `kind` and `lang` filters via cached AST symbol routing into multi-line signatures, deduplicated `file:start_line-end_line` locations, and `xerj://` evidence handles.
3. **`kb_status`**: Inspect local engine health, total indexed passages, domain groups, and configured source paths (with a 3-second in-memory status cache in MCP mode).
4. **`kb_read`** *(disable via `security.allow_passage_read = false`, which also blocks `kb_search` `context_lines`)*: Stream a bounded slice of lines (default max 80, 8 KiB buffer, 128 KiB output cap) from a whitelisted file inside configured `[[sources]]` directories. Live-canonicalizes paths with `O_NOFOLLOW | O_NONBLOCK` to block `..` traversal, symlink escapes, binary files, and built-in/custom secret exclusion globs.

> Long-lived `kbwall mcp` sessions automatically hot-reload `kb.toml` and `vocab_file` on change (debounced against partial writes, with immediate fail-closed enforcement on security tightenings and safe rollback to the last valid config on parse errors).

---

## Verifiable `xerj://` Evidence Handles

Every eligible `kb_search` hit (in MCP output, `kbwall search`, and `kbwall search --json`) emits a canonical, host-free evidence handle matching the shared [`wasabihu/claimcite`](https://github.com/wasabihu/claimcite) span protocol byte-for-byte:

```text
xerj://<percent_encoded_index>/<percent_encoded_doc_id>#b=<byte_start>-<byte_end>&f=<field>
```

- **No `host:port` in document URIs**: citations stay portable across machines and never leak internal network topology into reports or manuscripts.
- **Strict UTF-8 byte boundaries**: `#b=<byte_start>-<byte_end>` always snaps to verified UTF-8 character boundaries in `_source.<field>` (preferring XERJ's verified `_passage` byte offsets when present and falling back to exact/longest-chunk span location for `hybrid` or non-`_passage` hits).
- **Zero-hallucination round-trip**: copy any verbatim quote alongside its `cite: xerj://...` handle into Markdown and run `claimcite check --xerj-url http://127.0.0.1:9200` to verify every quote byte-for-byte against your local XERJ node.

---

## CLI Commands

```bash
kbwall check                                # Validate kb.toml, loopback policy, source paths, and nested exclude shadowing
kbwall status [--json]                      # Show engine health and per-source indexed passage counts
kbwall search "query" [--query "q2"...] [--scope docs|code|all] [--group <g>] [--target <t>] [--mode bm25|hybrid] [--context-lines N] [--limit 8] [--json]
kbwall def "Symbol" [--symbol "Sym2"...] [--kind fn|struct|...] [--lang rs|py|ts|...] [--group <g>] [--target <t>] [-k 5] [--json]
kbwall read /path/to/doc.md --start-line 1 --end-line 40
kbwall sync [--target <key>] [--group <g>] [--jobs 4] [--force] [--recreate] [--dry-run] [--json]
kbwall mcp [--config /path/to/kb.toml]      # Run read-only stdio MCP server (with live config hot-reload)
kbwall init [--force]                       # Generate starter ~/.config/kbwall/kb.toml
kbwall setup [--name kbwall] [--mcp-file <path>]
```

---

## Verified XERJ Open Ecosystem

`kbwall` sits at the read-only retrieval firewall layer of an end-to-end, local-first open stack:

| Stage | Project / Model | Role |
| :--- | :--- | :--- |
| **1. Ingest** | **[`wasabihu/sessfork`](https://github.com/wasabihu/sessfork)** | Zero-Tokio Rust MCP (`sessfork-mcp`) & authenticated web ingestion into local XERJ without foreground focus theft. |
| **1b. Filings** | **[`wasabihu/AKReport`](https://github.com/wasabihu/AKReport)** | Batch-download A-share/HKEX annual report PDFs directly into a private local `kbwall` source. |
| **2. Search Engine** | **[`xerj-org/xerj`](https://github.com/xerj-org/xerj)** | Single-binary Rust search engine powering indexing, BM25, HNSW/kNN, and hybrid fusion underneath `kbwall`. |
| **2b. Open Models (HF)** | **[`wasabihu/xerj-bilingual-fin-law-384`](https://huggingface.co/wasabihu/xerj-bilingual-fin-law-384)** (MIT)<br>**[`wasabihu/VeriCorpus-Reranker-0.6B`](https://huggingface.co/wasabihu/VeriCorpus-Reranker-0.6B)** (Apache-2.0) | Bilingual finance/law 384-d embeddings and clean-room 0.6B cross-encoder reranker for local neural/hybrid retrieval. |
| **3. Read-Only Firewall** | **`wasabihu/kbwall`** *(this repo)* | ~1.5 MB air-gapped, read-only Rust MCP firewall enforcing secret confinement, FTS-projected batch RRF retrieval, and canonical `xerj://` evidence handles. |
| **4. Verification & Eval** | **[`wasabihu/claimcite`](https://github.com/wasabihu/claimcite)**<br>**[`wasabihu/vericorpus`](https://github.com/wasabihu/vericorpus)** | Zero-dependency citation & `xerj://` UTF-8 byte-span verifier + audit-grade statutory/financial/clinical corpora & CJK retrieval benchmarks. |

---

## Security & Attribution

- See [SECURITY.md](SECURITY.md) for the full threat model and security invariants.
- Embedded offline CJK Simplified↔Traditional and Pinyin lookup tables (`src/data/`) are derived from Unicode CLDR/Unihan data (Unicode-3.0 permissive license).
- Independent community project; not affiliated with or endorsed by The XERJ Authors or Elastic.

## Security Audits & Commercial Support

Need an independent security review for your SaaS, multi-tenant auth/RLS boundaries, local daemon, or AI/MCP agent stack? I offer **100% async written AppSec reviews** — starting with a **`$199` 48-hour single-surface trial check** (100% credited to Month 1), ongoing **`$299` / `$599/mo`** cancel-anytime guard, a **`$599` one-off deep audit** with merge-ready patches, or a **Free OSS Security Clinic** (zero calls): [wasabihu.github.io/blog/audit](https://wasabihu.github.io/blog/audit/) · [All open-source & commercial work](https://wasabihu.github.io/blog/work/).

## License

[MIT](LICENSE)

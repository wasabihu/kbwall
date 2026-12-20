# kbwall MCP installation

*For AI agents and developers connecting `kbwall` to an MCP client.*

`kbwall` is an air-gapped, strictly read-only `~1.5 MB` Rust MCP firewall (`#![forbid(unsafe_code)]`, zero Tokio, zero TLS) for local [`xerj`](https://github.com/xerj-org/xerj) and Elasticsearch-compatible knowledge bases. It exposes only 4 read-only tools (`kb_search`, `kb_def`, `kb_status`, optional `kb_read`) with `readOnlyHint: true`, `destructiveHint: false`, and `openWorldHint: false`, hot-reloads `kb.toml` fail-closed, and emits canonical `xerj://` byte-span URIs verified offline by [`claimcite`](https://github.com/wasabihu/claimcite).

## 1. Install Binary (macOS / Linux)

```bash
curl -fsSL https://raw.githubusercontent.com/wasabihu/kbwall/main/install.sh | sh
```

Or build from source (`Rust >= 1.88`):

```bash
cargo install --git https://github.com/wasabihu/kbwall
```

## 2. Initialize & Sync Local Sources

```bash
kbwall init
# Edit ~/.config/kbwall/kb.toml to add your folders under [[sources]]
kbwall check
kbwall sync
```

## 3. Connect MCP Client

```json
{
  "mcpServers": {
    "kbwall": {
      "command": "kbwall",
      "args": ["mcp"]
    }
  }
}
```

Or register via CLI:

```bash
kbwall setup
claude mcp add kbwall -- kbwall mcp
codex mcp add kbwall -- kbwall mcp
```

## Tools Exposed (Compile-Time Read-Only)

- `kb_search`: Search configured local KBs (`query` or batch `queries` 1..=6 with RRF fusion, `docs` / `code` / `all`, `bm25` / `hybrid`, domain `group` / `target`, optional `context_lines` 0..=25 under `kb_read` confinement) and return paths, line/page locators, snippets, and `xerj://` evidence handles.
- `kb_def`: Go-to-definition across indexed local codebases and opt-in reference SDKs (`symbol` or batch `symbols` 1..=8, optional `kind` / `lang` / `group` / `target` filters) returning multi-line AST signatures, deduplicated `file:start_line-end_line` locations, and `xerj://` evidence handles.
- `kb_status`: Inspect local search engine health, configured sources, and indexed passage counts.
- `kb_read`: Stream a bounded line slice from files inside configured KB roots (live canonicalization + `O_NOFOLLOW | O_NONBLOCK`; rejects symlinks, outside paths, binary files, and secret filenames like `.env` / `*.key` / `*.pem`).

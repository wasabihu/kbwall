# kbwall MCP installation

*For AI agents and developers connecting `kbwall` to an MCP client.*

`kbwall` is an air-gapped, strictly read-only `~1 MB` Rust MCP firewall (`#![forbid(unsafe_code)]`, zero Tokio, zero TLS) for local [`xerj`](https://github.com/xerj-org/xerj) and Elasticsearch-compatible knowledge bases. It exposes only 3 read-only tools (`kb_search`, `kb_status`, optional `kb_read`) with `readOnlyHint: true`, `destructiveHint: false`, and `openWorldHint: false`, and emits canonical `xerj://` byte-span URIs verified offline by [`claimcite`](https://github.com/wasabihu/claimcite).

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

- `kb_search`: Search configured local KBs (`docs` / `code` / `all`, `bm25` / `hybrid`, domain `group` / `target`) and return paths, line/page locators, snippets, and `xerj://` evidence handles.
- `kb_status`: Inspect local search engine health, configured sources, and indexed passage counts.
- `kb_read`: Read a bounded line slice from files inside configured KB roots (rejects symlinks, outside paths, and secret filenames like `.env` / `*.key` / `*.pem`).

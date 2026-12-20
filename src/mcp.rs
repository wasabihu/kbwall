use crate::config::{ConfigWatcher, KbConfig};
use crate::http_loopback::ReadOnlyHttpClient;
use crate::query::{
    execute_def_batch, execute_search_batch, fetch_status, fetch_status_fast,
    format_def_batch_text, format_search_text, format_status_text, DefRequest, EngineStatus,
    IndexRouter, SearchRequest, MAX_BATCH_QUERIES, MAX_BATCH_SYMBOLS,
};
use serde_json::{json, Value};
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::time::{Duration, Instant};

const MCP_STATUS_CACHE_TTL: Duration = Duration::from_secs(3);

const SERVER_NAME: &str = "kbwall";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_MCP_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_MCP_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_MCP_HEADERS: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FrameFormat {
    Ndjson,
    ContentLength,
}

pub(crate) fn tools_manifest(cfg: &KbConfig) -> Value {
    let mut group_enum: Vec<Value> = vec![Value::String("all".to_string())];
    for g in &cfg.groups {
        group_enum.push(Value::String(g.key.clone()));
    }
    let group_desc = if cfg.groups.is_empty() {
        "Optional domain group filter (or 'all')".to_string()
    } else {
        let pairs: Vec<String> = cfg
            .groups
            .iter()
            .map(|g| format!("{}({})", g.key, g.label))
            .collect();
        format!("Filter by group: all or {}", pairs.join(" / "))
    };

    let mut tools = vec![
        json!({
            "name": "kb_search",
            "description": "Search across configured local knowledge bases and projects (strictly read-only, loopback-only, multilingual with automatic offline CJK homophone/clause enhancement). Returns paths, line/page locators, canonical xerj:// evidence URIs (cite), and snippets. Default scope='docs' filters out test code and opt-in noisy groups.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Search keywords (any language; spaces separate multiple terms)"
                    },
                    "queries": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "minItems": 1,
                        "maxItems": MAX_BATCH_QUERIES,
                        "description": "Optional batch of 1-6 search queries executed concurrently and fused via Reciprocal Rank Fusion (RRF); may be used with or instead of 'query'"
                    },
                    "scope": {
                        "type": "string",
                        "enum": ["docs", "code", "all"],
                        "description": "docs=documents/PDF/Markdown only (default), code=source files only, all=both"
                    },
                    "group": {
                        "type": "string",
                        "enum": group_enum,
                        "description": group_desc
                    },
                    "target": {
                        "type": "string",
                        "description": "Optional single knowledge base key (inspect available keys via kb_status)"
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 15,
                        "description": "Max hits to return (1-15, default 6)"
                    },
                    "mode": {
                        "type": "string",
                        "enum": ["bm25", "hybrid"],
                        "description": "Retrieval mode (default: bm25; hybrid auto-falls back to bm25 if engine lacks vectors)"
                    },
                    "context_lines": {
                        "type": "integer",
                        "minimum": 0,
                        "maximum": 25,
                        "description": "Optional surrounding file lines (0-25, default 0) attached per hit via kb_read security confinement while preserving cite: xerj://"
                    }
                },
                "anyOf": [
                    { "required": ["query"] },
                    { "required": ["queries"] }
                ]
            },
            "annotations": {
                "title": "Search local knowledge bases",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "kb_def",
            "description": "Go-to-definition across indexed local codebases and opt-in reference SDKs (strictly read-only, loopback-only). Resolves exact symbol identifiers (e.g. 'execute_search', 'Sift::furnish') or capability phrases into multi-line AST signatures, exact file:start_line-end_line locations, and verifiable xerj:// evidence URIs. Pass group='deps' (or a specific target) to inspect opt-in reference SDKs before writing unfamiliar API calls.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "symbol": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Symbol identifier (e.g. 'build_autoindex_cmd', 'KbConfig::parse_toml') or short capability phrase"
                    },
                    "symbols": {
                        "type": "array",
                        "items": { "type": "string", "minLength": 1 },
                        "minItems": 1,
                        "maxItems": MAX_BATCH_SYMBOLS,
                        "description": "Optional batch of 1-8 symbol identifiers resolved concurrently; may be used with or instead of 'symbol'"
                    },
                    "kind": {
                        "type": "string",
                        "description": "Optional AST symbol kind filter (function, method, struct, class, enum, trait, interface, type, const, module)"
                    },
                    "lang": {
                        "type": "string",
                        "description": "Optional language filter (rust, python, typescript, javascript, go, c, cpp, java, swift, kotlin)"
                    },
                    "group": {
                        "type": "string",
                        "enum": group_enum,
                        "description": group_desc
                    },
                    "target": {
                        "type": "string",
                        "description": "Optional single knowledge base key (inspect available keys via kb_status)"
                    },
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 20,
                        "description": "Max definitions to return after location deduplication (1-20, default 5)"
                    }
                },
                "anyOf": [
                    { "required": ["symbol"] },
                    { "required": ["symbols"] }
                ]
            },
            "annotations": {
                "title": "Look up symbol definitions in indexed codebases",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
        json!({
            "name": "kb_status",
            "description": "Check local search engine health, configured knowledge base keys, domain groups, local folder paths, and indexed passage counts (read-only).",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": {
                "title": "Inspect local knowledge base status",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }),
    ];

    if cfg.allow_passage_read {
        tools.push(json!({
            "name": "kb_read",
            "description": format!(
                "Read a bounded slice of lines (max {}) from a file inside configured knowledge base directories (strictly read-only; rejects symlinks/paths outside roots and secret patterns like .env/*.key/*.pem).",
                cfg.max_read_lines
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string", "minLength": 1, "description": "Absolute file path returned by kb_search" },
                    "start_line": { "type": "integer", "minimum": 1, "maximum": 1_000_000, "description": "1-based start line (default: 1)" },
                    "end_line": { "type": "integer", "minimum": 1, "maximum": 1_000_000, "description": "1-based inclusive end line (clamped to security.max_read_lines)" }
                },
                "required": ["path"]
            },
            "annotations": {
                "title": "Read bounded lines from an indexed file",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        }));
    }

    Value::Array(tools)
}

struct McpRuntimeState {
    watcher: ConfigWatcher,
    last_gen: u64,
    client: ReadOnlyHttpClient,
    router: Option<IndexRouter>,
    status_cache: Option<(Instant, EngineStatus)>,
    enable_router: bool,
}

impl McpRuntimeState {
    fn new(cfg: KbConfig, enable_router: bool) -> Self {
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        let watcher = ConfigWatcher::new(cfg);
        let last_gen = watcher.generation();
        Self {
            watcher,
            last_gen,
            client,
            router: None,
            status_cache: None,
            enable_router,
        }
    }

    fn refresh_config(&mut self) {
        let _ = self.watcher.get_or_reload();
        let gen = self.watcher.generation();
        if gen != self.last_gen {
            self.last_gen = gen;
            self.router = None;
            self.status_cache = None;
            self.client = ReadOnlyHttpClient::new(self.watcher.current().endpoint.clone());
        }
    }

    fn ensure_router(&mut self, need_symbols: bool) {
        if !self.enable_router {
            return;
        }
        let cfg = self.watcher.current();
        let fresh = self
            .router
            .as_ref()
            .is_some_and(|r| r.is_fresh_for(cfg, need_symbols));
        if !fresh {
            self.router = IndexRouter::load_or_build(cfg, &self.client, need_symbols);
        }
    }

    fn cached_or_fresh_status(&mut self) -> EngineStatus {
        if let Some((ts, ref cached)) = self.status_cache {
            if ts.elapsed() < MCP_STATUS_CACHE_TTL {
                return cached.clone();
            }
        }
        let cfg = self.watcher.current();
        let st = fetch_status_fast(cfg, &self.client);
        self.status_cache = Some((Instant::now(), st.clone()));
        st
    }
}

fn parse_optional_bounded_usize(
    args: &Value,
    key: &str,
    min: u64,
    max: u64,
) -> Result<Option<usize>, String> {
    let Some(val) = args.get(key) else {
        return Ok(None);
    };
    let Some(n) = val.as_u64() else {
        if let Some(neg) = val.as_i64() {
            return Err(format!(
                "Parameter '{key}' must be an integer between {min} and {max} (got {neg})"
            ));
        }
        return Err(format!(
            "Parameter '{key}' must be an integer between {min} and {max}"
        ));
    };
    if n < min || n > max {
        return Err(format!(
            "Parameter '{key}' must be an integer between {min} and {max} (got {n})"
        ));
    }
    usize::try_from(n)
        .map(Some)
        .map_err(|_| format!("Parameter '{key}' is out of range ({min}..={max})"))
}

fn collect_batch_strings(
    args: &Value,
    single_key: &str,
    batch_key: &str,
    max_items: usize,
) -> Result<Vec<String>, String> {
    let mut items: Vec<String> = Vec::new();
    if let Some(val) = args.get(single_key) {
        let s = val
            .as_str()
            .ok_or_else(|| format!("Parameter '{single_key}' must be a string"))?
            .trim();
        if !s.is_empty() {
            items.push(s.to_string());
        }
    }
    if let Some(val) = args.get(batch_key) {
        let arr = val
            .as_array()
            .ok_or_else(|| format!("Parameter '{batch_key}' must be an array of strings"))?;
        if arr.is_empty() {
            return Err(format!(
                "Parameter '{batch_key}' must contain at least 1 non-empty string"
            ));
        }
        for entry in arr {
            let s = entry
                .as_str()
                .ok_or_else(|| format!("Every element of '{batch_key}' must be a string"))?
                .trim();
            if !s.is_empty() && !items.iter().any(|existing| existing == s) {
                items.push(s.to_string());
            }
        }
    }
    if items.is_empty() {
        return Err(format!(
            "Missing required non-empty parameter '{single_key}' (or '{batch_key}')"
        ));
    }
    if items.len() > max_items {
        return Err(format!(
            "Parameter '{batch_key}' exceeds maximum batch size of {max_items}"
        ));
    }
    Ok(items)
}

#[cfg(test)]
pub(crate) fn handle_jsonrpc_message(
    msg: &Value,
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
) -> Option<Value> {
    handle_jsonrpc_with_router(msg, cfg, client, None, None)
}

fn handle_jsonrpc_with_router(
    msg: &Value,
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    router: Option<&IndexRouter>,
    cached_status: Option<EngineStatus>,
) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    // Notifications (no id) must not produce a reply.
    let req_id = msg.get("id")?.clone();

    match method {
        "initialize" => {
            let client_proto = msg
                .pointer("/params/protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("2025-06-18");
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": client_proto,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION
                    }
                }
            }))
        }
        "ping" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {}
        })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": { "tools": tools_manifest(cfg) }
        })),
        "resources/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": { "resources": [] }
        })),
        "prompts/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": { "prompts": [] }
        })),
        "tools/call" => {
            let name = msg
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = msg
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            let (text, is_error) =
                match dispatch_tool(name, &args, cfg, client, router, cached_status) {
                    Ok(t) => (t, false),
                    Err(e) => (e, true),
                };
            Some(json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_error
                }
            }))
        }
        other => Some(json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": -32601,
                "message": format!("Method not found: {other}")
            }
        })),
    }
}

fn dispatch_tool(
    name: &str,
    args: &Value,
    cfg: &KbConfig,
    client: &ReadOnlyHttpClient,
    router: Option<&IndexRouter>,
    cached_status: Option<EngineStatus>,
) -> Result<String, String> {
    match name {
        "kb_search" => {
            let queries = collect_batch_strings(args, "query", "queries", MAX_BATCH_QUERIES)?;
            let scope = match args.get("scope") {
                None => cfg.default_scope.as_str(),
                Some(v) => match v.as_str() {
                    Some("docs") => "docs",
                    Some("code") => "code",
                    Some("all") => "all",
                    _ => {
                        return Err(
                            "Parameter 'scope' must be one of 'docs', 'code', or 'all'".to_string()
                        );
                    }
                },
            };
            let group = args
                .get("group")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "all");
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let limit = parse_optional_bounded_usize(args, "limit", 1, 15)?.unwrap_or(6);
            let mode = match args.get("mode") {
                None => "bm25",
                Some(v) => match v.as_str() {
                    Some("bm25") => "bm25",
                    Some("hybrid") => "hybrid",
                    _ => {
                        return Err(
                            "Parameter 'mode' must be one of 'bm25' or 'hybrid'".to_string()
                        );
                    }
                },
            };
            let context_lines =
                parse_optional_bounded_usize(args, "context_lines", 0, 25)?.unwrap_or(0);
            let include_non_default = group.is_some() || target.is_some();
            let first_q = queries.first().map_or("", String::as_str);

            let resp = execute_search_batch(
                cfg,
                client,
                &queries,
                &SearchRequest {
                    query: first_q,
                    target,
                    group,
                    scope,
                    include_non_default,
                    limit,
                    mode,
                    max_chars: 320,
                },
                context_lines,
                router,
            )?;
            Ok(format_search_text(&resp))
        }
        "kb_def" => {
            let symbols = collect_batch_strings(args, "symbol", "symbols", MAX_BATCH_SYMBOLS)?;
            let kind = args
                .get("kind")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let lang = args
                .get("lang")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let group = args
                .get("group")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "all");
            let target = args
                .get("target")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let limit = parse_optional_bounded_usize(args, "limit", 1, 20)?.unwrap_or(5);
            let include_non_default = group.is_some() || target.is_some();
            let first_sym = symbols.first().map_or("", String::as_str);

            let resps = execute_def_batch(
                cfg,
                client,
                &symbols,
                &DefRequest {
                    symbol: first_sym,
                    kind,
                    lang,
                    target,
                    group,
                    include_non_default,
                    limit,
                },
                router,
            )?;
            Ok(format_def_batch_text(&resps))
        }
        "kb_status" => {
            let st = cached_status.unwrap_or_else(|| fetch_status(cfg, client));
            Ok(format_status_text(&st))
        }
        "kb_read" => {
            let path_str = args
                .get("path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "Missing required parameter 'path'".to_string())?;
            let start_line =
                parse_optional_bounded_usize(args, "start_line", 1, 1_000_000)?.unwrap_or(1);
            let end_line = parse_optional_bounded_usize(args, "end_line", 1, 1_000_000)?;
            cfg.read_passage(Path::new(path_str), start_line, end_line)
        }
        other => Err(format!("Unknown read-only tool '{other}'")),
    }
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            return Ok(if out.is_empty() { None } else { Some(out) });
        }
        let nl_pos = avail.iter().position(|&b| b == b'\n');
        let take = nl_pos.map_or(avail.len(), |p| p + 1);
        if out.len().saturating_add(take) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("MCP input line exceeds {max_bytes}-byte safety cap"),
            ));
        }
        if let Some(chunk) = avail.get(..take) {
            out.extend_from_slice(chunk);
        }
        reader.consume(take);
        if nl_pos.is_some() {
            return Ok(Some(out));
        }
    }
}

fn trim_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn parse_header_line(line: &[u8]) -> Option<(&str, &str)> {
    let s = std::str::from_utf8(line).ok()?;
    let (k, v) = s.split_once(':')?;
    Some((k.trim(), v.trim()))
}

fn read_next_frame<R: BufRead>(reader: &mut R) -> io::Result<Option<(FrameFormat, Vec<u8>)>> {
    loop {
        let Some(line) = read_bounded_line(reader, MAX_MCP_FRAME_BYTES)? else {
            return Ok(None);
        };
        let trimmed = trim_ascii_ws(&line);
        if trimmed.is_empty() {
            continue;
        }

        let is_lsp_header = !trimmed.starts_with(b"{")
            && !trimmed.starts_with(b"[")
            && parse_header_line(trimmed).is_some_and(|(k, _)| {
                k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("content-type")
            });

        if !is_lsp_header {
            return Ok(Some((FrameFormat::Ndjson, trimmed.to_vec())));
        }

        let mut content_length: Option<usize> = None;
        if let Some((k, v)) = parse_header_line(trimmed) {
            if k.eq_ignore_ascii_case("content-length") {
                let parsed = v.parse::<usize>().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "Invalid Content-Length value")
                })?;
                content_length = Some(parsed);
            }
        }

        let mut header_count = 1usize;
        loop {
            let Some(hdr_line) = read_bounded_line(reader, MAX_MCP_HEADER_LINE_BYTES)? else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Unexpected EOF inside MCP Content-Length headers",
                ));
            };
            let hdr_trimmed = trim_ascii_ws(&hdr_line);
            if hdr_trimmed.is_empty() {
                break;
            }
            header_count += 1;
            if header_count > MAX_MCP_HEADERS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Too many MCP frame headers",
                ));
            }
            if let Some((k, v)) = parse_header_line(hdr_trimmed) {
                if k.eq_ignore_ascii_case("content-length") {
                    let parsed = v.parse::<usize>().map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "Invalid Content-Length value")
                    })?;
                    if let Some(prev) = content_length {
                        if prev != parsed {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "Conflicting Content-Length headers",
                            ));
                        }
                    }
                    content_length = Some(parsed);
                }
            }
        }

        let len = content_length.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "Missing Content-Length header")
        })?;
        if len == 0 || len > MAX_MCP_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("MCP Content-Length {len} out of bounds (1..={MAX_MCP_FRAME_BYTES})"),
            ));
        }

        let mut body = vec![0u8; len];
        reader.read_exact(&mut body)?;
        return Ok(Some((FrameFormat::ContentLength, body)));
    }
}

fn write_frame<W: Write>(out: &mut W, fmt: FrameFormat, encoded: &str) -> io::Result<()> {
    match fmt {
        FrameFormat::Ndjson => writeln!(out, "{encoded}")?,
        FrameFormat::ContentLength => {
            write!(out, "Content-Length: {}\r\n\r\n{encoded}", encoded.len())?;
        }
    }
    out.flush()
}

fn serve_io_watched<R: BufRead, W: Write>(
    reader: &mut R,
    out: &mut W,
    state: &mut McpRuntimeState,
) {
    loop {
        match read_next_frame(reader) {
            Ok(Some((fmt, payload))) => {
                let msg: Value = match serde_json::from_slice(&payload) {
                    Ok(v) => v,
                    Err(e) => {
                        let err_resp = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32700, "message": format!("Parse error: {e}") }
                        });
                        if let Ok(encoded) = serde_json::to_string(&err_resp) {
                            if write_frame(out, fmt, &encoded).is_err() {
                                break;
                            }
                        }
                        continue;
                    }
                };
                state.refresh_config();
                let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                let tool_name = msg
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let cached_status = if method == "tools/call" && tool_name == "kb_status" {
                    Some(state.cached_or_fresh_status())
                } else {
                    if method == "tools/call" && tool_name == "kb_search" {
                        state.ensure_router(false);
                    } else if method == "tools/call" && tool_name == "kb_def" {
                        state.ensure_router(true);
                    }
                    None
                };
                let cfg = state.watcher.current();
                if let Some(resp) = handle_jsonrpc_with_router(
                    &msg,
                    cfg,
                    &state.client,
                    state.router.as_ref(),
                    cached_status,
                ) {
                    if let Ok(encoded) = serde_json::to_string(&resp) {
                        if write_frame(out, fmt, &encoded).is_err() {
                            break;
                        }
                    }
                }
            }
            Ok(None) => break,
            Err(e) => {
                if e.kind() == io::ErrorKind::InvalidData {
                    let err_resp = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32700, "message": format!("Framing error: {e}") }
                    });
                    if let Ok(encoded) = serde_json::to_string(&err_resp) {
                        drop(write_frame(out, FrameFormat::Ndjson, &encoded));
                    }
                }
                break;
            }
        }
    }
}

#[cfg(test)]
fn serve_io<R: BufRead, W: Write>(
    reader: &mut R,
    out: &mut W,
    cfg: &KbConfig,
    _client: &ReadOnlyHttpClient,
) {
    let mut state = McpRuntimeState::new(cfg.clone(), false);
    serve_io_watched(reader, out, &mut state);
}

pub(crate) fn run_stdio_server(cfg: &KbConfig) -> i32 {
    let mut state = McpRuntimeState::new(cfg.clone(), true);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut out = io::BufWriter::new(stdout.lock());
    serve_io_watched(&mut reader, &mut out, &mut state);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs};

    fn sample_cfg(allow_read: bool) -> KbConfig {
        KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:9200"

[security]
allow_passage_read = {allow_read}

[[sources]]
key = "notes"
name = "Notes"
path = "/tmp"
prefix = "kb-notes"
group = "notes"
"#
            ),
            Path::new("test.toml"),
        )
        .unwrap()
    }

    #[test]
    fn exposes_only_read_only_tools_and_never_write_or_feedback_tools() {
        let cfg = sample_cfg(true);
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        let list = handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            &cfg,
            &client,
        )
        .unwrap();
        let tools_arr = list
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .unwrap();
        let names: Vec<&str> = tools_arr
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(names, vec!["kb_search", "kb_def", "kb_status", "kb_read"]);
        for tool in tools_arr {
            assert_eq!(
                tool.pointer("/annotations/readOnlyHint")
                    .and_then(Value::as_bool),
                Some(true)
            );
            assert_eq!(
                tool.pointer("/annotations/destructiveHint")
                    .and_then(Value::as_bool),
                Some(false)
            );
            assert_eq!(
                tool.pointer("/annotations/openWorldHint")
                    .and_then(Value::as_bool),
                Some(false)
            );
        }
        assert!(!names.contains(&"xerj_field_report"));
        assert!(!names.contains(&"kb_delete"));

        let cfg_no_read = sample_cfg(false);
        let list2 = handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            &cfg_no_read,
            &client,
        )
        .unwrap();
        let names2: Vec<&str> = list2
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(names2, vec!["kb_search", "kb_def", "kb_status"]);
    }

    #[test]
    fn rejects_empty_query_and_unknown_tools_fail_closed() {
        let cfg = sample_cfg(true);
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
        let resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc":"2.0","id":3,"method":"tools/call",
                "params":{"name":"kb_search","arguments":{"query":"   "}}
            }),
            &cfg,
            &client,
        )
        .unwrap();
        assert_eq!(
            resp.pointer("/result/isError").and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn supports_both_content_length_and_ndjson_stdio_framing() {
        let cfg = sample_cfg(true);
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());

        // 1) Content-Length framed messages without trailing newlines.
        let req1 = r#"{"jsonrpc":"2.0","id":10,"method":"ping"}"#;
        let req2 = r#"{"jsonrpc":"2.0","id":11,"method":"tools/list"}"#;
        let wire = format!(
            "Content-Length: {}\r\nContent-Type: application/vscode-jsonrpc; charset=utf-8\r\n\r\n{}Content-Length: {}\r\n\r\n{}",
            req1.len(),
            req1,
            req2.len(),
            req2
        );
        let mut reader = io::Cursor::new(wire.into_bytes());
        let mut out_buf = Vec::new();
        serve_io(&mut reader, &mut out_buf, &cfg, &client);

        let mut resp_reader = io::Cursor::new(out_buf);
        let (f1, b1) = read_next_frame(&mut resp_reader).unwrap().unwrap();
        let (f2, b2) = read_next_frame(&mut resp_reader).unwrap().unwrap();
        assert_eq!(f1, FrameFormat::ContentLength);
        assert_eq!(f2, FrameFormat::ContentLength);
        let v1: Value = serde_json::from_slice(&b1).unwrap();
        let v2: Value = serde_json::from_slice(&b2).unwrap();
        assert_eq!(v1.get("id").and_then(Value::as_u64), Some(10));
        assert_eq!(v2.get("id").and_then(Value::as_u64), Some(11));

        // 2) NDJSON framing.
        let nd = format!("{req1}\n");
        let mut nd_reader = io::Cursor::new(nd.into_bytes());
        let mut nd_out = Vec::new();
        serve_io(&mut nd_reader, &mut nd_out, &cfg, &client);
        let nd_str = String::from_utf8(nd_out).unwrap();
        assert!(!nd_str.starts_with("Content-Length:"));
        let v3: Value = serde_json::from_str(nd_str.trim()).unwrap();
        assert_eq!(v3.get("id").and_then(Value::as_u64), Some(10));
    }

    #[test]
    fn kb_search_mcp_emits_canonical_xerj_evidence_uri_over_loopback() {
        use std::net::{Shutdown, TcpListener};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let body_text = "# Rust Playbook\n\nZero unsafe and zero unwrap in production paths.";
        let passage_start = body_text.find("Zero unsafe").unwrap();
        let passage_end = body_text.len();
        let mock_resp = json!({
            "took": 2,
            "hits": {
                "total": { "value": 1, "relation": "eq" },
                "hits": [{
                    "_index": "kb-notes-docs",
                    "_id": "doc-42",
                    "_score": 12.345,
                    "_source": {
                        "ax_path": "rust.md",
                        "ax_format": "md",
                        "title": "Rust Playbook",
                        "body": body_text
                    },
                    "fields": {
                        "_passage": [{
                            "field": "body",
                            "ordinal": 0,
                            "start_offset": passage_start,
                            "end_offset": passage_end,
                            "text": "Zero unsafe and zero unwrap in production paths."
                        }]
                    }
                }]
            }
        })
        .to_string();

        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let req = crate::http_loopback::drain_http_request(&mut sock);
            assert!(
                req.starts_with(b"POST /kb-notes-*/_search"),
                "unexpected request: {}",
                String::from_utf8_lossy(&req)
            );
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mock_resp}",
                mock_resp.len()
            );
            sock.write_all(http.as_bytes()).unwrap();
            sock.flush().unwrap();
            drop(sock.shutdown(Shutdown::Write));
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
group = "notes"
"#
            ),
            Path::new("test.toml"),
        )
        .unwrap();
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());

        let resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "kb_search",
                    "arguments": { "query": "Zero unsafe", "target": "notes" }
                }
            }),
            &cfg,
            &client,
        )
        .unwrap();
        srv.join().unwrap();

        assert_eq!(
            resp.pointer("/result/isError").and_then(Value::as_bool),
            Some(false),
            "unexpected error response: {resp}"
        );
        let text = resp
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();
        let expected_cite =
            format!("cite: xerj://kb-notes-docs/doc-42#b={passage_start}-{passage_end}&f=body");
        assert!(text.contains(&expected_cite), "missing cite in:\n{text}");
        let expected_path = format!("path: {}", Path::new("/tmp").join("rust.md").display());
        assert!(text.contains(&expected_path), "missing path in:\n{text}");
        assert!(text.contains("snippet: Zero unsafe and zero unwrap in production paths."));
        assert!(!text.contains("127.0.0.1"));
    }

    #[test]
    fn negative_control_kb_read_toggle_blocks_direct_tool_call_and_secret_paths() {
        let tmp = env::temp_dir().join(format!("kbwall_mcp_neg_{}", std::process::id()));
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&tmp).unwrap();
        let good = tmp.join("note.md");
        fs::write(&good, "line one\nline two\n").unwrap();
        let secret = tmp.join("prod.env");
        fs::write(&secret, "API_KEY=do_not_leak\n").unwrap();

        let make_cfg = |allow_read: bool| {
            KbConfig::parse_toml(
                &format!(
                    r#"
[engine]
url = "http://127.0.0.1:9200"

[security]
allow_passage_read = {allow_read}

[[sources]]
key = "notes"
name = "Notes"
path = "{}"
prefix = "kb-notes"
group = "notes"
"#,
                    tmp.display().to_string().replace('\\', "\\\\")
                ),
                Path::new("mcp_ctrl.toml"),
            )
            .unwrap()
        };

        let call_read = |cfg: &KbConfig, target: &Path| {
            let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());
            handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 42,
                    "method": "tools/call",
                    "params": {
                        "name": "kb_read",
                        "arguments": {
                            "path": target.display().to_string(),
                            "start_line": 1,
                            "end_line": 5
                        }
                    }
                }),
                cfg,
                &client,
            )
            .unwrap()
        };

        // Control 1: allow_passage_read = true allows reading normal file, blocks built-in secret.
        let cfg_on = make_cfg(true);
        let ok_resp = call_read(&cfg_on, &good);
        assert_eq!(
            ok_resp.pointer("/result/isError").and_then(Value::as_bool),
            Some(false)
        );
        assert!(ok_resp
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap()
            .contains("line one"));

        let secret_resp = call_read(&cfg_on, &secret);
        assert_eq!(
            secret_resp
                .pointer("/result/isError")
                .and_then(Value::as_bool),
            Some(true),
            "kb_read must refuse built-in secret file even when allow_passage_read=true"
        );

        // Control 2: allow_passage_read = false MUST block direct `tools/call("kb_read")`,
        // not merely hide it from `tools/list`.
        let cfg_off = make_cfg(false);
        let denied_resp = call_read(&cfg_off, &good);
        assert_eq!(
            denied_resp
                .pointer("/result/isError")
                .and_then(Value::as_bool),
            Some(true),
            "direct kb_read tool call must fail closed when allow_passage_read=false"
        );

        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn kb_search_mcp_e2e_surfaces_sanitized_zero_hits_reason_and_blocks_leaks() {
        use std::net::{Shutdown, TcpListener};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        // 4 sequential mock HTTP responses over loopback:
        // 1) 0-hit verified rc.105 payload with node-wide prefix leak + disallowed closest + allowed candidate
        // 2) 0-hit verified live HTTP `_xerj.hints` `unknown_value` on allowed `kb-notes-*` (genuine mismatch: md, txt only)
        // 3) 0-hit payload tainted by secret token + malformed `zero_hits_reason`
        // 4) non-zero hit response carrying `_xerj.hints` + bogus `zero_hits_reason` (must be omitted!)
        // 5) 0-hit false-positive `ax_format` `unknown_value` under `scope="code"` when sample contains `js` (must be suppressed!)
        let responses = vec![
            json!({
                "took": 1,
                "hits": { "total": { "value": 0, "relation": "eq" }, "max_score": null, "hits": [] },
                "zero_hits_reason": "no_index",
                "zero_hits_hint": "no index matches kb-notes-* — this is not a search result; prefixes on this node: aikb, kb-inbox, kb-notes, secret-vault (19 more); closest: secret-vault (search it with prefix \"secret-vault\")",
                "_xerj": {
                    "hints": [{
                        "code": "zero_hits",
                        "reason": "no index matches kb-notes-* — this is not a search result; prefixes on this node: aikb, kb-inbox, kb-notes, secret-vault (19 more); closest: kb-notes (search it with prefix \"kb-notes\")",
                        "candidates": ["kb-notes-docs", "kb-inbox-docs", "secret-vault-docs"]
                    }]
                }
            })
            .to_string(),
            json!({
                "_xerj": {
                    "hints": [{
                        "code": "unknown_value",
                        "reason": "no results: `ax_format` has no value `rs` in `kb-notes-*`. Values seen in a sample of this index include: md, txt. For the complete set, aggregate on the field."
                    }]
                },
                "took": 2,
                "hits": { "total": { "value": 0, "relation": "eq" }, "max_score": null, "hits": [] }
            })
            .to_string(),
            json!({
                "took": 1,
                "hits": { "total": { "value": 0, "relation": "eq" }, "max_score": null, "hits": [] },
                "zero_hits_reason": 99999,
                "zero_hits_hint": format!(
                    "no results in `kb-notes-*`; sample: {}-proj-SUPERSECRET1234567890, API_KEY=leaked",
                    "sk"
                )
            })
            .to_string(),
            json!({
                "_xerj": {
                    "hints": [{
                        "reason": "this response carried about 23000 bytes of `_source` across 1 hit(s)"
                    }]
                },
                "zero_hits_reason": "no_match",
                "took": 3,
                "hits": {
                    "total": { "value": 1, "relation": "eq" },
                    "hits": [{
                        "_index": "kb-notes-docs",
                        "_id": "doc-1",
                        "_score": 8.0,
                        "_source": {
                            "ax_path": "guide.md",
                            "ax_format": "md",
                            "title": "Guide",
                            "body": "Valid hit text"
                        }
                    }]
                }
            })
            .to_string(),
            json!({
                "_xerj": {
                    "hints": [{
                        "code": "unknown_value",
                        "reason": "no results: `ax_format` has no value `py` in `kb-notes-*`. Values seen in a sample of this index include: html, js, md, txt. For the complete set, aggregate on the field."
                    }]
                },
                "took": 2,
                "hits": { "total": { "value": 0, "relation": "eq" }, "max_score": null, "hits": [] }
            })
            .to_string(),
        ];

        let srv = thread::spawn(move || {
            for body in responses {
                let (mut sock, _) = listener.accept().unwrap();
                let req = crate::http_loopback::drain_http_request(&mut sock);
                assert!(
                    req.starts_with(b"POST /kb-notes-*/_search"),
                    "unexpected request: {}",
                    String::from_utf8_lossy(&req)
                );
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(http.as_bytes()).unwrap();
                sock.flush().unwrap();
                drop(sock.shutdown(Shutdown::Write));
            }
        });

        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"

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
"#
            ),
            Path::new("e2e_zero.toml"),
        )
        .unwrap();
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());

        let call_search = |id: u64, scope: &str| {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": "kb_search",
                        "arguments": { "query": "missingterm", "target": "notes", "scope": scope }
                    }
                }),
                &cfg,
                &client,
            )
            .unwrap();
            assert_eq!(
                resp.pointer("/result/isError").and_then(Value::as_bool),
                Some(false),
                "unexpected error response for id={id}: {resp}"
            );
            resp.pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .unwrap()
                .to_string()
        };

        // Case 1: sanitized `no_index` + allowed suggestions only; zero disallowed prefix leakage.
        let t1 = call_search(101, "docs");
        assert!(t1.contains("zero_hits_reason: no_index"), "got:\n{t1}");
        assert!(t1.contains("kb-notes"), "got:\n{t1}");
        assert!(t1.contains("suggested_prefixes: kb-notes"), "got:\n{t1}");
        for forbidden in ["aikb", "kb-inbox", "secret-vault", "19 more", "127.0.0.1"] {
            assert!(
                !t1.contains(forbidden),
                "forbidden token '{forbidden}' leaked into MCP output:\n{t1}"
            );
        }

        // Case 2: live HTTP `unknown_value` surfaces cleanly through MCP.
        let t2 = call_search(102, "code");
        assert!(t2.contains("zero_hits_reason: unknown_value"), "got:\n{t2}");
        assert!(
            t2.contains("`ax_format` has no value `rs` in `kb-notes-*`"),
            "got:\n{t2}"
        );

        // Case 3: malformed `zero_hits_reason` + secret-bearing hint degrades cleanly with zero leak.
        let t3 = call_search(103, "docs");
        assert!(t3.contains("No matches found"), "got:\n{t3}");
        assert!(!t3.contains("zero_hits_reason"), "got:\n{t3}");
        assert!(!t3.contains("sk-proj-"), "got:\n{t3}");
        assert!(!t3.contains("API_KEY"), "got:\n{t3}");

        // Case 4: non-zero hit response completely omits `zero_hits_reason`.
        let t4 = call_search(104, "docs");
        assert!(t4.contains("Valid hit text"), "got:\n{t4}");
        assert!(!t4.contains("zero_hits_reason"), "got:\n{t4}");
        assert!(!t4.contains("23000 bytes"), "got:\n{t4}");

        // Case 5: false-positive `ax_format` `unknown_value` under `scope="code"` when sample has `js` is suppressed.
        let t5 = call_search(105, "code");
        assert!(t5.contains("No matches found"), "got:\n{t5}");
        assert!(!t5.contains("zero_hits_reason"), "got:\n{t5}");
        assert!(!t5.contains("ax_format"), "got:\n{t5}");

        srv.join().unwrap();
    }

    #[test]
    fn mcp_kb_def_end_to_end_and_negative_controls() {
        use std::net::{Shutdown, TcpListener};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let expected_paths = [
            "/kb-code-*/_search",
            "/kb-deps-*/_search",
            "/kb-code-*/_search",
        ];
        let responses = vec![
            json!({
                "took": 5,
                "hits": {
                    "total": { "value": 2, "relation": "eq" },
                    "hits": [
                        {
                            "_index": "kb-code-docs",
                            "_id": "blocked-sec",
                            "_score": 250.0,
                            "_source": {
                                "ax_path": "secret_tokens.rs",
                                "ax_format": "rs",
                                "name": "furnish",
                                "start_line": 1,
                                "code": "const TOKEN: &str = \"leak\";"
                            }
                        },
                        {
                            "_index": "kb-code-docs",
                            "_id": "ok-def",
                            "_score": 180.0,
                            "_source": {
                                "ax_path": "src/sift.rs",
                                "ax_format": "rs",
                                "ax_locator": "code:42:furnish",
                                "name": "furnish",
                                "kind": "function",
                                "language": "rust",
                                "start_line": 42,
                                "end_line": 50,
                                "code": "pub fn furnish(width: usize, depth: usize) -> Self"
                            }
                        }
                    ]
                }
            })
            .to_string(),
            json!({
                "took": 4,
                "hits": {
                    "total": { "value": 1, "relation": "eq" },
                    "hits": [{
                        "_index": "kb-deps-docs",
                        "_id": "sdk-def",
                        "_score": 190.0,
                        "_source": {
                            "ax_path": "packages/sandbox/src/index.ts",
                            "ax_format": "ts",
                            "ax_locator": "code:88:getSandbox",
                            "name": "getSandbox",
                            "kind": "function",
                            "language": "typescript",
                            "start_line": 88,
                            "end_line": 96,
                            "code": "export function getSandbox(ns: DurableObjectNamespace, id: string): Sandbox"
                        }
                    }]
                }
            })
            .to_string(),
            json!({
                "took": 2,
                "hits": { "total": { "value": 0, "relation": "eq" }, "hits": [] },
                "_xerj": {
                    "hints": [{
                        "code": "zero_hits",
                        "reason": format!(
                            "no results in `kb-code-*`; prefixes on this node: kb-code, kb-deps, secret-vault; token={}-ant-api03-1234567890abcdef",
                            "sk"
                        ),
                        "candidates": ["kb-code-docs", "kb-deps-docs", "secret-vault-docs"]
                    }]
                }
            })
            .to_string(),
        ];

        let srv = thread::spawn(move || {
            for (idx, (body, expected)) in responses.into_iter().zip(expected_paths).enumerate() {
                let (mut sock, _) = listener.accept().unwrap();
                let req = crate::http_loopback::drain_http_request(&mut sock);
                let req_head = String::from_utf8_lossy(&req);
                assert!(
                    req_head.starts_with(&format!("POST {expected}")),
                    "call {idx} expected POST {expected}, got: {req_head}"
                );
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(http.as_bytes()).unwrap();
                sock.flush().unwrap();
                drop(sock.shutdown(Shutdown::Write));
            }
        });

        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"

[[groups]]
key = "code"
label = "Code"

[[groups]]
key = "deps"
label = "Reference SDKs"

[[sources]]
key = "core"
name = "Core"
path = "/tmp"
prefix = "kb-code"
group = "code"
default_included = true

[[sources]]
key = "deps_sandbox"
name = "Sandbox SDK"
path = "/tmp"
prefix = "kb-deps"
group = "deps"
default_included = false
"#
            ),
            Path::new("e2e_def.toml"),
        )
        .unwrap();
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());

        // Verify tools/list advertises `kb_def` as read-only and closed-world.
        let list_resp = handle_jsonrpc_message(
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            &cfg,
            &client,
        )
        .unwrap();
        let tools = list_resp
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .unwrap();
        let kb_def_tool = tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some("kb_def"))
            .expect("tools/list must include kb_def");
        assert_eq!(
            kb_def_tool
                .pointer("/annotations/readOnlyHint")
                .and_then(Value::as_bool),
            Some(true)
        );

        // 1) Default `kb_def` hits ONLY `kb-code-*` (opt-in `kb-deps-*` isolated) and filters secret file.
        let r1 = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "kb_def",
                    "arguments": { "symbol": "Sift::furnish", "kind": "fn", "lang": "rs" }
                }
            }),
            &cfg,
            &client,
        )
        .unwrap();
        let t1 = r1
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();
        let expected_sift = Path::new("/tmp").join("src/sift.rs");
        assert!(t1.contains("furnish [function · rust]"), "got:\n{t1}");
        assert!(
            t1.contains(&format!("path: {}:42-50", expected_sift.display())),
            "got:\n{t1}"
        );
        assert!(!t1.contains("secret_tokens"), "got:\n{t1}");

        // 2) Opt-in `group = "deps"` explicitly routes to `kb-deps-*`.
        let r2 = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "kb_def",
                    "arguments": { "symbol": "getSandbox", "group": "deps", "lang": "ts" }
                }
            }),
            &cfg,
            &client,
        )
        .unwrap();
        let t2 = r2
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();
        assert!(
            t2.contains("getSandbox [function · typescript]"),
            "got:\n{t2}"
        );
        assert!(
            t2.contains("packages/sandbox/src/index.ts:88-96"),
            "got:\n{t2}"
        );

        // 3) Zero-hits fail-closed sanitization drops secret tokens and unconfigured prefixes.
        let r3 = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "kb_def",
                    "arguments": { "symbol": "MissingType" }
                }
            }),
            &cfg,
            &client,
        )
        .unwrap();
        let t3 = r3
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();
        assert!(t3.contains("No definitions found"), "got:\n{t3}");
        assert!(!t3.contains("secret-vault"), "got:\n{t3}");
        assert!(!t3.contains("kb-deps"), "got:\n{t3}");
        assert!(!t3.contains("ant-api03"), "got:\n{t3}");

        srv.join().unwrap();
    }

    #[test]
    fn mcp_batch_queries_symbols_context_lines_and_hot_reload_fail_closed() {
        use std::net::{Shutdown, TcpListener};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::thread;

        let tmp = env::temp_dir().join(format!("kbwall_mcp_p1_{}", std::process::id()));
        drop(fs::remove_dir_all(&tmp));
        fs::create_dir_all(&tmp).unwrap();
        let src_dir = tmp.join("repo");
        fs::create_dir_all(&src_dir).unwrap();
        let safe_rs = src_dir.join("lib.rs");
        fs::write(
            &safe_rs,
            "// header\npub fn alpha() -> u32 {\n    42\n}\n// footer\n",
        )
        .unwrap();
        let secret_env = src_dir.join(".env");
        fs::write(&secret_env, "SECRET_TOKEN=never_leak\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let status_hits = Arc::new(AtomicUsize::new(0));
        let status_hits_srv = Arc::clone(&status_hits);

        // Mock loopback handles:
        // - 2 concurrent batch `kb_search` requests + 2 concurrent batch `kb_def` requests + 1 `kb_status` request
        let srv = thread::spawn(move || {
            for _ in 0..5 {
                let (mut sock, _) = listener.accept().unwrap();
                let req = crate::http_loopback::drain_http_request(&mut sock);
                let req_str = String::from_utf8_lossy(&req);
                let body = if req_str.starts_with("GET /_cat/indices") {
                    status_hits_srv.fetch_add(1, Ordering::SeqCst);
                    r#"[{"index":"kb-repo-docs","docs.count":"17"}]"#.to_string()
                } else {
                    json!({
                        "took": 1,
                        "hits": {
                            "total": { "value": 1, "relation": "eq" },
                            "hits": [{
                                "_index": "kb-repo-docs",
                                "_id": "doc-alpha",
                                "_score": 15.0,
                                "_source": {
                                    "ax_path": "lib.rs",
                                    "ax_format": "rs",
                                    "ax_locator": "code:2:alpha",
                                    "title": "alpha",
                                    "name": "alpha",
                                    "kind": "function",
                                    "language": "rust",
                                    "start_line": 2,
                                    "end_line": 4,
                                    "code": "pub fn alpha() -> u32"
                                },
                                "fields": {
                                    "_passage": [{
                                        "field": "code",
                                        "start_offset": 0,
                                        "end_offset": 21,
                                        "text": "pub fn alpha() -> u32"
                                    }]
                                }
                            }]
                        }
                    })
                    .to_string()
                };
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(http.as_bytes()).unwrap();
                drop(sock.shutdown(Shutdown::Write));
            }
        });

        let cfg_path = tmp.join("kb.toml");
        let write_toml = |allow_read: bool, extra: &str| {
            let content = format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"

[security]
allow_passage_read = {allow_read}

[[sources]]
key = "repo"
name = "Repo"
path = "{}"
prefix = "kb-repo"
{extra}
"#,
                src_dir.display().to_string().replace('\\', "\\\\")
            );
            fs::write(&cfg_path, content).unwrap();
        };
        write_toml(true, "");

        let initial_cfg = KbConfig::load_from_path(&cfg_path).unwrap();
        let client = ReadOnlyHttpClient::new(initial_cfg.endpoint.clone());

        // 1) Batch `queries: ["alpha", "alpha u32"]` + `context_lines: 1` fuses via RRF, attaches context, preserves `cite: xerj://`.
        let search_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 201,
                "method": "tools/call",
                "params": {
                    "name": "kb_search",
                    "arguments": {
                        "queries": ["alpha", "alpha u32"],
                        "scope": "code",
                        "context_lines": 1
                    }
                }
            }),
            &initial_cfg,
            &client,
        )
        .unwrap();
        let search_txt = search_resp
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();
        assert!(search_txt.contains("cite: xerj://kb-repo-docs/doc-alpha#b=0-21&f=code"));
        assert!(search_txt.contains("context:"));
        assert!(search_txt.contains("1 | // header"));
        assert!(search_txt.contains("3 |     42"));

        // 2) Batch `symbols: ["alpha", "Repo::alpha"]` resolves concurrently.
        let def_resp = handle_jsonrpc_message(
            &json!({
                "jsonrpc": "2.0",
                "id": 202,
                "method": "tools/call",
                "params": {
                    "name": "kb_def",
                    "arguments": {
                        "symbols": ["alpha", "Repo::alpha"]
                    }
                }
            }),
            &initial_cfg,
            &client,
        )
        .unwrap();
        let def_txt = def_resp
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap();
        assert!(def_txt.contains("=== Symbol: alpha ==="));
        assert!(def_txt.contains("=== Symbol: Repo::alpha ==="));

        // 3) `serve_io_watched`: 3s TTL `kb_status` cache + live `ConfigWatcher` hot-reload + fail-closed invalid config!
        let mut state = McpRuntimeState::new(initial_cfg, false);
        let run_frame = |st: &mut McpRuntimeState, req: &Value| -> Value {
            let line = format!("{}\n", serde_json::to_string(req).unwrap());
            let mut r = io::Cursor::new(line.into_bytes());
            let mut w = Vec::new();
            serve_io_watched(&mut r, &mut w, st);
            let out_s = String::from_utf8(w).expect("MCP stdout must be valid UTF-8 JSON-RPC");
            serde_json::from_str(out_s.trim()).expect("MCP stdout must contain ONLY valid JSON-RPC")
        };

        let st1 = run_frame(
            &mut state,
            &json!({"jsonrpc":"2.0","id":301,"method":"tools/call","params":{"name":"kb_status","arguments":{}}}),
        );
        let st2 = run_frame(
            &mut state,
            &json!({"jsonrpc":"2.0","id":302,"method":"tools/call","params":{"name":"kb_status","arguments":{}}}),
        );
        assert!(st1
            .pointer("/result/content/0/text")
            .and_then(Value::as_str)
            .unwrap()
            .contains("17 docs"));
        assert_eq!(
            st1.pointer("/result/content/0/text"),
            st2.pointer("/result/content/0/text")
        );
        assert_eq!(
            status_hits.load(Ordering::SeqCst),
            1,
            "second kb_status within 3s TTL must serve from snapshot cache"
        );

        // Hot-reload to `allow_passage_read = false` (ensure length changes so stat gate triggers immediately).
        write_toml(false, "# disable passage read via hot reload\n");
        let read_after_reload = run_frame(
            &mut state,
            &json!({
                "jsonrpc":"2.0","id":303,"method":"tools/call",
                "params":{"name":"kb_read","arguments":{"path": safe_rs.display().to_string()}}
            }),
        );
        assert_eq!(
            read_after_reload
                .pointer("/result/isError")
                .and_then(Value::as_bool),
            Some(true),
            "hot-reloaded allow_passage_read=false must immediately block kb_read"
        );

        // Corrupt / flag-injected config (`--evil` prefix) MUST fail closed, preserving `allow_passage_read=false`
        // and emitting ZERO non-JSON-RPC bytes onto MCP stdout!
        fs::write(
            &cfg_path,
            "[engine]\nurl = \"http://127.0.0.1:9200\"\n[[sources]]\nkey = \"bad\"\nname = \"Bad\"\npath = \"/tmp\"\nprefix = \"--evil\"\n",
        )
        .unwrap();
        let read_after_bad_reload = run_frame(
            &mut state,
            &json!({
                "jsonrpc":"2.0","id":304,"method":"tools/call",
                "params":{"name":"kb_read","arguments":{"path": safe_rs.display().to_string()}}
            }),
        );
        assert_eq!(
            read_after_bad_reload
                .pointer("/result/isError")
                .and_then(Value::as_bool),
            Some(true),
            "malformed/unsafe hot-reload must fail closed keeping previous firewall"
        );

        srv.join().unwrap();
        drop(fs::remove_dir_all(&tmp));
    }

    #[test]
    fn p2_6_mcp_validation_rejects_invalid_context_lines_and_matches_tools_schema() {
        let cfg = sample_cfg(true);
        let client = ReadOnlyHttpClient::new(cfg.endpoint.clone());

        // 1) Inspect `tools/list` schema for minItems/maxItems, integer bounds, and anyOf.
        let list = handle_jsonrpc_message(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            &cfg,
            &client,
        )
        .expect("tools/list");
        let tools = list
            .pointer("/result/tools")
            .and_then(Value::as_array)
            .expect("tools array");
        let kb_search = tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some("kb_search"))
            .expect("kb_search tool");
        assert_eq!(
            kb_search.pointer("/inputSchema/properties/queries/minItems"),
            Some(&json!(1))
        );
        assert_eq!(
            kb_search.pointer("/inputSchema/properties/queries/maxItems"),
            Some(&json!(MAX_BATCH_QUERIES))
        );
        assert_eq!(
            kb_search.pointer("/inputSchema/properties/context_lines/minimum"),
            Some(&json!(0))
        );
        assert_eq!(
            kb_search.pointer("/inputSchema/properties/context_lines/maximum"),
            Some(&json!(25))
        );
        assert_eq!(
            kb_search.pointer("/inputSchema/properties/limit/minimum"),
            Some(&json!(1))
        );
        assert_eq!(
            kb_search.pointer("/inputSchema/properties/limit/maximum"),
            Some(&json!(15))
        );
        assert_eq!(
            kb_search.pointer("/inputSchema/anyOf"),
            Some(&json!([
                { "required": ["query"] },
                { "required": ["queries"] }
            ]))
        );

        let kb_def = tools
            .iter()
            .find(|t| t.get("name").and_then(Value::as_str) == Some("kb_def"))
            .expect("kb_def tool");
        assert_eq!(
            kb_def.pointer("/inputSchema/properties/symbols/minItems"),
            Some(&json!(1))
        );
        assert_eq!(
            kb_def.pointer("/inputSchema/properties/symbols/maxItems"),
            Some(&json!(MAX_BATCH_SYMBOLS))
        );
        assert_eq!(
            kb_def.pointer("/inputSchema/properties/limit/minimum"),
            Some(&json!(1))
        );
        assert_eq!(
            kb_def.pointer("/inputSchema/properties/limit/maximum"),
            Some(&json!(20))
        );
        assert_eq!(
            kb_def.pointer("/inputSchema/anyOf"),
            Some(&json!([
                { "required": ["symbol"] },
                { "required": ["symbols"] }
            ]))
        );

        // 2) Server rejects negative, string, float, null, and out-of-range `context_lines`,
        // plus invalid `limit`, `queries: []`, `mode`, and `scope`.
        let invalid_search_args = [
            json!({"query": "alpha", "context_lines": -3}),
            json!({"query": "alpha", "context_lines": "5"}),
            json!({"query": "alpha", "context_lines": 26}),
            json!({"query": "alpha", "context_lines": 1.5}),
            json!({"query": "alpha", "context_lines": null}),
            json!({"query": "alpha", "limit": 0}),
            json!({"query": "alpha", "limit": 16}),
            json!({"query": "alpha", "limit": -1}),
            json!({"query": "alpha", "limit": "6"}),
            json!({"queries": []}),
            json!({"query": "alpha", "queries": []}),
            json!({"query": "alpha", "mode": "vector"}),
            json!({"query": "alpha", "scope": "everything"}),
        ];
        for (idx, bad_args) in invalid_search_args.iter().enumerate() {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 100 + idx,
                    "method": "tools/call",
                    "params": { "name": "kb_search", "arguments": bad_args }
                }),
                &cfg,
                &client,
            )
            .expect("response");
            assert_eq!(
                resp.pointer("/result/isError").and_then(Value::as_bool),
                Some(true),
                "case {idx} ({bad_args}) must fail validation with isError=true: {resp}"
            );
        }

        // `kb_def` invalid limit & empty symbols array also rejected.
        for bad_args in [
            json!({"symbol": "foo", "limit": 0}),
            json!({"symbol": "foo", "limit": 21}),
            json!({"symbol": "foo", "limit": "5"}),
            json!({"symbols": []}),
        ] {
            let resp = handle_jsonrpc_message(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 200,
                    "method": "tools/call",
                    "params": { "name": "kb_def", "arguments": bad_args }
                }),
                &cfg,
                &client,
            )
            .expect("def response");
            assert_eq!(
                resp.pointer("/result/isError").and_then(Value::as_bool),
                Some(true),
                "kb_def {bad_args} must fail validation: {resp}"
            );
        }
    }

    #[test]
    fn p2_5_mcp_router_detects_sync_disk_cache_invalidation_immediately() {
        use std::net::{Shutdown, TcpListener};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::thread;

        struct CleanupFile(std::path::PathBuf);
        impl Drop for CleanupFile {
            fn drop(&mut self) {
                drop(fs::remove_file(&self.0));
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let has_other = Arc::new(AtomicBool::new(false));
        let cat_calls = Arc::new(AtomicUsize::new(0));
        let has_other_srv = Arc::clone(&has_other);
        let cat_srv = Arc::clone(&cat_calls);

        // Call 1 (cold): GET /_cat/indices (only kb-docs), GET /kb-docs/_mapping, POST /kb-docs,other-*/_search
        // Call 2 (warm, before invalidation): POST /kb-docs,other-*/_search (NO /_cat/indices!)
        // sync -> IndexRouter::invalidate_disk_cache(&cfg)
        // Call 3 (after invalidation): GET /_cat/indices (now kb-docs + other-docs), GET /other-docs/_mapping, POST /kb-docs,other-docs/_search
        let srv = thread::spawn(move || {
            for _ in 0..7 {
                let (mut sock, _) = listener.accept().expect("accept");
                let req = crate::http_loopback::drain_http_request(&mut sock);
                let head = String::from_utf8_lossy(&req)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let body = if head.starts_with("GET /_cat/indices") {
                    cat_srv.fetch_add(1, Ordering::SeqCst);
                    if has_other_srv.load(Ordering::SeqCst) {
                        r#"[{"index":"kb-docs","uuid":"u-kb","docs.count":"1","docs.deleted":"0"},{"index":"other-docs","uuid":"u-other","docs.count":"1","docs.deleted":"0"}]"#.to_string()
                    } else {
                        r#"[{"index":"kb-docs","uuid":"u-kb","docs.count":"1","docs.deleted":"0"}]"#
                            .to_string()
                    }
                } else if head.contains("/_mapping") {
                    if head.contains("other-docs") {
                        json!({
                            "other-docs": { "mappings": { "properties": { "body": { "type": "text" } } } }
                        })
                        .to_string()
                    } else {
                        json!({
                            "kb-docs": { "mappings": { "properties": { "body": { "type": "text" } } } }
                        })
                        .to_string()
                    }
                } else {
                    let hits = if head.starts_with("POST /kb-docs,other-docs/_search") {
                        vec![
                            json!({
                                "_index": "kb-docs", "_id": "k1", "_score": 10.0,
                                "_source": { "ax_path": "a.md", "ax_format": "md", "title": "KB Hit" },
                                "fields": { "_passage": [{ "field": "body", "start_offset": 0, "end_offset": 5, "text": "alpha" }] }
                            }),
                            json!({
                                "_index": "other-docs", "_id": "o1", "_score": 9.0,
                                "_source": { "ax_path": "b.md", "ax_format": "md", "title": "Other Concrete Hit" },
                                "fields": { "_passage": [{ "field": "body", "start_offset": 0, "end_offset": 5, "text": "alpha" }] }
                            }),
                        ]
                    } else {
                        vec![json!({
                            "_index": "kb-docs", "_id": "k1", "_score": 10.0,
                            "_source": { "ax_path": "a.md", "ax_format": "md", "title": "KB Hit" },
                            "fields": { "_passage": [{ "field": "body", "start_offset": 0, "end_offset": 5, "text": "alpha" }] }
                        })]
                    };
                    json!({
                        "took": 1,
                        "hits": { "total": { "value": hits.len(), "relation": "eq" }, "hits": hits }
                    })
                    .to_string()
                };
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(http.as_bytes()).expect("write");
                drop(sock.shutdown(Shutdown::Write));
            }
        });

        let cfg = KbConfig::parse_toml(
            &format!(
                r#"
[engine]
url = "http://127.0.0.1:{port}"

[[sources]]
key = "kb"
name = "Public KB"
path = "/tmp"
prefix = "kb"
group = "pub"

[[sources]]
key = "other"
name = "Other KB"
path = "/tmp"
prefix = "other"
group = "pub"
"#
            ),
            Path::new("p2_5_mcp.toml"),
        )
        .expect("cfg");
        let cache_file = IndexRouter::cache_file_path(&cfg);
        drop(fs::remove_file(&cache_file));
        let _cleanup = CleanupFile(cache_file);

        let mut state = McpRuntimeState::new(cfg.clone(), true);
        let run_search = |st: &mut McpRuntimeState, id: u64| -> String {
            let req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": "kb_search", "arguments": { "query": "alpha", "scope": "all" } }
            });
            let line = format!("{}\n", serde_json::to_string(&req).expect("encode"));
            let mut r = io::Cursor::new(line.into_bytes());
            let mut w = Vec::new();
            serve_io_watched(&mut r, &mut w, st);
            let out_s = String::from_utf8(w).expect("utf8");
            let v: Value = serde_json::from_str(out_s.trim()).expect("json");
            assert_eq!(
                v.pointer("/result/isError").and_then(Value::as_bool),
                Some(false)
            );
            v.pointer("/result/content/0/text")
                .and_then(Value::as_str)
                .expect("text")
                .to_string()
        };

        let t1 = run_search(&mut state, 1);
        assert!(t1.contains("KB Hit"));
        assert_eq!(cat_calls.load(Ordering::SeqCst), 1);

        // Warm call within 120s TTL reuses in-memory router (no extra /_cat/indices).
        let t2 = run_search(&mut state, 2);
        assert!(t2.contains("KB Hit"));
        assert_eq!(cat_calls.load(Ordering::SeqCst), 1);

        // Simulate `kbwall sync` creating `other-docs` and invalidating disk route cache.
        has_other.store(true, Ordering::SeqCst);
        IndexRouter::invalidate_disk_cache(&cfg);

        // Next MCP call immediately detects disk invalidation, rebuilds router, and routes concretely!
        let t3 = run_search(&mut state, 3);
        assert!(
            t3.contains("Other Concrete Hit"),
            "MCP must detect sync disk invalidation immediately: {t3}"
        );
        assert_eq!(cat_calls.load(Ordering::SeqCst), 2);

        srv.join().expect("join");
    }
}

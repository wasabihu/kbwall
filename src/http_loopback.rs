use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024; // 16 MiB body cap
const MAX_LINE_BYTES: usize = 8 * 1024; // 8 KiB per status/header/chunk line
const MAX_HEADER_BYTES: usize = 64 * 1024; // 64 KiB total headers
const MAX_HEADER_LINES: usize = 128;
const MAX_IDLE_CONNS: usize = 4;
const DNS_CACHE_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LoopbackEndpoint {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) base_path: String,
    pub(crate) allow_non_loopback: bool,
    pub(crate) raw_url: String,
}

fn contains_http_unsafe_chars(s: &str) -> bool {
    s.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

impl LoopbackEndpoint {
    /// Parse an HTTP endpoint. Rejects HTTPS (no TLS stack is compiled into `kbwall`),
    /// credentials, control/whitespace/query/fragment characters, `..` base path segments,
    /// and non-loopback hosts unless `allow_non_loopback` is explicitly true.
    pub(crate) fn parse(raw_url: &str, allow_non_loopback: bool) -> Result<Self, String> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("Engine URL must not be empty".to_string());
        }
        if contains_http_unsafe_chars(trimmed) {
            return Err(
                "Engine URL contains forbidden whitespace or control characters".to_string(),
            );
        }
        if trimmed.contains('?') || trimmed.contains('#') {
            return Err(
                "Engine URL must not contain query ('?') or fragment ('#') components".to_string(),
            );
        }
        if trimmed.starts_with("https://") {
            return Err(
                "HTTPS URLs are rejected: kbwall intentionally ships with zero TLS/internet stack to stay air-gapped on loopback HTTP"
                    .to_string(),
            );
        }
        let Some(rest) = trimmed.strip_prefix("http://") else {
            return Err(format!(
                "Unsupported engine URL scheme in '{trimmed}': only http:// is permitted"
            ));
        };
        if rest.contains('@') {
            return Err("Credentials in engine URL are not permitted".to_string());
        }

        let (authority, base_path) = match rest.find('/') {
            Some(idx) => {
                let (a, p) = rest.split_at(idx);
                (a, p.trim_end_matches('/').to_string())
            }
            None => (rest, String::new()),
        };
        if authority.is_empty() {
            return Err(format!("Missing host in engine URL '{trimmed}'"));
        }
        if base_path.split('/').any(|seg| seg == "..") {
            return Err("Engine URL base path must not contain '..' segments".to_string());
        }

        let (host, port) = parse_host_port(authority)?;
        if host.is_empty() || contains_http_unsafe_chars(&host) {
            return Err(format!("Invalid host in engine URL '{trimmed}'"));
        }
        if !allow_non_loopback && !is_loopback_host(&host) {
            return Err(format!(
                "Blocked non-loopback engine host '{host}' in '{trimmed}'. kbwall restricts traffic to loopback (127.0.0.1 / localhost / ::1) by default; set engine.allow_non_loopback = true only for trusted private networks."
            ));
        }

        Ok(Self {
            host,
            port,
            base_path,
            allow_non_loopback,
            raw_url: trimmed.to_string(),
        })
    }

    fn host_header(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Resolve socket addresses using `(host, port)` tuple (native IPv6 support)
    /// and enforce post-resolution loopback verification to defeat DNS rebinding.
    pub(crate) fn resolve_addrs(&self) -> Result<Vec<SocketAddr>, String> {
        let addrs: Vec<SocketAddr> = (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|e| format!("Failed to resolve '{}:{}': {e}", self.host, self.port))?
            .collect();
        verify_resolved_addrs(&addrs, &self.host, self.port, self.allow_non_loopback)?;
        Ok(addrs)
    }

    fn build_full_path(&self, path: &str) -> Result<String, HttpStatusError> {
        if !path.starts_with('/') || contains_http_unsafe_chars(path) || path.contains('#') {
            return Err(HttpStatusError {
                status: 400,
                body: format!("Invalid request path '{path}'"),
            });
        }
        let full = if self.base_path.is_empty() {
            path.to_string()
        } else {
            format!("{}{path}", self.base_path)
        };
        if contains_http_unsafe_chars(&full) || full.contains('#') {
            return Err(HttpStatusError {
                status: 400,
                body: "Constructed request path contains forbidden characters".to_string(),
            });
        }
        let route = full.split('?').next().unwrap_or("");
        if route.split('/').any(|seg| seg == "..") {
            return Err(HttpStatusError {
                status: 400,
                body: "Request path must not contain '..' segments".to_string(),
            });
        }
        Ok(full)
    }
}

fn parse_host_port(authority: &str) -> Result<(String, u16), String> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err(format!("Unclosed IPv6 literal in '{authority}'"));
        };
        let (host_part, rest) = after_open.split_at(close_idx);
        let tail = rest.strip_prefix(']').unwrap_or("");
        let port = if tail.is_empty() {
            80
        } else if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port '{p_str}' in '{authority}'"))?
        } else {
            return Err(format!("Malformed IPv6 authority '{authority}'"));
        };
        return Ok((host_part.to_string(), port));
    }

    match authority.rsplit_once(':') {
        Some((h, p_str)) if !h.is_empty() => {
            let port = p_str
                .parse::<u16>()
                .map_err(|_| format!("Invalid port '{p_str}' in '{authority}'"))?;
            Ok((h.to_string(), port))
        }
        _ => Ok((authority.to_string(), 80)),
    }
}

pub(crate) fn is_loopback_host(host: &str) -> bool {
    let lower = host.trim().to_ascii_lowercase();
    if lower == "localhost" {
        return true;
    }
    lower.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn verify_resolved_addrs(
    addrs: &[SocketAddr],
    host: &str,
    port: u16,
    allow_non_loopback: bool,
) -> Result<(), String> {
    if addrs.is_empty() {
        return Err(format!("No socket address resolved for '{host}:{port}'"));
    }
    if !allow_non_loopback {
        for addr in addrs {
            if !addr.ip().is_loopback() {
                return Err(format!(
                    "Blocked DNS/hosts resolution of '{host}' to non-loopback IP {} (air-gap guard)",
                    addr.ip()
                ));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Default)]
struct ClientPoolState {
    idle_conns: Vec<TcpStream>,
    resolved_cache: Option<(Instant, Vec<SocketAddr>)>,
}

/// Compile-time read-only HTTP/1.1 Keep-Alive client for XERJ / Elasticsearch-compatible loopback engines.
/// Intentionally exposes ONLY `get_json` and `post_search_json` (no PUT/DELETE/bulk writes).
#[derive(Debug, Clone)]
pub(crate) struct ReadOnlyHttpClient {
    endpoint: LoopbackEndpoint,
    pool: Arc<Mutex<ClientPoolState>>,
}

#[derive(Debug)]
pub(crate) struct HttpStatusError {
    pub(crate) status: u16,
    pub(crate) body: String,
}

impl std::fmt::Display for HttpStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {} from search engine: {}", self.status, self.body)
    }
}

enum AttemptOutcome {
    Response {
        body: Vec<u8>,
        reusable_stream: Option<TcpStream>,
    },
    StalePooledSocket,
    Error {
        err: HttpStatusError,
        reusable_stream: Option<TcpStream>,
    },
}

impl ReadOnlyHttpClient {
    pub(crate) fn new(endpoint: LoopbackEndpoint) -> Self {
        Self {
            endpoint,
            pool: Arc::new(Mutex::new(ClientPoolState::default())),
        }
    }

    pub(crate) fn url(&self) -> &str {
        &self.endpoint.raw_url
    }

    pub(crate) fn health_check(&self, timeout: Duration) -> bool {
        self.get_json("/", timeout).is_ok()
    }

    pub(crate) fn get_json(&self, path: &str, timeout: Duration) -> Result<Value, String> {
        let full_path = self
            .endpoint
            .build_full_path(path)
            .map_err(|e| e.to_string())?;
        let resp = self
            .send_request("GET", &full_path, None, timeout)
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&resp)
            .map_err(|e| format!("Invalid JSON response for GET {path}: {e}"))
    }

    /// Strictly permits POST requests targeting an Elasticsearch/XERJ `/_search` endpoint only.
    pub(crate) fn post_search_json(
        &self,
        path: &str,
        body: &Value,
        timeout: Duration,
    ) -> Result<Value, HttpStatusError> {
        let full_path = self.endpoint.build_full_path(path)?;
        let route = full_path.split('?').next().unwrap_or("");
        if !route.ends_with("/_search") {
            return Err(HttpStatusError {
                status: 403,
                body: format!("kbwall read-only guard blocked non-search POST path '{full_path}'"),
            });
        }
        let encoded = serde_json::to_vec(body).map_err(|e| HttpStatusError {
            status: 0,
            body: format!("Failed to serialize search body: {e}"),
        })?;
        let resp = self.send_request("POST", &full_path, Some(&encoded), timeout)?;
        serde_json::from_slice(&resp).map_err(|e| HttpStatusError {
            status: 0,
            body: format!("Invalid JSON response for POST {path}: {e}"),
        })
    }

    fn resolve_addrs_cached(&self) -> Result<Vec<SocketAddr>, String> {
        let now = Instant::now();
        {
            let guard = self
                .pool
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((cached_at, ref addrs)) = guard.resolved_cache {
                if now.saturating_duration_since(cached_at) < DNS_CACHE_TTL && !addrs.is_empty() {
                    verify_resolved_addrs(
                        addrs,
                        &self.endpoint.host,
                        self.endpoint.port,
                        self.endpoint.allow_non_loopback,
                    )?;
                    return Ok(addrs.clone());
                }
            }
        }

        match self.endpoint.resolve_addrs() {
            Ok(fresh) => {
                let mut guard = self
                    .pool
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.resolved_cache = Some((Instant::now(), fresh.clone()));
                Ok(fresh)
            }
            Err(err) => {
                // Fail closed: purge cached addresses and any idle sockets on resolution/rebinding failure.
                let mut guard = self
                    .pool
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.resolved_cache = None;
                guard.idle_conns.clear();
                Err(err)
            }
        }
    }

    fn pop_idle_conn(&self) -> Option<TcpStream> {
        let mut guard = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        while let Some(stream) = guard.idle_conns.pop() {
            if !self.endpoint.allow_non_loopback
                && !stream.peer_addr().is_ok_and(|a| a.ip().is_loopback())
            {
                continue;
            }
            if is_idle_stream_usable(&stream) {
                return Some(stream);
            }
        }
        None
    }

    fn return_idle_conn(&self, stream: TcpStream) {
        if !self.endpoint.allow_non_loopback
            && !stream.peer_addr().is_ok_and(|a| a.ip().is_loopback())
        {
            return;
        }
        let mut guard = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.idle_conns.len() < MAX_IDLE_CONNS {
            guard.idle_conns.push(stream);
        }
    }

    fn connect_fresh(
        &self,
        addrs: &[SocketAddr],
        deadline: Instant,
    ) -> Result<TcpStream, HttpStatusError> {
        let mut last_err = String::new();
        for addr in addrs {
            if !self.endpoint.allow_non_loopback && !addr.ip().is_loopback() {
                return Err(HttpStatusError {
                    status: 0,
                    body: format!(
                        "Blocked connection to non-loopback IP {} (air-gap guard)",
                        addr.ip()
                    ),
                });
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                last_err = "connect timed out".to_string();
                break;
            }
            match TcpStream::connect_timeout(addr, rem) {
                Ok(stream) => {
                    drop(stream.set_nodelay(true));
                    return Ok(stream);
                }
                Err(e) => {
                    last_err = e.to_string();
                }
            }
        }
        Err(HttpStatusError {
            status: 0,
            body: format!("Failed to connect to {}: {last_err}", self.endpoint.raw_url),
        })
    }

    fn send_request(
        &self,
        method: &str,
        full_path: &str,
        body: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<Vec<u8>, HttpStatusError> {
        let deadline = Instant::now() + timeout;
        let host_hdr = self.endpoint.host_header();
        if contains_http_unsafe_chars(&host_hdr) || contains_http_unsafe_chars(full_path) {
            return Err(HttpStatusError {
                status: 400,
                body: "Request headers or path contain forbidden characters".to_string(),
            });
        }
        let addrs = self
            .resolve_addrs_cached()
            .map_err(|e| HttpStatusError { status: 0, body: e })?;

        let req_bytes = build_request_bytes(method, full_path, &host_hdr, body);

        if let Some(pooled) = self.pop_idle_conn() {
            match execute_http_attempt(pooled, &req_bytes, deadline, true) {
                AttemptOutcome::Response {
                    body,
                    reusable_stream,
                } => {
                    if let Some(s) = reusable_stream {
                        self.return_idle_conn(s);
                    }
                    return Ok(body);
                }
                AttemptOutcome::Error {
                    err,
                    reusable_stream,
                } => {
                    if let Some(s) = reusable_stream {
                        self.return_idle_conn(s);
                    }
                    return Err(err);
                }
                AttemptOutcome::StalePooledSocket => {
                    // Stale idle socket closed/reset by server before response status line;
                    // fall through to retry once on a fresh connection within `deadline`.
                }
            }
        }

        let fresh = self.connect_fresh(&addrs, deadline)?;
        match execute_http_attempt(fresh, &req_bytes, deadline, false) {
            AttemptOutcome::Response {
                body,
                reusable_stream,
            } => {
                if let Some(s) = reusable_stream {
                    self.return_idle_conn(s);
                }
                Ok(body)
            }
            AttemptOutcome::Error {
                err,
                reusable_stream,
            } => {
                if let Some(s) = reusable_stream {
                    self.return_idle_conn(s);
                }
                Err(err)
            }
            AttemptOutcome::StalePooledSocket => Err(HttpStatusError {
                status: 0,
                body: "Empty HTTP response from search engine".to_string(),
            }),
        }
    }
}

fn build_request_bytes(
    method: &str,
    full_path: &str,
    host_hdr: &str,
    body: Option<&[u8]>,
) -> Vec<u8> {
    if let Some(payload) = body {
        let req_head = format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: kbwall/{}\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            env!("CARGO_PKG_VERSION"),
            payload.len()
        );
        let mut req_bytes = Vec::with_capacity(req_head.len().saturating_add(payload.len()));
        req_bytes.extend_from_slice(req_head.as_bytes());
        req_bytes.extend_from_slice(payload);
        req_bytes
    } else {
        format!(
            "{method} {full_path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: kbwall/{}\r\nAccept: application/json\r\nConnection: keep-alive\r\n\r\n",
            env!("CARGO_PKG_VERSION")
        )
        .into_bytes()
    }
}

fn is_idle_stream_usable(stream: &TcpStream) -> bool {
    if stream.set_nonblocking(true).is_err() {
        return false;
    }
    let mut probe = [0u8; 1];
    let usable = match stream.peek(&mut probe) {
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => true,
        // Ok(0) = peer sent FIN; Ok(_) = unexpected unrequested bytes; other Err = dead socket.
        _ => false,
    };
    if stream.set_nonblocking(false).is_err() {
        return false;
    }
    usable
}

fn is_stale_socket_io_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::UnexpectedEof
    )
}

fn execute_http_attempt(
    mut stream: TcpStream,
    req_bytes: &[u8],
    deadline: Instant,
    is_reused: bool,
) -> AttemptOutcome {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return AttemptOutcome::Error {
            err: HttpStatusError {
                status: 0,
                body: "HTTP request timed out".to_string(),
            },
            reusable_stream: None,
        };
    }
    if let Err(e) = stream.set_read_timeout(Some(rem)) {
        if is_reused {
            return AttemptOutcome::StalePooledSocket;
        }
        return AttemptOutcome::Error {
            err: HttpStatusError {
                status: 0,
                body: format!("Failed to set read timeout: {e}"),
            },
            reusable_stream: None,
        };
    }
    if let Err(e) = stream.set_write_timeout(Some(rem)) {
        if is_reused {
            return AttemptOutcome::StalePooledSocket;
        }
        return AttemptOutcome::Error {
            err: HttpStatusError {
                status: 0,
                body: format!("Failed to set write timeout: {e}"),
            },
            reusable_stream: None,
        };
    }

    if let Err(e) = stream.write_all(req_bytes).and_then(|()| stream.flush()) {
        if is_reused && is_stale_socket_io_error(&e) {
            return AttemptOutcome::StalePooledSocket;
        }
        return AttemptOutcome::Error {
            err: HttpStatusError {
                status: 0,
                body: format!("HTTP write failed: {e}"),
            },
            reusable_stream: None,
        };
    }

    read_http_response(stream, deadline, is_reused)
}

enum LineReadError {
    Io(io::Error, usize),
    Protocol(HttpStatusError),
}

fn read_line_raw<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Option<String>, LineReadError> {
    if Instant::now() >= deadline {
        return Err(LineReadError::Protocol(HttpStatusError {
            status: 0,
            body: "HTTP response read timed out".to_string(),
        }));
    }
    let mut buf = Vec::with_capacity(128);
    let n = match reader
        .take((max_bytes + 1) as u64)
        .read_until(b'\n', &mut buf)
    {
        Ok(n) => n,
        Err(e) => return Err(LineReadError::Io(e, buf.len())),
    };
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(LineReadError::Protocol(HttpStatusError {
            status: 0,
            body: format!("HTTP line exceeded safety cap ({max_bytes} bytes)"),
        }));
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

fn read_line_limited<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    deadline: Instant,
) -> Result<Option<String>, HttpStatusError> {
    read_line_raw(reader, max_bytes, deadline).map_err(|err| match err {
        LineReadError::Io(e, _) => HttpStatusError {
            status: 0,
            body: format!("Failed to read HTTP line: {e}"),
        },
        LineReadError::Protocol(p) => p,
    })
}

fn read_http_response(stream: TcpStream, deadline: Instant, is_reused: bool) -> AttemptOutcome {
    let mut reader = BufReader::new(stream);
    let status_line = match read_line_raw(&mut reader, MAX_LINE_BYTES, deadline) {
        Ok(Some(line)) => line,
        Ok(None) => {
            if is_reused {
                return AttemptOutcome::StalePooledSocket;
            }
            return AttemptOutcome::Error {
                err: HttpStatusError {
                    status: 0,
                    body: "Empty HTTP response from search engine".to_string(),
                },
                reusable_stream: None,
            };
        }
        Err(LineReadError::Io(e, bytes_read)) => {
            if is_reused && bytes_read == 0 && is_stale_socket_io_error(&e) {
                return AttemptOutcome::StalePooledSocket;
            }
            return AttemptOutcome::Error {
                err: HttpStatusError {
                    status: 0,
                    body: format!("Failed to read HTTP line: {e}"),
                },
                reusable_stream: None,
            };
        }
        Err(LineReadError::Protocol(err)) => {
            return AttemptOutcome::Error {
                err,
                reusable_stream: None,
            };
        }
    };

    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let Some(status) = parts.next().and_then(|s| s.parse::<u16>().ok()) else {
        return AttemptOutcome::Error {
            err: HttpStatusError {
                status: 0,
                body: format!("Malformed HTTP status line: '{}'", status_line.trim()),
            },
            reusable_stream: None,
        };
    };
    let is_http_10 = version.eq_ignore_ascii_case("HTTP/1.0");

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    let mut header_bytes = 0usize;
    let mut header_lines = 0usize;
    loop {
        let line = match read_line_limited(&mut reader, MAX_LINE_BYTES, deadline) {
            Ok(Some(l)) => l,
            Ok(None) => {
                return AttemptOutcome::Error {
                    err: HttpStatusError {
                        status: 0,
                        body: "Premature EOF while reading HTTP response headers".to_string(),
                    },
                    reusable_stream: None,
                };
            }
            Err(err) => {
                return AttemptOutcome::Error {
                    err,
                    reusable_stream: None,
                };
            }
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_lines += 1;
        header_bytes = header_bytes.saturating_add(line.len());
        if header_lines > MAX_HEADER_LINES || header_bytes > MAX_HEADER_BYTES {
            return AttemptOutcome::Error {
                err: HttpStatusError {
                    status: 0,
                    body: "HTTP response headers exceeded safety limit".to_string(),
                },
                reusable_stream: None,
            };
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = val.parse::<usize>() {
                    content_length = Some(len);
                }
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val
                    .split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            } else if key.eq_ignore_ascii_case("connection") {
                for tok in val.split(',') {
                    let t = tok.trim();
                    if t.eq_ignore_ascii_case("close") {
                        connection_close = true;
                    } else if t.eq_ignore_ascii_case("keep-alive") {
                        connection_keep_alive = true;
                    }
                }
            }
        }
    }

    let (body, cleanly_framed) = if chunked {
        match read_chunked_body(&mut reader, deadline) {
            Ok(b) => (b, true),
            Err(err) => {
                return AttemptOutcome::Error {
                    err,
                    reusable_stream: None,
                };
            }
        }
    } else if let Some(len) = content_length {
        if len > MAX_RESPONSE_BYTES {
            return AttemptOutcome::Error {
                err: HttpStatusError {
                    status: 0,
                    body: format!("Response exceeded safety limit ({MAX_RESPONSE_BYTES} bytes)"),
                },
                reusable_stream: None,
            };
        }
        let mut buf = vec![0u8; len];
        if let Err(e) = reader.read_exact(&mut buf) {
            return AttemptOutcome::Error {
                err: HttpStatusError {
                    status: 0,
                    body: format!("Failed to read HTTP body: {e}"),
                },
                reusable_stream: None,
            };
        }
        (buf, true)
    } else {
        let mut buf = Vec::new();
        if let Err(e) = reader
            .by_ref()
            .take((MAX_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut buf)
        {
            return AttemptOutcome::Error {
                err: HttpStatusError {
                    status: 0,
                    body: format!("Failed to read HTTP stream body: {e}"),
                },
                reusable_stream: None,
            };
        }
        if buf.len() > MAX_RESPONSE_BYTES {
            return AttemptOutcome::Error {
                err: HttpStatusError {
                    status: 0,
                    body: format!("Response exceeded safety limit ({MAX_RESPONSE_BYTES} bytes)"),
                },
                reusable_stream: None,
            };
        }
        (buf, false)
    };

    let allow_keep_alive = cleanly_framed
        && !connection_close
        && (!is_http_10 || connection_keep_alive)
        && reader.buffer().is_empty();
    let reusable_stream = if allow_keep_alive {
        Some(reader.into_inner())
    } else {
        None
    };

    if !(200..300).contains(&status) {
        let snippet = String::from_utf8_lossy(&body);
        let compact: String = snippet.chars().take(400).collect();
        return AttemptOutcome::Error {
            err: HttpStatusError {
                status,
                body: compact,
            },
            reusable_stream,
        };
    }
    AttemptOutcome::Response {
        body,
        reusable_stream,
    }
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    deadline: Instant,
) -> Result<Vec<u8>, HttpStatusError> {
    let mut out = Vec::new();
    loop {
        let Some(size_line) = read_line_limited(reader, MAX_LINE_BYTES, deadline)? else {
            return Err(HttpStatusError {
                status: 0,
                body: "Premature EOF in chunked HTTP body before terminating 0-chunk".to_string(),
            });
        };
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| HttpStatusError {
            status: 0,
            body: format!("Invalid chunked encoding size '{hex_part}'"),
        })?;
        if chunk_len == 0 {
            // Drain optional trailer lines bounded by header cap until empty line.
            for _ in 0..=MAX_HEADER_LINES {
                let Some(trailer) = read_line_limited(reader, MAX_LINE_BYTES, deadline)? else {
                    break;
                };
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_RESPONSE_BYTES {
            return Err(HttpStatusError {
                status: 0,
                body: format!(
                    "Chunked response exceeded safety limit ({MAX_RESPONSE_BYTES} bytes)"
                ),
            });
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        if let Some(slice) = out.get_mut(start..start + chunk_len) {
            reader.read_exact(slice).map_err(|e| HttpStatusError {
                status: 0,
                body: format!("Failed to read chunk payload: {e}"),
            })?;
        }
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|e| HttpStatusError {
            status: 0,
            body: format!("Failed to read chunk terminator: {e}"),
        })?;
        if crlf != *b"\r\n" {
            return Err(HttpStatusError {
                status: 0,
                body: "Malformed chunked HTTP terminator (expected CRLF)".to_string(),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) fn drain_http_request(stream: &mut TcpStream) -> Vec<u8> {
    let mut reader = BufReader::new(stream);
    let mut raw = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(len) = v.trim().parse::<usize>() {
                    content_length = len;
                }
            }
        }
        raw.extend_from_slice(line.as_bytes());
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    if content_length > 0 {
        let mut body = vec![0u8; content_length];
        reader.read_exact(&mut body).unwrap();
        raw.extend_from_slice(&body);
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Shutdown, TcpListener};
    use std::thread;

    #[test]
    fn enforces_loopback_blocks_smuggling_base_path_and_resolves_ipv6() {
        assert!(LoopbackEndpoint::parse("http://127.0.0.1:9200", false).is_ok());
        assert!(LoopbackEndpoint::parse("http://localhost:9200", false).is_ok());
        let v6 = LoopbackEndpoint::parse("http://[::1]:9200", false).unwrap();
        let v6_addrs = v6.resolve_addrs().unwrap();
        assert!(v6_addrs.iter().all(|a| a.ip().is_loopback()));

        // Reject query/fragment/CRLF/traversal in engine URL (P0-1 regression guard).
        assert!(LoopbackEndpoint::parse("http://127.0.0.1:9200/_bulk?x=", false).is_err());
        assert!(LoopbackEndpoint::parse("http://127.0.0.1:9200/a#b", false).is_err());
        assert!(LoopbackEndpoint::parse("http://127.0.0.1:9200/a\r\nDELETE /x", false).is_err());
        assert!(LoopbackEndpoint::parse("http://127.0.0.1:9200/a/../b", false).is_err());
        assert!(LoopbackEndpoint::parse("https://127.0.0.1:9200", true).is_err());
        assert!(LoopbackEndpoint::parse("http://example.com:9200", false).is_err());
        assert!(LoopbackEndpoint::parse("http://10.0.0.5:9200", true).is_ok());

        let client = ReadOnlyHttpClient::new(
            LoopbackEndpoint::parse("http://127.0.0.1:9200", false).unwrap(),
        );
        let err = client
            .post_search_json("/_bulk", &serde_json::json!({}), Duration::from_secs(1))
            .unwrap_err();
        assert_eq!(err.status, 403);
        assert!(err.body.contains("read-only guard"));
    }

    #[test]
    fn parses_chunked_and_rejects_truncated_chunked_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            drop(drain_http_request(&mut sock));
            let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{\"ok\":\r\n5\r\ntrue}\r\n0\r\n\r\n";
            sock.write_all(resp.as_bytes()).unwrap();
            sock.flush().unwrap();
            drop(sock.shutdown(Shutdown::Write));

            // Second connection: truncated chunked stream (missing terminating 0 chunk).
            let (mut sock2, _) = listener.accept().unwrap();
            drop(drain_http_request(&mut sock2));
            sock2
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n")
                .unwrap();
            sock2.flush().unwrap();
            drop(sock2.shutdown(Shutdown::Write));
        });

        let ep = LoopbackEndpoint::parse(&format!("http://127.0.0.1:{port}"), false).unwrap();
        let client = ReadOnlyHttpClient::new(ep);
        let val = client.get_json("/", Duration::from_secs(2)).unwrap();
        assert_eq!(val.get("ok").and_then(Value::as_bool), Some(true));

        let err = client.get_json("/", Duration::from_secs(2)).unwrap_err();
        assert!(err.contains("Premature EOF"));
        srv.join().unwrap();
    }

    #[test]
    fn negative_control_airgap_toggle_and_immutable_protocol_guards() {
        // Control pair 1: `allow_non_loopback` toggles ONLY private/remote HTTP host checks.
        assert!(
            LoopbackEndpoint::parse("http://10.0.0.5:9200", false).is_err(),
            "air-gap default must reject non-loopback IP"
        );
        assert!(
            LoopbackEndpoint::parse("http://10.0.0.5:9200", true).is_ok(),
            "control: explicit opt-in allows trusted private HTTP endpoint"
        );
        assert!(
            LoopbackEndpoint::parse("http://example.com:9200", false).is_err(),
            "air-gap default must reject public hostname"
        );
        assert!(
            LoopbackEndpoint::parse("http://example.com:9200", true).is_ok(),
            "control: explicit opt-in allows non-loopback hostname"
        );

        // Control pair 2: immutable security invariants MUST hold even when allow_non_loopback=true.
        for allow_remote in [false, true] {
            assert!(
                LoopbackEndpoint::parse("https://127.0.0.1:9200", allow_remote).is_err(),
                "HTTPS must always be blocked regardless of allow_non_loopback={allow_remote}"
            );
            assert!(
                LoopbackEndpoint::parse("http://user:pass@127.0.0.1:9200", allow_remote).is_err(),
                "URL credentials must always be blocked regardless of allow_non_loopback={allow_remote}"
            );
            assert!(
                LoopbackEndpoint::parse("http://127.0.0.1:9200/a\r\nX-Inject: 1", allow_remote)
                    .is_err(),
                "CRLF injection must always be blocked regardless of allow_non_loopback={allow_remote}"
            );
            assert!(
                LoopbackEndpoint::parse("http://127.0.0.1:9200/x/../y", allow_remote).is_err(),
                "base_path traversal must always be blocked regardless of allow_non_loopback={allow_remote}"
            );
        }

        // Control pair 3: ReadOnlyHttpClient permits only `/_search` POST and rejects write endpoints.
        let ep = LoopbackEndpoint::parse("http://127.0.0.1:9200", false).unwrap();
        let client = ReadOnlyHttpClient::new(ep);
        for forbidden in [
            "/_bulk",
            "/idx/_doc/1",
            "/_delete_by_query",
            "/_search/../_bulk",
        ] {
            let err = client
                .post_search_json(forbidden, &serde_json::json!({}), Duration::from_secs(1))
                .unwrap_err();
            assert!(
                err.status == 400 || err.status == 403,
                "forbidden POST {forbidden} must fail closed, got {}",
                err.status
            );
        }

        // Control pair 4: post-resolution DNS rebinding guard rejects any non-loopback address
        // unless allow_non_loopback=true (including mixed dual-stack results).
        let mixed_addrs: Vec<SocketAddr> = vec![
            "127.0.0.1:9200".parse().unwrap(),
            "10.0.0.8:9200".parse().unwrap(),
        ];
        assert!(
            verify_resolved_addrs(&mixed_addrs, "localhost", 9200, false).is_err(),
            "DNS rebinding returning any non-loopback IP must fail closed"
        );
        assert!(
            verify_resolved_addrs(&mixed_addrs, "localhost", 9200, true).is_ok(),
            "control: allow_non_loopback=true permits private resolved IPs"
        );
    }

    #[test]
    fn keep_alive_reuses_single_socket_recovers_on_idle_close_and_honors_connection_close() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = Arc::clone(&accepts);

        let srv = thread::spawn(move || {
            // Connection #1: serve 3 sequential Keep-Alive requests on ONE TCP socket,
            // then close the idle socket from the server side.
            let (mut sock1, _) = listener.accept().unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            for seq in 1..=3 {
                let raw_req = drain_http_request(&mut sock1);
                let req_str = String::from_utf8_lossy(&raw_req);
                assert!(
                    req_str
                        .to_ascii_lowercase()
                        .contains("connection: keep-alive"),
                    "expected keep-alive header on request {seq}, got: {req_str}"
                );
                let body = format!("{{\"seq\":{seq}}}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                sock1.write_all(resp.as_bytes()).unwrap();
                sock1.flush().unwrap();
            }
            drop(sock1);

            // Connection #2: client recovers after idle close; simulate mid-race stale close
            // on the NEXT request (read request bytes, then immediately drop without replying)
            // so the status-line EOF retry path is also exercised!
            let (mut sock2, _) = listener.accept().unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            drop(drain_http_request(&mut sock2));
            let body4 = r#"{"seq":4}"#;
            let resp4 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body4}",
                body4.len()
            );
            sock2.write_all(resp4.as_bytes()).unwrap();
            sock2.flush().unwrap();
            // Wait for request #5 to arrive on the pooled socket, then drop without status line.
            let req5 = drain_http_request(&mut sock2);
            assert_ne!(req5.len(), 0);
            drop(sock2);

            // Connection #3: client transparently retries request #5 on a fresh socket;
            // respond with `Connection: close` (while holding `sock3` alive) to verify
            // client does NOT return `sock3` to the pool.
            let (mut sock3, _) = listener.accept().unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            drop(drain_http_request(&mut sock3));
            let body5 = r#"{"seq":5}"#;
            let resp5 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body5}",
                body5.len()
            );
            sock3.write_all(resp5.as_bytes()).unwrap();
            sock3.flush().unwrap();

            // Connection #4: because response #5 sent `Connection: close`, request #6 MUST
            // open a new TCP connection even while `sock3` is still open.
            let (mut sock4, _) = listener.accept().unwrap();
            accepts_srv.fetch_add(1, Ordering::SeqCst);
            drop(drain_http_request(&mut sock4));
            let body6 = r#"{"seq":6}"#;
            let resp6 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body6}",
                body6.len()
            );
            sock4.write_all(resp6.as_bytes()).unwrap();
            sock4.flush().unwrap();
            drop(sock3);
        });

        let ep = LoopbackEndpoint::parse(&format!("http://127.0.0.1:{port}"), false).unwrap();
        let client = ReadOnlyHttpClient::new(ep);

        let r1 = client.get_json("/", Duration::from_secs(2)).unwrap();
        let r2 = client
            .post_search_json(
                "/idx/_search",
                &serde_json::json!({}),
                Duration::from_secs(2),
            )
            .unwrap();
        let r3 = client
            .get_json("/_cat/indices", Duration::from_secs(2))
            .unwrap();
        assert_eq!(r1.get("seq").and_then(Value::as_u64), Some(1));
        assert_eq!(r2.get("seq").and_then(Value::as_u64), Some(2));
        assert_eq!(r3.get("seq").and_then(Value::as_u64), Some(3));
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "all 3 sequential requests must reuse a single Keep-Alive TCP connection"
        );

        // Give server a moment to close `sock1` so idle-close recovery runs cleanly.
        thread::sleep(Duration::from_millis(20));
        let r4 = client.get_json("/", Duration::from_secs(2)).unwrap();
        assert_eq!(r4.get("seq").and_then(Value::as_u64), Some(4));
        assert_eq!(accepts.load(Ordering::SeqCst), 2);

        // Request #5 hits server close after request write (status-line EOF) and retries once.
        let r5 = client
            .post_search_json(
                "/idx/_search",
                &serde_json::json!({}),
                Duration::from_secs(2),
            )
            .unwrap();
        assert_eq!(r5.get("seq").and_then(Value::as_u64), Some(5));
        assert_eq!(accepts.load(Ordering::SeqCst), 3);

        // Request #6 must open a new connection because response #5 had `Connection: close`.
        let r6 = client.get_json("/", Duration::from_secs(2)).unwrap();
        assert_eq!(r6.get("seq").and_then(Value::as_u64), Some(6));
        assert_eq!(accepts.load(Ordering::SeqCst), 4);

        srv.join().unwrap();
    }

    #[test]
    fn client_is_clone_send_sync_under_concurrent_scoped_threads() {
        fn assert_clone_send_sync<T: Clone + Send + Sync>() {}
        assert_clone_send_sync::<ReadOnlyHttpClient>();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            for _ in 0..6 {
                let (mut sock, _) = listener.accept().unwrap();
                drop(drain_http_request(&mut sock));
                let body = r#"{"hits":{"total":{"value":1},"hits":[]}}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).unwrap();
                sock.flush().unwrap();
            }
        });

        let ep = LoopbackEndpoint::parse(&format!("http://127.0.0.1:{port}"), false).unwrap();
        let client = ReadOnlyHttpClient::new(ep);
        thread::scope(|s| {
            let mut handles = Vec::new();
            for _ in 0..6 {
                let c = client.clone();
                handles.push(s.spawn(move || {
                    c.post_search_json(
                        "/idx/_search",
                        &serde_json::json!({}),
                        Duration::from_secs(2),
                    )
                    .unwrap()
                }));
            }
            for h in handles {
                let val = h.join().unwrap();
                assert_eq!(
                    val.pointer("/hits/total/value").and_then(Value::as_u64),
                    Some(1)
                );
            }
        });
        srv.join().unwrap();
    }
}

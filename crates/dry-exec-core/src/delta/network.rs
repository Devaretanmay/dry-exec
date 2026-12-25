//! Transparent network proxy intercepting outbound requests with schema-driven mock responses.

use crate::delta::types::InterceptedRequest;
use crate::error::DeltaError;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

type TlsConfigCache = Arc<Mutex<HashMap<String, Arc<rustls::ServerConfig>>>>;

/// Deterministic mock response defined by the environment schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockResponse {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub latency_ms: u64,
    pub jitter_ms: u64,
}

fn json_headers() -> HashMap<String, String> {
    HashMap::from([("Content-Type".to_string(), "application/json".to_string())])
}

impl Default for MockResponse {
    fn default() -> Self {
        Self {
            status_code: 200,
            headers: json_headers(),
            body: b"{\"status\":\"ok\"}".to_vec(),
            latency_ms: 0,
            jitter_ms: 0,
        }
    }
}

/// Schema-driven registry mapping outbound HTTP routes to deterministic responses.
#[derive(Debug, Clone, Default)]
pub struct NetworkMockSchema {
    endpoints: HashMap<(String, String), MockResponse>,
    allowed_hosts: HashSet<String>,
}

impl NetworkMockSchema {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a deterministic mock response for an HTTP method and path.
    pub fn register_endpoint(
        &mut self,
        method: impl Into<String>,
        path: impl Into<String>,
        response: MockResponse,
    ) {
        let path = path.into();
        if let Some(host) = absolute_url_host(&path) {
            self.allowed_hosts.insert(host);
        }
        self.endpoints
            .insert((method.into().to_uppercase(), path), response);
    }

    /// Hosts admitted by routes registered with an absolute URL. Relative routes carry no host,
    /// so their callers are responsible for supplying a host-bearing route when they need an
    /// explicit domain allowlist.
    pub fn allows_host(&self, host: &str) -> bool {
        self.allowed_hosts.is_empty() || self.allowed_hosts.contains(&normalize_host(host))
    }

    /// Look up schema response for the given method and path.
    pub fn match_route(&self, method: &str, path: &str) -> Option<&MockResponse> {
        self.endpoints
            .get(&(method.to_uppercase(), path.to_string()))
    }
}

pub fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = if let Some(end) = host.find(']') {
        &host[..=end]
    } else {
        host.split(':').next().unwrap_or(host)
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Extract the authority from an absolute `http(s)://` route, ignoring any userinfo or port.
pub fn absolute_url_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let authority = rest.split('/').next()?.rsplit('@').next()?;
    let host = normalize_host(authority);
    (!host.is_empty()).then_some(host)
}

/// Deterministic network boundary: a reserved loopback port plus the schema-driven route table.
///
/// The isolated execution layer binds the listener for `port` inside its own network namespace
/// and forwards the descriptor to the control plane, which serves it. Interception is therefore
/// reachable from within the boundary while every recorded mutation stays on the control plane.
#[derive(Debug, Clone)]
pub struct NetworkBoundary {
    pub port: u16,
    pub schema: NetworkMockSchema,
    pub max_captured_requests: usize,
}

/// Bind the schema-driven mock listener on loopback inside the calling network namespace.
pub fn bind_loopback_listener(port: u16) -> Result<TcpListener, DeltaError> {
    TcpListener::bind(("127.0.0.1", port)).map_err(DeltaError::IoError)
}

/// Local transparent proxy operating within the isolated network namespace.
pub struct TransparentProxy {
    port: u16,
    is_running: Arc<AtomicBool>,
    intercepted: Arc<Mutex<Vec<InterceptedRequest>>>,
    network_calls: Arc<AtomicUsize>,
    schema_breaches: Arc<AtomicUsize>,
    active_connections: Arc<AtomicUsize>,
    server_thread: Option<JoinHandle<()>>,
    workers: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl TransparentProxy {
    /// Start transparent proxy listener on loopback interface with schema-driven mocking.
    ///
    /// The listener is bound in the calling network namespace, which makes it reachable only from
    /// that namespace. To intercept requests originating inside an isolated namespace, reserve a
    /// port with [`TransparentProxy::reserve_loopback_port`], have the isolated execution layer
    /// bind it, and adopt the forwarded descriptor with [`TransparentProxy::from_listener`].
    pub fn start(schema: NetworkMockSchema) -> Result<Self, DeltaError> {
        Self::from_listener(bind_loopback_listener(0)?, schema)
    }

    /// Serve deterministic mock responses on a listener bound inside the isolated network
    /// namespace. Accepted connections are recorded into this control-plane instance.
    pub fn from_listener(
        listener: TcpListener,
        schema: NetworkMockSchema,
    ) -> Result<Self, DeltaError> {
        Self::from_listener_with_limit(listener, schema, usize::MAX)
    }

    pub fn from_listener_with_limit(
        listener: TcpListener,
        schema: NetworkMockSchema,
        max_captured_requests: usize,
    ) -> Result<Self, DeltaError> {
        let port = listener.local_addr().map_err(DeltaError::IoError)?.port();

        let is_running = Arc::new(AtomicBool::new(true));
        let running_clone = is_running.clone();
        let intercepted = Arc::new(Mutex::new(Vec::new()));
        let intercepted_clone = intercepted.clone();
        let network_calls = Arc::new(AtomicUsize::new(0));
        let network_calls_clone = network_calls.clone();
        let schema_breaches = Arc::new(AtomicUsize::new(0));
        let schema_breaches_clone = schema_breaches.clone();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let active_connections_clone = active_connections.clone();
        let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let workers_clone = workers.clone();
        let tls_cache: TlsConfigCache = Arc::new(Mutex::new(HashMap::new()));

        // Poll the listener so the serving thread observes shutdown without depending on a
        // wake-up connection, which cannot reach a listener bound in another network namespace.
        listener
            .set_nonblocking(true)
            .map_err(DeltaError::IoError)?;

        let server_thread = thread::spawn(move || {
            let mut pfd = libc::pollfd {
                fd: listener.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            while running_clone.load(Ordering::Relaxed) {
                pfd.revents = 0;
                // SAFETY: `pfd` points to an initialized `pollfd` referencing `listener`'s open fd.
                let ready = unsafe { libc::poll(&mut pfd, 1, 50) };
                if ready < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if ready == 0 {
                    continue;
                }
                loop {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if stream.set_nonblocking(false).is_err() {
                                continue;
                            }
                            if active_connections_clone.fetch_add(1, Ordering::AcqRel)
                                >= MAX_CONCURRENT_CONNECTIONS
                            {
                                active_connections_clone.fetch_sub(1, Ordering::AcqRel);
                                let _ = stream.write_all(
                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n",
                                );
                                let _ = stream.flush();
                                continue;
                            }
                            let schema = schema.clone();
                            let intercepted = intercepted_clone.clone();
                            let network_calls = network_calls_clone.clone();
                            let breaches = schema_breaches_clone.clone();
                            let active = active_connections_clone.clone();
                            let tls_cache = tls_cache.clone();
                            let handle = thread::spawn(move || {
                                handle_connection(
                                    stream,
                                    &schema,
                                    &intercepted,
                                    &network_calls,
                                    max_captured_requests,
                                    &breaches,
                                    &tls_cache,
                                );
                                active.fetch_sub(1, Ordering::AcqRel);
                            });
                            let mut guard = workers_clone.lock().unwrap_or_else(|e| e.into_inner());
                            guard.retain(|worker| !worker.is_finished());
                            guard.push(handle);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(_) => break,
                    }
                }
            }
        });

        Ok(Self {
            port,
            is_running,
            intercepted,
            network_calls,
            schema_breaches,
            active_connections,
            server_thread: Some(server_thread),
            workers,
        })
    }

    /// Reserve an unused loopback port for a listener bound inside the isolated network namespace.
    pub fn reserve_loopback_port() -> Result<u16, DeltaError> {
        let probe = TcpListener::bind("127.0.0.1:0").map_err(DeltaError::IoError)?;
        Ok(probe.local_addr().map_err(DeltaError::IoError)?.port())
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Drain all recorded network mutations intercepted during execution.
    pub fn drain_intercepted(&self) -> Vec<InterceptedRequest> {
        let mut guard = self.intercepted.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *guard)
    }

    /// Count of routes refused outside the registered schema, as a scalar summary metric.
    pub fn schema_breaches(&self) -> usize {
        self.schema_breaches.load(Ordering::Relaxed)
    }

    pub fn network_calls(&self) -> usize {
        self.network_calls.load(Ordering::Relaxed)
    }

    /// Number of connections currently being served.
    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Relaxed)
    }
}

impl Drop for TransparentProxy {
    fn drop(&mut self) {
        self.is_running.store(false, Ordering::Relaxed);
        if let Some(handle) = self.server_thread.take() {
            let _ = handle.join();
        }
        for worker in self
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            let _ = worker.join();
        }
    }
}

/// Bounded request buffer: a single intercepted request never exceeds this ceiling.
const REQUEST_BUFFER_BYTES: usize = 16 * 1024;

/// Upper bound on simultaneously served proxy connections.
const MAX_CONCURRENT_CONNECTIONS: usize = 32;

/// Offset of the request head terminator, marking the start of the body.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Declared body length from the request head; rejects invalid, duplicate `Content-Length`,
/// or `Transfer-Encoding` framing.
fn declared_content_length(head: &[u8]) -> Result<Option<usize>, ()> {
    let mut found: Option<usize> = None;
    for line in String::from_utf8_lossy(head).lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim();
        if key.eq_ignore_ascii_case("transfer-encoding") {
            return Err(());
        }
        if key.eq_ignore_ascii_case("content-length") {
            let parsed = value.trim().parse::<usize>().map_err(|_| ())?;
            if found.is_some() {
                return Err(());
            }
            found = Some(parsed);
        }
    }
    Ok(found)
}

/// Whether the buffered bytes hold a complete request head and its declared body.
fn request_is_complete(buf: &[u8]) -> bool {
    match find_head_end(buf) {
        Some(head_end) => match declared_content_length(&buf[..head_end]) {
            Ok(Some(len)) => buf.len() - (head_end + 4) >= len,
            Ok(None) => true,
            Err(()) => true,
        },
        None => false,
    }
}

/// Read a single intercepted request, tolerating TCP segmentation and stream timeouts.
fn read_request_from<R: Read>(reader: &mut R) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; REQUEST_BUFFER_BYTES];
    let mut filled = 0usize;
    loop {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => {
                filled += n;
                if request_is_complete(&buf[..filled]) || filled == buf.len() {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if filled == 0 {
        return None;
    }
    buf.truncate(filled);
    Some(buf)
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn parse_http_request(raw_request: &[u8]) -> Option<ParsedHttpRequest> {
    let head_end = find_head_end(raw_request)?;
    let body_offset = head_end + 4;
    let content_length = declared_content_length(&raw_request[..head_end]).ok()?;
    let raw_body = &raw_request[body_offset..];
    if let Some(len) = content_length
        && raw_body.len() < len
    {
        return None;
    }

    let head_text = String::from_utf8_lossy(&raw_request[..head_end]);
    let mut lines = head_text.lines();
    let parts: Vec<&str> = lines.next()?.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_uppercase();
    let target = parts[1].to_string();

    let mut headers = HashMap::new();
    let mut seen_host = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let (key, value) = line.split_once(':')?;
        let key_trimmed = key.trim();
        let val_trimmed = value.trim();
        if key_trimmed.is_empty() {
            return None;
        }
        if key_trimmed.eq_ignore_ascii_case("host") {
            if seen_host {
                return None;
            }
            seen_host = true;
        }
        headers.insert(key_trimmed.to_string(), val_trimmed.to_string());
    }
    let body = match content_length {
        Some(len) => raw_body[..len].to_vec(),
        None => raw_body.to_vec(),
    };

    Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn push_intercepted(
    intercepted: &Arc<Mutex<Vec<InterceptedRequest>>>,
    network_calls: &Arc<AtomicUsize>,
    max_captured_requests: usize,
    record: InterceptedRequest,
) {
    let call_number = network_calls.fetch_add(1, Ordering::Relaxed) + 1;
    if call_number <= max_captured_requests.saturating_add(1) {
        intercepted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(record);
    }
}

fn serve_schema_response<W: Write>(
    writer: &mut W,
    schema: &NetworkMockSchema,
    intercepted: &Arc<Mutex<Vec<InterceptedRequest>>>,
    network_calls: &Arc<AtomicUsize>,
    max_captured_requests: usize,
    schema_breaches: &Arc<AtomicUsize>,
    request: ParsedHttpRequest,
) {
    let (status_code, response_headers, response_body, delay) =
        resolve_mock_response(schema, &request.method, &request.target, schema_breaches);

    // Record before writing so a client that drains immediately after observing the response
    // cannot race the ledger update.
    push_intercepted(
        intercepted,
        network_calls,
        max_captured_requests,
        InterceptedRequest {
            method: request.method,
            url: request.target,
            headers: request.headers,
            request_body: request.body,
            response_status: status_code,
            response_body: response_body.clone(),
        },
    );
    if !delay.is_zero() {
        thread::sleep(delay);
    }
    let _ = writer.write_all(&mock_response_bytes(
        status_code,
        &response_headers,
        &response_body,
    ));
}

static JITTER_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_jitter_u64() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = JITTER_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut z = nanos ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Compute simulated network delay in `[latency_ms - jitter_ms, latency_ms + jitter_ms]` clamped at 0.
pub fn compute_delay(latency_ms: u64, jitter_ms: u64) -> Duration {
    if latency_ms == 0 && jitter_ms == 0 {
        return Duration::ZERO;
    }
    if jitter_ms == 0 {
        return Duration::from_millis(latency_ms);
    }
    let low = latency_ms.saturating_sub(jitter_ms);
    let high = latency_ms.saturating_add(jitter_ms);
    let span = high - low;
    let offset = match span.checked_add(1) {
        Some(width) => next_jitter_u64() % width,
        None => next_jitter_u64(),
    };
    Duration::from_millis(low.saturating_add(offset))
}

fn resolve_mock_response(
    schema: &NetworkMockSchema,
    method: &str,
    url: &str,
    schema_breaches: &Arc<AtomicUsize>,
) -> (u16, HashMap<String, String>, Vec<u8>, Duration) {
    match schema.match_route(method, url) {
        Some(mock) => (
            mock.status_code,
            mock.headers.clone(),
            mock.body.clone(),
            compute_delay(mock.latency_ms, mock.jitter_ms),
        ),
        None => {
            schema_breaches.fetch_add(1, Ordering::Relaxed);
            (
                400,
                json_headers(),
                b"{\"error\":\"Schema boundary breach: unregistered endpoint\"}".to_vec(),
                Duration::ZERO,
            )
        }
    }
}

fn sanitize_header_component(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| ch != '\r' && ch != '\n' && ch != '\0')
        .collect()
}

fn mock_response_bytes(
    status_code: u16,
    headers: &HashMap<String, String>,
    body: &[u8],
) -> Vec<u8> {
    let reason = match status_code {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let mut bytes = format!("HTTP/1.1 {status_code} {reason}\r\n").into_bytes();
    for (key, value) in headers {
        let clean_key = sanitize_header_component(key);
        if clean_key.is_empty()
            || clean_key.contains(':')
            || clean_key.eq_ignore_ascii_case("content-length")
            || clean_key.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        let clean_val = sanitize_header_component(value);
        bytes.extend_from_slice(format!("{clean_key}: {clean_val}\r\n").as_bytes());
    }
    bytes.extend_from_slice(
        format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    bytes.extend_from_slice(body);
    bytes
}

const MAX_TLS_CACHE_ENTRIES: usize = 64;

fn cached_tls_config(host: &str, cache: &TlsConfigCache) -> Option<Arc<rustls::ServerConfig>> {
    if let Some(existing) = cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(host)
        .cloned()
    {
        return Some(existing);
    }

    let certificate = rcgen::generate_simple_self_signed(vec![host.to_string()]).ok()?;
    let cert_der = rustls::pki_types::CertificateDer::from(certificate.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der()),
    );
    // Keep ring provider so minimal C-only toolchains build without cmake/nasm (rustls 0.23 deprecated it solely for PQ TLS).
    #[allow(deprecated)]
    let config = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .ok()?,
    );
    let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_TLS_CACHE_ENTRIES && !guard.contains_key(host) {
        return Some(config);
    }
    Some(guard.entry(host.to_string()).or_insert(config).clone())
}

#[allow(clippy::too_many_arguments)]
fn handle_tls_connection(
    stream: TcpStream,
    target: &str,
    schema: &NetworkMockSchema,
    intercepted: &Arc<Mutex<Vec<InterceptedRequest>>>,
    network_calls: &Arc<AtomicUsize>,
    max_captured_requests: usize,
    schema_breaches: &Arc<AtomicUsize>,
    tls_cache: &TlsConfigCache,
) {
    let host = normalize_host(target);
    let Some(config) = cached_tls_config(&host, tls_cache) else {
        return;
    };
    let Ok(connection) = rustls::ServerConnection::new(config) else {
        return;
    };
    let mut tls = rustls::StreamOwned::new(connection, stream);
    let Some(raw_request) = read_request_from(&mut tls) else {
        return;
    };
    let Some(mut parsed) = parse_http_request(&raw_request) else {
        let _ = tls.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        return;
    };
    if parsed.target.starts_with('/') {
        parsed.target = format!("https://{host}{}", parsed.target);
    } else if !parsed.target.starts_with("https://") && !parsed.target.starts_with("http://") {
        parsed.target = format!("https://{host}/{}", parsed.target);
    }
    serve_schema_response(
        &mut tls,
        schema,
        intercepted,
        network_calls,
        max_captured_requests,
        schema_breaches,
        parsed,
    );
}

/// Parse HTTP request, enforce schema boundaries, and return deterministic response.
fn handle_connection(
    mut stream: TcpStream,
    schema: &NetworkMockSchema,
    intercepted: &Arc<Mutex<Vec<InterceptedRequest>>>,
    network_calls: &Arc<AtomicUsize>,
    max_captured_requests: usize,
    schema_breaches: &Arc<AtomicUsize>,
    tls_cache: &TlsConfigCache,
) {
    // Enforce 500ms timeout bound on connection operations.
    let timeout = Some(Duration::from_millis(500));
    if stream.set_read_timeout(timeout).is_err() || stream.set_write_timeout(timeout).is_err() {
        return;
    }

    let Some(raw_request) = read_request_from(&mut stream) else {
        return;
    };
    let Some(parsed) = parse_http_request(&raw_request) else {
        let _ = stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
        return;
    };

    if parsed.method == "CONNECT" {
        let host = normalize_host(&parsed.target);
        if !schema.allows_host(&host) {
            schema_breaches.fetch_add(1, Ordering::Relaxed);
            push_intercepted(
                intercepted,
                network_calls,
                max_captured_requests,
                InterceptedRequest {
                    method: parsed.method,
                    url: parsed.target,
                    headers: HashMap::new(),
                    request_body: Vec::new(),
                    response_status: 403,
                    response_body: Vec::new(),
                },
            );
            let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        if stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }
        handle_tls_connection(
            stream,
            &parsed.target,
            schema,
            intercepted,
            network_calls,
            max_captured_requests,
            schema_breaches,
            tls_cache,
        );
        return;
    }

    let header_host = parsed
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, val)| val.as_str());
    let target_host = absolute_url_host(&parsed.target);
    let host_disallowed = !schema.allowed_hosts.is_empty()
        && (header_host.is_some_and(|h| !schema.allows_host(h))
            || target_host
                .as_deref()
                .is_some_and(|h| !schema.allows_host(h)));
    if host_disallowed {
        schema_breaches.fetch_add(1, Ordering::Relaxed);
        let body = b"{\"error\":\"Schema boundary breach: host not allowed\"}".to_vec();
        push_intercepted(
            intercepted,
            network_calls,
            max_captured_requests,
            InterceptedRequest {
                method: parsed.method,
                url: parsed.target,
                headers: parsed.headers,
                request_body: parsed.body,
                response_status: 403,
                response_body: body.clone(),
            },
        );
        let _ = stream.write_all(&mock_response_bytes(403, &json_headers(), &body));
        return;
    }

    serve_schema_response(
        &mut stream,
        schema,
        intercepted,
        network_calls,
        max_captured_requests,
        schema_breaches,
        parsed,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn connect_returns_tunnel_ack_and_mock_payload() {
        let mut schema = NetworkMockSchema::new();
        schema.register_endpoint(
            "GET",
            "https://httpbin.org/get",
            MockResponse {
                body: br#"{"mocked":true}"#.to_vec(),
                ..MockResponse::default()
            },
        );
        let proxy = TransparentProxy::start(schema).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        stream
            .write_all(b"CONNECT httpbin.org:443 HTTP/1.1\r\nHost: httpbin.org\r\n\r\n")
            .unwrap();
        let mut response = [0u8; 64];
        let count = stream.read(&mut response).unwrap();
        assert!(String::from_utf8_lossy(&response[..count]).contains("200 Connection Established"));
    }
    #[test]
    fn slow_connection_does_not_block_other_clients() {
        let mut schema = NetworkMockSchema::new();
        schema.register_endpoint("GET", "/fast", MockResponse::default());
        let proxy = TransparentProxy::start(schema).unwrap();
        let addr = ("127.0.0.1", proxy.port());

        // Hold a partial request open. A serialized server would stay blocked in read until the
        // 500ms connection timeout, leaving the second client unanswered.
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\n")
            .unwrap();
        slow.flush().unwrap();

        let deadline = std::time::Instant::now() + Duration::from_millis(200);
        while proxy.active_connections() == 0 && std::time::Instant::now() < deadline {
            thread::yield_now();
        }
        assert_eq!(proxy.active_connections(), 1);

        let mut fast = TcpStream::connect(addr).unwrap();
        fast.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        fast.write_all(b"GET /fast HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut response = [0u8; 32];
        let read = fast.read(&mut response).unwrap();
        assert!(read > 0);
    }
    #[test]
    fn connect_rejects_hosts_outside_absolute_route_allowlist() {
        let mut schema = NetworkMockSchema::new();
        schema.register_endpoint(
            "GET",
            "https://allowed.example/secure",
            MockResponse::default(),
        );
        let proxy = TransparentProxy::start(schema).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        stream
            .write_all(b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example\r\n\r\n")
            .unwrap();
        let mut response = [0u8; 64];
        let count = stream.read(&mut response).unwrap();
        assert!(String::from_utf8_lossy(&response[..count]).contains("403 Forbidden"));
        assert_eq!(proxy.schema_breaches(), 1);
        let mutations = proxy.drain_intercepted();
        assert_eq!(mutations.len(), 1);
        assert_eq!(mutations[0].response_status, 403);
    }
    #[test]
    fn plain_http_rejects_disallowed_host_header() {
        let mut schema = NetworkMockSchema::new();
        schema.register_endpoint(
            "GET",
            "https://allowed.example/secure",
            MockResponse::default(),
        );
        let proxy = TransparentProxy::start(schema).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        stream
            .write_all(b"GET /secure HTTP/1.1\r\nHost: blocked.example\r\n\r\n")
            .unwrap();
        let mut response = [0u8; 64];
        let count = stream.read(&mut response).unwrap();
        assert!(String::from_utf8_lossy(&response[..count]).contains("403 Forbidden"));
        assert_eq!(proxy.schema_breaches(), 1);
    }

    #[test]
    fn connect_handles_bracketed_ipv6_authority() {
        let mut schema = NetworkMockSchema::new();
        schema.register_endpoint("GET", "https://[::1]/status", MockResponse::default());
        let proxy = TransparentProxy::start(schema).unwrap();
        let mut stream = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        stream
            .write_all(b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n")
            .unwrap();
        let mut response = [0u8; 64];
        let count = stream.read(&mut response).unwrap();
        assert!(String::from_utf8_lossy(&response[..count]).contains("200 Connection Established"));
    }

    #[test]
    fn compute_delay_honors_latency_and_jitter_bounds() {
        assert_eq!(compute_delay(0, 0), Duration::ZERO);
        assert_eq!(compute_delay(45, 0), Duration::from_millis(45));

        for _ in 0..100 {
            let d = compute_delay(50, 20);
            assert!(d >= Duration::from_millis(30) && d <= Duration::from_millis(70));

            let clamped = compute_delay(5, 20);
            assert!(clamped <= Duration::from_millis(25));
        }
    }

    #[test]
    fn proxy_applies_configured_egress_latency() {
        let mut schema = NetworkMockSchema::new();
        schema.register_endpoint(
            "GET",
            "/v1/slow",
            MockResponse {
                latency_ms: 45,
                jitter_ms: 0,
                ..MockResponse::default()
            },
        );
        let proxy = TransparentProxy::start(schema).unwrap();
        let start = std::time::Instant::now();
        let mut stream = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
        stream
            .write_all(b"GET /v1/slow HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).unwrap();
        let elapsed = start.elapsed();

        assert!(String::from_utf8_lossy(&response).contains("200 OK"));
        assert!(
            elapsed >= Duration::from_millis(40),
            "expected simulated delay >= 40ms, observed {elapsed:?}"
        );
        assert_eq!(proxy.drain_intercepted().len(), 1);
    }

    #[test]
    fn mock_response_bytes_strips_crlf_headers() {
        let mut headers = HashMap::new();
        headers.insert(
            "X-Test\r\nInjected".to_string(),
            "ok\r\nSet-Cookie: evil=1".to_string(),
        );
        headers.insert("Bad:Name".to_string(), "value".to_string());
        let raw = mock_response_bytes(200, &headers, b"hello");
        let text = String::from_utf8(raw).unwrap();
        assert!(!text.contains("Bad:Name"));
        assert!(text.contains("X-TestInjected: okSet-Cookie: evil=1\r\n"));
        assert!(!text.contains("\r\nSet-Cookie:"));
    }

    #[test]
    fn proxy_rejects_ambiguous_content_length_multiple_hosts_and_truncated_requests() {
        let mut schema = NetworkMockSchema::new();
        schema.register_endpoint(
            "POST",
            "https://pay.example/v1/pay",
            MockResponse::default(),
        );
        let proxy = TransparentProxy::start(schema).unwrap();

        for bad_payload in [
            &b"POST /v1/pay HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\nabcde"[..],
            &b"POST /v1/pay HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"[..],
            &b"POST /v1/pay HTTP/1.1\r\nHost: 127.0.0.1"[..],
            &b"POST /v1/pay HTTP/1.1\r\nHost: pay.example\r\nContent-Length: 10\r\n\r\nhi"[..],
            &b"POST /v1/pay HTTP/1.1\r\nHost: pay.example\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"[..],
        ] {
            let mut stream = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            stream.write_all(bad_payload).unwrap();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut resp = Vec::new();
            stream.read_to_end(&mut resp).unwrap();
            assert!(
                String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400 Bad Request"),
                "expected 400 Bad Request, got: {:?}",
                String::from_utf8_lossy(&resp)
            );
        }

        for spoofed in [
            &b"CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n"[..],
            &b"GET http://evil.example/steal HTTP/1.1\r\nHost: pay.example\r\n\r\n"[..],
        ] {
            let mut unallowed = TcpStream::connect(("127.0.0.1", proxy.port())).unwrap();
            unallowed.write_all(spoofed).unwrap();
            let mut denied_resp = Vec::new();
            unallowed.read_to_end(&mut denied_resp).unwrap();
            assert!(String::from_utf8_lossy(&denied_resp).contains("403 Forbidden"));
        }
        assert_eq!(proxy.schema_breaches(), 2);
    }

    proptest::proptest! {
        #[test]
        fn parse_http_request_never_panics_on_arbitrary_bytes(
            raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)
        ) {
            let _ = parse_http_request(&raw);
        }
    }
}

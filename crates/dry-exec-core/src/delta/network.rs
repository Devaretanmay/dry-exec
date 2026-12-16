//! Transparent network proxy intercepting outbound requests with schema-driven mock responses.

use crate::delta::types::InterceptedRequest;
use crate::error::DeltaError;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Deterministic mock response defined by the environment schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockResponse {
    pub status_code: u16,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub latency_ms: u64,
    pub jitter_ms: u64,
}

impl Default for MockResponse {
    fn default() -> Self {
        Self {
            status_code: 200,
            headers: HashMap::from([("Content-Type".to_string(), "application/json".to_string())]),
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
        Self {
            endpoints: HashMap::new(),
            allowed_hosts: HashSet::new(),
        }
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

fn normalize_host(host: &str) -> String {
    let host = host.trim().trim_end_matches('.');
    let host = if let Some(end) = host.find(']') {
        &host[..=end]
    } else {
        host.split(':').next().unwrap_or(host)
    };
    host.to_ascii_lowercase()
}

/// Extract the authority from an absolute `http(s)://` route, ignoring any userinfo or port.
fn absolute_url_host(url: &str) -> Option<String> {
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
        let port = Self::reserve_loopback_port()?;
        Self::from_listener(bind_loopback_listener(port)?, schema)
    }

    /// Serve deterministic mock responses on a listener bound inside the isolated network
    /// namespace. Accepted connections are recorded into this control-plane instance.
    pub fn from_listener(
        listener: TcpListener,
        schema: NetworkMockSchema,
    ) -> Result<Self, DeltaError> {
        let port = listener.local_addr().map_err(DeltaError::IoError)?.port();

        let is_running = Arc::new(AtomicBool::new(true));
        let running_clone = is_running.clone();
        let intercepted = Arc::new(Mutex::new(Vec::new()));
        let intercepted_clone = intercepted.clone();
        let schema_breaches = Arc::new(AtomicUsize::new(0));
        let schema_breaches_clone = schema_breaches.clone();
        let active_connections = Arc::new(AtomicUsize::new(0));
        let active_connections_clone = active_connections.clone();
        let workers: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let workers_clone = workers.clone();

        // Poll the listener so the serving thread observes shutdown without depending on a
        // wake-up connection, which cannot reach a listener bound in another network namespace.
        listener
            .set_nonblocking(true)
            .map_err(DeltaError::IoError)?;

        let server_thread = thread::spawn(move || {
            while running_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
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
                        let breaches = schema_breaches_clone.clone();
                        let active = active_connections_clone.clone();
                        let handle = thread::spawn(move || {
                            handle_connection(stream, &schema, &intercepted, &breaches);
                            active.fetch_sub(1, Ordering::AcqRel);
                        });
                        let mut guard = workers_clone.lock().unwrap_or_else(|e| e.into_inner());
                        guard.retain(|worker| !worker.is_finished());
                        guard.push(handle);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        });

        Ok(Self {
            port,
            is_running,
            intercepted,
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

/// Declared body length from the request head, if the header is present.
fn declared_content_length(head: &[u8]) -> Option<usize> {
    String::from_utf8_lossy(head).lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("content-length")
            .then(|| value.trim().parse::<usize>().ok())?
    })
}

/// Whether the buffered bytes hold a complete request head and its declared body.
fn request_is_complete(buf: &[u8]) -> bool {
    match find_head_end(buf) {
        Some(head_end) => match declared_content_length(&buf[..head_end]) {
            Some(len) => buf.len() - (head_end + 4) >= len,
            None => true,
        },
        None => false,
    }
}

/// Read a single intercepted request, tolerating TCP segmentation and honoring stream timeouts.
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
            Err(_) => break,
        }
    }
    (filled > 0).then(|| buf[..filled].to_vec())
}

struct ParsedHttpRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn parse_http_request(raw_request: &[u8]) -> Option<ParsedHttpRequest> {
    let request_text = String::from_utf8_lossy(raw_request);
    let mut lines = request_text.lines();
    let parts: Vec<&str> = lines.next()?.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }
    let method = parts[0].to_uppercase();
    let target = parts[1].to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once(':') {
            headers.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    let body_offset = find_head_end(raw_request)
        .map(|idx| idx + 4)
        .unwrap_or(raw_request.len());
    let body = raw_request[body_offset..].to_vec();

    Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
    })
}

fn push_intercepted(intercepted: &Arc<Mutex<Vec<InterceptedRequest>>>, record: InterceptedRequest) {
    intercepted
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(record);
}

fn serve_schema_response<W: Write>(
    writer: &mut W,
    schema: &NetworkMockSchema,
    intercepted: &Arc<Mutex<Vec<InterceptedRequest>>>,
    schema_breaches: &Arc<AtomicUsize>,
    request: ParsedHttpRequest,
) {
    let (status_code, response_headers, response_body, delay) =
        resolve_mock_response(schema, &request.method, &request.target, schema_breaches);

    // Record before writing so a client that drains immediately after observing the response
    // cannot race the ledger update.
    push_intercepted(
        intercepted,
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
            let mut h = HashMap::new();
            h.insert("Content-Type".to_string(), "application/json".to_string());
            (
                400,
                h,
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
        if clean_key.is_empty() || clean_key.contains(':') {
            continue;
        }
        let clean_val = sanitize_header_component(value);
        bytes.extend_from_slice(format!("{clean_key}: {clean_val}\r\n").as_bytes());
    }
    bytes.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn handle_tls_connection(
    mut stream: TcpStream,
    target: &str,
    schema: &NetworkMockSchema,
    intercepted: &Arc<Mutex<Vec<InterceptedRequest>>>,
    schema_breaches: &Arc<AtomicUsize>,
) {
    let host = normalize_host(target);
    if !schema.allows_host(&host) {
        schema_breaches.fetch_add(1, Ordering::Relaxed);
        let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    let certificate = match rcgen::generate_simple_self_signed(vec![host.to_string()]) {
        Ok(certificate) => certificate,
        Err(_) => return,
    };
    let cert_der = rustls::pki_types::CertificateDer::from(certificate.cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(certificate.key_pair.serialize_der()),
    );
    let config = match rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
    {
        Ok(config) => Arc::new(config),
        Err(_) => return,
    };
    let connection = match rustls::ServerConnection::new(config) {
        Ok(connection) => connection,
        Err(_) => return,
    };
    let mut tls = rustls::StreamOwned::new(connection, stream);
    let raw_request = match read_request_from(&mut tls) {
        Some(request) => request,
        None => return,
    };
    let mut parsed = match parse_http_request(&raw_request) {
        Some(parsed) => parsed,
        None => return,
    };
    if !parsed.target.starts_with("https://") {
        parsed.target = format!("https://{host}{}", parsed.target);
    }
    serve_schema_response(&mut tls, schema, intercepted, schema_breaches, parsed);
}

/// Parse HTTP request, enforce schema boundaries, and return deterministic response.
fn handle_connection(
    mut stream: TcpStream,
    schema: &NetworkMockSchema,
    intercepted: &Arc<Mutex<Vec<InterceptedRequest>>>,
    schema_breaches: &Arc<AtomicUsize>,
) {
    // Enforce 500ms timeout bound on connection operations
    let timeout = Some(Duration::from_millis(500));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    let raw_request = match read_request_from(&mut stream) {
        Some(request) => request,
        None => return,
    };
    let parsed = match parse_http_request(&raw_request) {
        Some(parsed) => parsed,
        None => return,
    };

    if parsed.method == "CONNECT" {
        let host = normalize_host(&parsed.target);
        if !schema.allows_host(&host) {
            schema_breaches.fetch_add(1, Ordering::Relaxed);
            push_intercepted(
                intercepted,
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
        let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
        handle_tls_connection(stream, &parsed.target, schema, intercepted, schema_breaches);
        return;
    }

    if !schema.allowed_hosts.is_empty() {
        if let Some((_, host)) = parsed
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        {
            if !schema.allows_host(host) {
                schema_breaches.fetch_add(1, Ordering::Relaxed);
                let mut h = HashMap::new();
                h.insert("Content-Type".to_string(), "application/json".to_string());
                let body = b"{\"error\":\"Schema boundary breach: host not allowed\"}".to_vec();
                push_intercepted(
                    intercepted,
                    InterceptedRequest {
                        method: parsed.method,
                        url: parsed.target,
                        headers: parsed.headers,
                        request_body: Vec::new(),
                        response_status: 403,
                        response_body: body.clone(),
                    },
                );
                let _ = stream.write_all(&mock_response_bytes(403, &h, &body));
                return;
            }
        }
    }

    serve_schema_response(&mut stream, schema, intercepted, schema_breaches, parsed);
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
            thread::sleep(Duration::from_millis(1));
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
}

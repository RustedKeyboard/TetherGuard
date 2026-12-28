use crate::crypto::sha256_hex;
use crate::pki::parse_group_id_from_sni;
use crate::protocol::{read_frame, read_frame_with_timeout, write_frame, WireFrame};
use rustls::server::Acceptor;
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::ServerName;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, BufReader, BufWriter, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::time;
use tokio_rustls::client::TlsStream as ClientTlsStream;
use tokio_rustls::server::{StartHandshake, TlsStream as ServerTlsStream};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

const DEFAULT_BUFFER_CAPACITY: usize = 64 * 1024;

/// Buffered bidirectional framed transport over any async byte stream (e.g., mTLS `TlsStream`).
pub struct FramedTunnel<S> {
    reader: BufReader<ReadHalf<S>>,
    writer: BufWriter<WriteHalf<S>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> FramedTunnel<S> {
    pub fn new(stream: S) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: BufReader::with_capacity(DEFAULT_BUFFER_CAPACITY, r),
            writer: BufWriter::with_capacity(DEFAULT_BUFFER_CAPACITY, w),
        }
    }

    pub async fn send_frame(&mut self, frame: &WireFrame) -> Result<(), String> {
        write_frame(&mut self.writer, frame).await
    }

    pub async fn recv_frame(&mut self) -> Result<Option<WireFrame>, String> {
        read_frame(&mut self.reader).await
    }

    pub async fn recv_frame_with_timeout(
        &mut self,
        idle_timeout: Duration,
    ) -> Result<Option<WireFrame>, String> {
        read_frame_with_timeout(&mut self.reader, idle_timeout).await
    }

    /// Split into independent buffered reader and writer halves for concurrent full-duplex tasks.
    pub fn into_split(self) -> (BufReader<ReadHalf<S>>, BufWriter<WriteHalf<S>>) {
        (self.reader, self.writer)
    }
}

/// Configuration for initiating an outbound mTLS 1.3 reverse-tunnel connection.
#[derive(Clone)]
pub struct TunnelClientConfig {
    pub endpoints: Vec<String>,
    pub server_sni: String,
    pub tls_config: Arc<ClientConfig>,
    pub connect_timeout: Duration,
    pub handshake_timeout: Duration,
}

impl TunnelClientConfig {
    pub fn new(
        primary_addr: String,
        fallback_addr: Option<String>,
        server_sni: String,
        tls_config: Arc<ClientConfig>,
    ) -> Self {
        let mut endpoints = vec![primary_addr.clone()];
        if let Some(fb) = fallback_addr {
            let trimmed = fb.trim();
            if !trimmed.is_empty() && trimmed != primary_addr {
                endpoints.push(trimmed.to_string());
            }
        }
        Self {
            endpoints,
            server_sni,
            tls_config,
            connect_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

/// Open a TCP connection (`TCP_NODELAY`) and perform a pinned TLS 1.3 mTLS handshake
/// against `addr` using `server_sni`, returning a `ClientTlsStream<TcpStream>`.
pub async fn connect_mtls_stream(
    addr: &str,
    server_sni: &str,
    tls_config: Arc<ClientConfig>,
    connect_timeout: Duration,
    handshake_timeout: Duration,
) -> Result<ClientTlsStream<TcpStream>, String> {
    let tcp = match time::timeout(connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(format!("TCP connect to {} failed: {}", addr, e)),
        Err(_) => return Err(format!("TCP connect to {} timed out", addr)),
    };
    let _ = tcp.set_nodelay(true);

    let server_name = ServerName::try_from(server_sni.to_string())
        .map_err(|e| format!("Invalid server SNI '{}': {}", server_sni, e))?;

    let connector = TlsConnector::from(tls_config);
    match time::timeout(handshake_timeout, connector.connect(server_name, tcp)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(format!(
            "mTLS handshake rejected/failed (server identity mismatch or client key refused): {}",
            e
        )),
        Err(_) => Err("mTLS handshake timed out".to_string()),
    }
}

/// Open a framed mTLS 1.3 reverse-tunnel client connection.
pub async fn connect_mtls(
    addr: &str,
    server_sni: &str,
    tls_config: Arc<ClientConfig>,
    connect_timeout: Duration,
    handshake_timeout: Duration,
) -> Result<FramedTunnel<ClientTlsStream<TcpStream>>, String> {
    let stream = connect_mtls_stream(
        addr,
        server_sni,
        tls_config,
        connect_timeout,
        handshake_timeout,
    )
    .await?;
    Ok(FramedTunnel::new(stream))
}

/// Exponential reconnect backoff with primary/fallback endpoint rotation and healthy-session reset.
#[derive(Clone, Debug)]
pub struct ReconnectBackoff {
    min_secs: u64,
    max_secs: u64,
    healthy_reset_after: Duration,
    current_secs: u64,
    endpoint_index: usize,
}

impl ReconnectBackoff {
    pub fn new(min_secs: u64, max_secs: u64, healthy_reset_after: Duration) -> Self {
        let min_s = min_secs.max(1);
        let max_s = max_secs.max(min_s);
        Self {
            min_secs: min_s,
            max_secs: max_s,
            healthy_reset_after,
            current_secs: min_s,
            endpoint_index: 0,
        }
    }

    pub fn current_endpoint<'a>(&self, endpoints: &'a [String]) -> Option<&'a str> {
        if endpoints.is_empty() {
            return None;
        }
        Some(endpoints[self.endpoint_index % endpoints.len()].as_str())
    }

    pub fn reset(&mut self) {
        self.current_secs = self.min_secs;
    }

    /// Record a failed/ended session that lasted `session_duration` and return the delay to wait
    /// before the next reconnect attempt, rotating to the next endpoint when multiple exist.
    pub fn on_disconnect(&mut self, session_duration: Duration, endpoint_count: usize) -> Duration {
        if session_duration >= self.healthy_reset_after {
            self.current_secs = self.min_secs;
        }
        let wait = Duration::from_secs(self.current_secs);
        self.current_secs = (self.current_secs.saturating_mul(2)).min(self.max_secs);
        if endpoint_count > 1 {
            self.endpoint_index = (self.endpoint_index + 1) % endpoint_count;
        }
        wait
    }
}

/// Rejection metadata returned during server-side mTLS ClientHello inspection or handshake completion.
#[derive(Clone, Debug)]
pub struct HandshakeReject {
    pub peer_addr: String,
    pub peer_ip: String,
    pub target: String,
    pub reason: String,
    pub detail: String,
}

/// Result of inspecting a TLS ClientHello for canonical `<group_id>.tether.internal` SNI routing.
pub struct InspectedClientHello {
    pub start_handshake: StartHandshake<TcpStream>,
    pub sni: String,
    pub group_id: String,
    pub peer_addr: String,
    pub peer_ip: String,
}

/// Result of completing a verified TLS 1.3 mTLS server handshake.
pub struct AcceptedTunnel {
    pub stream: ServerTlsStream<TcpStream>,
    pub peer_cert_sha256: String,
}

/// Step 1 of server-side mTLS acceptance: set `TCP_NODELAY`, read ClientHello lazily within
/// `timeout`, extract SNI, and validate `<group_id>.tether.internal`.
pub async fn accept_client_hello(
    stream: TcpStream,
    timeout: Duration,
) -> Result<InspectedClientHello, HandshakeReject> {
    let (peer_addr, peer_ip) = match stream.peer_addr() {
        Ok(a) => (a.to_string(), a.ip().to_string()),
        Err(_) => ("unknown".to_string(), "unknown".to_string()),
    };
    let _ = stream.set_nodelay(true);

    let start_handshake =
        match time::timeout(timeout, LazyConfigAcceptor::new(Acceptor::default(), stream)).await {
            Ok(Ok(sh)) => sh,
            Ok(Err(e)) => {
                return Err(HandshakeReject {
                    peer_addr,
                    peer_ip,
                    target: "tls_handshake".to_string(),
                    reason: "Invalid TLS ClientHello".to_string(),
                    detail: e.to_string(),
                });
            }
            Err(_) => {
                return Err(HandshakeReject {
                    peer_addr,
                    peer_ip,
                    target: "tls_handshake".to_string(),
                    reason: "TLS ClientHello timed out".to_string(),
                    detail: "timeout".to_string(),
                });
            }
        };

    let sni = match start_handshake.client_hello().server_name() {
        Some(name) => name.to_string(),
        None => {
            return Err(HandshakeReject {
                peer_addr,
                peer_ip,
                target: "tls_handshake".to_string(),
                reason: "Missing SNI".to_string(),
                detail: "ClientHello omitted SNI".to_string(),
            });
        }
    };

    let group_id = match parse_group_id_from_sni(&sni) {
        Some(id) => id.to_string(),
        None => {
            return Err(HandshakeReject {
                peer_addr,
                peer_ip,
                target: sni.clone(),
                reason: "Unrecognized SNI".to_string(),
                detail: format!("SNI '{}' is not a valid Tether group SNI", sni),
            });
        }
    };

    Ok(InspectedClientHello {
        start_handshake,
        sni,
        group_id,
        peer_addr,
        peer_ip,
    })
}

/// Step 2 of server-side mTLS acceptance: complete TLS 1.3 mutual authentication using the
/// resolved group `ServerConfig` and extract the SHA-256 fingerprint of the peer leaf certificate.
pub async fn complete_mtls_handshake(
    start_handshake: StartHandshake<TcpStream>,
    server_config: Arc<ServerConfig>,
    timeout: Duration,
    peer_addr: &str,
    peer_ip: &str,
    group_id: &str,
) -> Result<AcceptedTunnel, HandshakeReject> {
    let tls_stream = match time::timeout(timeout, start_handshake.into_stream(server_config)).await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return Err(HandshakeReject {
                peer_addr: peer_addr.to_string(),
                peer_ip: peer_ip.to_string(),
                target: group_id.to_string(),
                reason: "mTLS client certificate verification failed".to_string(),
                detail: e.to_string(),
            });
        }
        Err(_) => {
            return Err(HandshakeReject {
                peer_addr: peer_addr.to_string(),
                peer_ip: peer_ip.to_string(),
                target: group_id.to_string(),
                reason: "mTLS handshake timed out".to_string(),
                detail: "timeout".to_string(),
            });
        }
    };

    let peer_cert_sha256 = match tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
    {
        Some(cert) => sha256_hex(cert.as_ref()),
        None => {
            return Err(HandshakeReject {
                peer_addr: peer_addr.to_string(),
                peer_ip: peer_ip.to_string(),
                target: group_id.to_string(),
                reason: "No client certificate presented".to_string(),
                detail: "peer presented empty certificate chain".to_string(),
            });
        }
    };

    Ok(AcceptedTunnel {
        stream: tls_stream,
        peer_cert_sha256,
    })
}

/// Sliding-window per-IP failed handshake rate limiter with audit-log cooldown suppression.
#[derive(Debug)]
pub struct HandshakeRateLimiter {
    max_failures: usize,
    window: Duration,
    audit_cooldown: Duration,
    failures: HashMap<String, Vec<Instant>>,
    last_audit: HashMap<String, Instant>,
}

impl HandshakeRateLimiter {
    pub fn new(max_failures: usize, window: Duration, audit_cooldown: Duration) -> Self {
        Self {
            max_failures,
            window,
            audit_cooldown,
            failures: HashMap::new(),
            last_audit: HashMap::new(),
        }
    }

    pub fn is_limited(&mut self, peer_ip: &str) -> bool {
        let now = Instant::now();
        if let Some(list) = self.failures.get_mut(peer_ip) {
            list.retain(|t| now.duration_since(*t) < self.window);
            return list.len() >= self.max_failures;
        }
        false
    }

    /// Record a handshake failure for `peer_ip`. Returns `(is_now_limited, should_audit)`.
    pub fn record_failure(&mut self, peer_ip: &str) -> (bool, bool) {
        let now = Instant::now();
        let list = self.failures.entry(peer_ip.to_string()).or_default();
        list.retain(|t| now.duration_since(*t) < self.window);
        list.push(now);
        let limited = list.len() >= self.max_failures;

        let should_audit = match self.last_audit.get(peer_ip) {
            Some(prev) if now.duration_since(*prev) < self.audit_cooldown => false,
            _ => {
                self.last_audit.insert(peer_ip.to_string(), now);
                true
            }
        };
        (limited, should_audit)
    }

    pub fn clear(&mut self, peer_ip: &str) {
        self.failures.remove(peer_ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconnect_backoff_doubles_caps_and_rotates() {
        let eps = vec!["127.0.0.1:9443".to_string(), "10.0.0.2:443".to_string()];
        let mut bo = ReconnectBackoff::new(2, 10, Duration::from_secs(30));
        assert_eq!(bo.current_endpoint(&eps), Some("127.0.0.1:9443"));

        assert_eq!(
            bo.on_disconnect(Duration::from_secs(1), eps.len()),
            Duration::from_secs(2)
        );
        assert_eq!(bo.current_endpoint(&eps), Some("10.0.0.2:443"));

        assert_eq!(
            bo.on_disconnect(Duration::from_secs(1), eps.len()),
            Duration::from_secs(4)
        );
        assert_eq!(bo.current_endpoint(&eps), Some("127.0.0.1:9443"));

        assert_eq!(
            bo.on_disconnect(Duration::from_secs(1), eps.len()),
            Duration::from_secs(8)
        );
        assert_eq!(
            bo.on_disconnect(Duration::from_secs(1), eps.len()),
            Duration::from_secs(10)
        );

        // Long healthy session resets backoff to min_secs.
        assert_eq!(
            bo.on_disconnect(Duration::from_secs(45), eps.len()),
            Duration::from_secs(2)
        );
    }

    #[test]
    fn handshake_rate_limiter_trips_and_clears() {
        let mut lim =
            HandshakeRateLimiter::new(3, Duration::from_secs(60), Duration::from_secs(10));
        assert!(!lim.is_limited("192.0.2.1"));
        assert_eq!(lim.record_failure("192.0.2.1"), (false, true));
        assert_eq!(lim.record_failure("192.0.2.1"), (false, false));
        assert_eq!(lim.record_failure("192.0.2.1"), (true, false));
        assert!(lim.is_limited("192.0.2.1"));
        lim.clear("192.0.2.1");
        assert!(!lim.is_limited("192.0.2.1"));
    }
}

use crate::config::{extract_url_host, DnsProxyConfig, DnsSinkholeMode, UpstreamDnsProtocol};
use crate::error::AgentError;
use crate::platform::HostPlatform;
use async_trait::async_trait;
use guard_policy::{
    evaluate_dns_query, AccountResolution, DnsDecision, LocalDateTime, PolicyDocument, RuleMatch,
    RuleScanner, RuleSource, RulesDocument, SelfProtectionScope,
};
use hickory_proto::op::{Metadata, ResponseCode};
use hickory_proto::rr::rdata::{CNAME, A, AAAA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::Resolver;
use hickory_server::net::runtime::Time;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::zone_handler::MessageResponseBuilder;
use hickory_server::Server;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

const SINKHOLE_TTL_SECS: u32 = 60;
const SAFESEARCH_CNAME_TTL_SECS: u32 = 120;

/// Event emitted by the embedded DNS proxy whenever a query is blocked, rewritten, or triggers a `rules.toml` alert.
#[derive(Clone, Debug)]
pub enum DnsProxyEvent {
    Blocked {
        profile_id: String,
        domain: String,
        matched_rule: String,
        reason: String,
    },
    SafeSearchRewrite {
        profile_id: String,
        domain: String,
        target: &'static str,
    },
    RuleAlerts {
        profile_id: Option<String>,
        domain: String,
        matches: Vec<RuleMatch>,
    },
}

/// Pluggable upstream DNS resolver trait so production uses encrypted `hickory-resolver` DoH/DoT
/// while offline integration tests can inject a deterministic `MockUpstreamResolver`.
#[async_trait]
pub trait UpstreamResolver: Send + Sync {
    async fn resolve(&self, name: &Name, rtype: RecordType) -> Result<Vec<Record>, String>;
}

/// Production upstream resolver backed by `hickory-resolver` (DoH `https-ring`, DoT `tls-ring`, or UDP).
/// Connects directly to `upstream_bootstrap_ips` so it never deadlocks against `127.0.0.1:53`.
pub struct HickoryUpstreamResolver {
    resolver: Resolver<TokioRuntimeProvider>,
}

impl HickoryUpstreamResolver {
    pub fn from_config(cfg: &DnsProxyConfig) -> Result<Self, AgentError> {
        let ips = if cfg.upstream_bootstrap_ips.is_empty() {
            vec![IpAddr::V4(Ipv4Addr::new(94, 140, 14, 15))]
        } else {
            cfg.upstream_bootstrap_ips.clone()
        };

        let host = extract_url_host(&cfg.upstream_url)
            .unwrap_or_else(|| "family.adguard-dns.com".to_string());
        let path = extract_url_path(&cfg.upstream_url).unwrap_or_else(|| "/dns-query".to_string());

        let name_servers: Vec<NameServerConfig> = ips
            .into_iter()
            .map(|ip| {
                let conn = match cfg.upstream_protocol {
                    UpstreamDnsProtocol::Doh => ConnectionConfig::https(
                        Arc::from(host.as_str()),
                        Some(Arc::from(path.as_str())),
                    ),
                    UpstreamDnsProtocol::Dot => ConnectionConfig::tls(Arc::from(host.as_str())),
                    UpstreamDnsProtocol::Udp => ConnectionConfig::udp(),
                };
                NameServerConfig::new(ip, true, vec![conn])
            })
            .collect();

        let resolver_cfg = ResolverConfig::from_parts(None, vec![], name_servers);
        let resolver = Resolver::builder_with_config(resolver_cfg, TokioRuntimeProvider::default())
            .build()
            .map_err(|e| AgentError::Dns(format!("Failed to initialize upstream resolver: {}", e)))?;

        Ok(Self { resolver })
    }
}

#[async_trait]
impl UpstreamResolver for HickoryUpstreamResolver {
    async fn resolve(&self, name: &Name, rtype: RecordType) -> Result<Vec<Record>, String> {
        let lookup = self
            .resolver
            .lookup(name.clone(), rtype)
            .await
            .map_err(|e| e.to_string())?;
        Ok(lookup.answers().to_vec())
    }
}

/// Deterministic in-memory `UpstreamResolver` for offline integration tests.
#[derive(Clone, Debug, Default)]
pub struct MockUpstreamResolver {
    records: Arc<Mutex<HashMap<(String, RecordType), Vec<RData>>>>,
}

impl MockUpstreamResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_a(&self, fqdn: &str, ip: Ipv4Addr) {
        let key = (normalize_fqdn(fqdn), RecordType::A);
        self.records
            .lock()
            .expect("mock dns lock")
            .entry(key)
            .or_default()
            .push(RData::A(A(ip)));
    }

    pub fn insert_aaaa(&self, fqdn: &str, ip: Ipv6Addr) {
        let key = (normalize_fqdn(fqdn), RecordType::AAAA);
        self.records
            .lock()
            .expect("mock dns lock")
            .entry(key)
            .or_default()
            .push(RData::AAAA(AAAA(ip)));
    }
}

#[async_trait]
impl UpstreamResolver for MockUpstreamResolver {
    async fn resolve(&self, name: &Name, rtype: RecordType) -> Result<Vec<Record>, String> {
        let key = (normalize_fqdn(&name.to_utf8()), rtype);
        let guard = self.records.lock().expect("mock dns lock");
        let Some(rdatas) = guard.get(&key) else {
            return Ok(Vec::new());
        };
        Ok(rdatas
            .iter()
            .cloned()
            .map(|rd| Record::from_rdata(name.clone(), 120, rd))
            .collect())
    }
}

/// Injectable local clock so tests can evaluate Homework Mode & schedules deterministically.
pub type LocalClockFn = Arc<dyn Fn() -> LocalDateTime + Send + Sync>;

/// Default system local-time clock.
pub fn system_local_clock() -> LocalClockFn {
    Arc::new(crate::platform::current_local_datetime)
}

/// Live policy & active-console-session state shared between `EnforcementEngine` and `GuardDnsHandler`.
pub struct DnsRuntimeState {
    pub policy: PolicyDocument,
    pub machine_id: String,
    pub self_protect: SelfProtectionScope,
    pub sinkhole_mode: DnsSinkholeMode,
    pub active_console_resolution: AccountResolution,
    pub scanner: Option<RuleScanner>,
    pub clock: LocalClockFn,
}

impl DnsRuntimeState {
    pub fn new(
        policy: PolicyDocument,
        rules: Option<&RulesDocument>,
        self_protect: SelfProtectionScope,
        sinkhole_mode: DnsSinkholeMode,
    ) -> Result<Self, AgentError> {
        let scanner = match rules {
            Some(r) => Some(RuleScanner::new(r)?),
            None => None,
        };
        Ok(Self {
            policy,
            machine_id: String::new(),
            self_protect,
            sinkhole_mode,
            active_console_resolution: AccountResolution::ExemptAdmin {
                reason: "No interactive kid session active",
            },
            scanner,
            clock: system_local_clock(),
        })
    }

    /// Attach a `machine_id` so `machine_overrides` are enforced on DNS queries.
    pub fn with_machine_id(mut self, machine_id: String) -> Self {
        self.machine_id = machine_id;
        self
    }

    /// Update the active `machine_id` used when evaluating `machine_overrides`.
    pub fn set_machine_id(&mut self, machine_id: String) {
        self.machine_id = machine_id;
    }
}

/// `hickory-server` `RequestHandler` enforcing `guard-policy` DNS rules & SafeSearch rewrites.
#[derive(Clone)]
pub struct GuardDnsHandler {
    state: Arc<RwLock<DnsRuntimeState>>,
    upstream: Arc<dyn UpstreamResolver>,
    events_tx: Option<mpsc::UnboundedSender<DnsProxyEvent>>,
}

impl GuardDnsHandler {
    pub fn new(
        state: Arc<RwLock<DnsRuntimeState>>,
        upstream: Arc<dyn UpstreamResolver>,
        events_tx: Option<mpsc::UnboundedSender<DnsProxyEvent>>,
    ) -> Self {
        Self {
            state,
            upstream,
            events_tx,
        }
    }

    fn emit_event(&self, event: DnsProxyEvent) {
        if let Some(ref tx) = self.events_tx {
            let _ = tx.send(event);
        }
    }
}

enum EvaluatedAction {
    Forward,
    Block {
        sinkhole_mode: DnsSinkholeMode,
    },
    SafeSearchRewrite {
        target: &'static str,
    },
}

#[async_trait]
impl RequestHandler for GuardDnsHandler {
    async fn handle_request<R: ResponseHandler, T: Time>(
        &self,
        request: &Request,
        mut response_handle: R,
    ) -> ResponseInfo {
        let builder = MessageResponseBuilder::from_message_request(request);
        let req_info = match request.request_info() {
            Ok(info) => info,
            Err(_) => {
                let resp = builder.error_msg(&request.metadata, ResponseCode::FormErr);
                return response_handle
                    .send_response(resp)
                    .await
                    .unwrap_or_else(|_| servfail_info(request));
            }
        };

        let query_name: Name = req_info.query.name().into();
        let query_type = req_info.query.query_type();
        let fqdn = normalize_fqdn(&query_name.to_utf8());

        // Evaluate policy + rules.toml synchronously under a short read lock (never held across await).
        let action = {
            let guard = self.state.read().expect("dns runtime state lock");
            let now_dt = (guard.clock)();

            // Scan DNS queries against rules.toml regardless of allow/block unless active user is an ExemptAdmin.
            let active_profile_id = match &guard.active_console_resolution {
                AccountResolution::ExemptAdmin { .. } | AccountResolution::Ignored { .. } => None,
                AccountResolution::MatchedBound { profile_id }
                | AccountResolution::AutoMatched { profile_id, .. } => Some(profile_id.clone()),
                AccountResolution::Unassigned { .. } => None,
            };

            if let Some(ref scanner) = guard.scanner {
                if !matches!(
                    guard.active_console_resolution,
                    AccountResolution::ExemptAdmin { .. } | AccountResolution::Ignored { .. }
                ) {
                    let hits = scanner.scan(RuleSource::Dns, &fqdn);
                    if !hits.is_empty() {
                        self.emit_event(DnsProxyEvent::RuleAlerts {
                            profile_id: active_profile_id.clone(),
                            domain: fqdn.clone(),
                            matches: hits,
                        });
                    }
                }
            }

            if let Some(ref pid) = active_profile_id {
                if let Some(profile) = guard
                    .policy
                    .effective_profile_for_machine(pid, &guard.machine_id)
                {
                    match evaluate_dns_query(
                        &guard.policy,
                        &profile,
                        &guard.self_protect,
                        now_dt,
                        &fqdn,
                    ) {
                        DnsDecision::Allow { .. } => EvaluatedAction::Forward,
                        DnsDecision::Block {
                            reason,
                            matched_rule,
                        } => {
                            self.emit_event(DnsProxyEvent::Blocked {
                                profile_id: pid.clone(),
                                domain: fqdn.clone(),
                                matched_rule,
                                reason,
                            });
                            EvaluatedAction::Block {
                                sinkhole_mode: guard.sinkhole_mode,
                            }
                        }
                        DnsDecision::RewriteCname { target, .. } => {
                            self.emit_event(DnsProxyEvent::SafeSearchRewrite {
                                profile_id: pid.clone(),
                                domain: fqdn.clone(),
                                target,
                            });
                            EvaluatedAction::SafeSearchRewrite { target }
                        }
                    }
                } else {
                    EvaluatedAction::Forward
                }
            } else {
                // ExemptAdmin or no bound kid logged in: always forward upstream cleanly.
                EvaluatedAction::Forward
            }
        };

        let mut meta = Metadata::response_from_request(req_info.metadata);
        meta.recursion_available = true;

        match action {
            EvaluatedAction::Block {
                sinkhole_mode: DnsSinkholeMode::NxDomain,
            } => {
                meta.response_code = ResponseCode::NXDomain;
                let resp = builder.build_no_records(meta);
                response_handle
                    .send_response(resp)
                    .await
                    .unwrap_or_else(|_| servfail_info(request))
            }
            EvaluatedAction::Block {
                sinkhole_mode: DnsSinkholeMode::ZeroIp,
            } => {
                let sinkhole_records: Vec<Record> = match query_type {
                    RecordType::A => vec![Record::from_rdata(
                        query_name,
                        SINKHOLE_TTL_SECS,
                        RData::A(A(Ipv4Addr::UNSPECIFIED)),
                    )],
                    RecordType::AAAA => vec![Record::from_rdata(
                        query_name,
                        SINKHOLE_TTL_SECS,
                        RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                    )],
                    _ => Vec::new(),
                };
                meta.response_code = ResponseCode::NoError;
                let resp = builder.build(meta, sinkhole_records.iter(), [], [], []);
                response_handle
                    .send_response(resp)
                    .await
                    .unwrap_or_else(|_| servfail_info(request))
            }
            EvaluatedAction::SafeSearchRewrite { target } => {
                let Ok(target_name) = Name::from_str(&format!("{}.", target.trim_end_matches('.')))
                else {
                    let resp = builder.error_msg(req_info.metadata, ResponseCode::ServFail);
                    return response_handle
                        .send_response(resp)
                        .await
                        .unwrap_or_else(|_| servfail_info(request));
                };

                let mut answers = vec![Record::from_rdata(
                    query_name,
                    SAFESEARCH_CNAME_TTL_SECS,
                    RData::CNAME(CNAME(target_name.clone())),
                )];

                if matches!(query_type, RecordType::A | RecordType::AAAA) {
                    if let Ok(resolved) = self.upstream.resolve(&target_name, query_type).await {
                        answers.extend(resolved);
                    }
                }

                meta.response_code = ResponseCode::NoError;
                let resp = builder.build(meta, answers.iter(), [], [], []);
                response_handle
                    .send_response(resp)
                    .await
                    .unwrap_or_else(|_| servfail_info(request))
            }
            EvaluatedAction::Forward => {
                match self.upstream.resolve(&query_name, query_type).await {
                    Ok(answers) => {
                        meta.response_code = ResponseCode::NoError;
                        let resp = builder.build(meta, answers.iter(), [], [], []);
                        response_handle
                            .send_response(resp)
                            .await
                            .unwrap_or_else(|_| servfail_info(request))
                    }
                    Err(e) => {
                        tracing::warn!(domain = %fqdn, error = %e, "Upstream DNS resolution failed");
                        let resp = builder.error_msg(req_info.metadata, ResponseCode::ServFail);
                        response_handle
                            .send_response(resp)
                            .await
                            .unwrap_or_else(|_| servfail_info(request))
                    }
                }
            }
        }
    }
}

fn servfail_info(request: &Request) -> ResponseInfo {
    let mut meta = Metadata::response_from_request(&request.metadata);
    meta.response_code = ResponseCode::ServFail;
    hickory_proto::op::Header {
        metadata: meta,
        counts: hickory_proto::op::HeaderCounts::default(),
    }
    .into()
}

/// RAII failsafe guard ensuring host network adapters are ALWAYS restored to `failsafe_fallback_dns`
/// when `GuardDnsProxy` stops cleanly or drops on error.
pub struct DnsFailsafeGuard {
    platform: Arc<dyn HostPlatform>,
    fallback_dns: Vec<IpAddr>,
    armed: bool,
}

impl DnsFailsafeGuard {
    pub fn engage(
        platform: Arc<dyn HostPlatform>,
        proxy_ip: IpAddr,
        fallback_dns: Vec<IpAddr>,
    ) -> Result<Self, AgentError> {
        platform.set_system_dns(&[proxy_ip])?;
        Ok(Self {
            platform,
            fallback_dns,
            armed: true,
        })
    }

    pub fn restore_now(&mut self) {
        if self.armed {
            if let Err(e) = self.platform.restore_fallback_dns(&self.fallback_dns) {
                tracing::error!(error = %e, "Failed to restore failsafe fallback DNS");
            }
            self.armed = false;
        }
    }
}

impl Drop for DnsFailsafeGuard {
    fn drop(&mut self) {
        self.restore_now();
    }
}

/// Running embedded `hickory-server` DNS proxy handle.
pub struct RunningDnsProxy {
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    shutdown_token: tokio_util::sync::CancellationToken,
    server_task: tokio::task::JoinHandle<()>,
    failsafe_guard: Option<DnsFailsafeGuard>,
}

impl RunningDnsProxy {
    /// Bind and start the embedded `hickory-server` UDP + TCP DNS listener.
    pub async fn start(
        listen_addr: SocketAddr,
        state: Arc<RwLock<DnsRuntimeState>>,
        upstream: Arc<dyn UpstreamResolver>,
        events_tx: Option<mpsc::UnboundedSender<DnsProxyEvent>>,
        adapter_guard: Option<(Arc<dyn HostPlatform>, Vec<IpAddr>)>,
    ) -> Result<Self, AgentError> {
        let udp_socket = UdpSocket::bind(listen_addr).await?;
        let udp_addr = udp_socket.local_addr()?;

        // Bind TCP on the same port when non-ephemeral, or ephemeral port on same IP.
        let tcp_bind = if listen_addr.port() == 0 {
            SocketAddr::new(udp_addr.ip(), 0)
        } else {
            udp_addr
        };
        let tcp_listener = TcpListener::bind(tcp_bind).await?;
        let tcp_addr = tcp_listener.local_addr()?;

        let handler = GuardDnsHandler::new(state, upstream, events_tx);
        let mut server = Server::new(handler);
        server.register_socket(udp_socket);
        server.register_listener(tcp_listener, Duration::from_secs(10), 64);
        let shutdown_token = server.shutdown_token().clone();

        let failsafe_guard = match adapter_guard {
            Some((platform, fallback)) => {
                Some(DnsFailsafeGuard::engage(platform, udp_addr.ip(), fallback)?)
            }
            None => None,
        };

        let server_task = tokio::spawn(async move {
            if let Err(e) = server.block_until_done().await {
                tracing::error!(error = %e, "Embedded hickory-server DNS proxy exited with error");
            }
        });

        Ok(Self {
            udp_addr,
            tcp_addr,
            shutdown_token,
            server_task,
            failsafe_guard,
        })
    }

    /// Gracefully stop the embedded DNS proxy and immediately restore failsafe DNS if configured.
    pub async fn shutdown(mut self) {
        self.shutdown_token.cancel();
        let _ = self.server_task.await;
        if let Some(ref mut guard) = self.failsafe_guard {
            guard.restore_now();
        }
    }
}

fn normalize_fqdn(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn extract_url_path(url: &str) -> Option<String> {
    let without_scheme = url.trim().split_once("://").map(|(_, r)| r).unwrap_or(url);
    let idx = without_scheme.find('/')?;
    let path = &without_scheme[idx..];
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

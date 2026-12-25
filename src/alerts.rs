use crate::agent_listener::ActiveSessions;
use tether_core::SystemTelemetry;
#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, RootCertStore};
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time;
use tokio_rustls::TlsConnector;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum WebhookFormat {
    #[default]
    Generic,
    Discord,
    Slack,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertSettings {
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub webhook_format: WebhookFormat,
    #[serde(default)]
    pub alert_on_offline: bool,
    #[serde(default = "default_offline_grace")]
    pub offline_grace_secs: u64,
    #[serde(default = "default_threshold")]
    pub cpu_threshold_pct: u8,
    #[serde(default = "default_threshold")]
    pub mem_threshold_pct: u8,
    #[serde(default = "default_threshold")]
    pub disk_threshold_pct: u8,
    #[serde(default = "default_cooldown_mins")]
    pub cooldown_mins: u64,
}

fn default_offline_grace() -> u64 {
    30
}
fn default_threshold() -> u8 {
    90
}
fn default_cooldown_mins() -> u64 {
    15
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            webhook_url: String::new(),
            webhook_format: WebhookFormat::Generic,
            alert_on_offline: false,
            offline_grace_secs: default_offline_grace(),
            cpu_threshold_pct: default_threshold(),
            mem_threshold_pct: default_threshold(),
            disk_threshold_pct: default_threshold(),
            cooldown_mins: default_cooldown_mins(),
        }
    }
}

impl AlertSettings {
    pub fn sanitize(&mut self) {
        self.webhook_url = self.webhook_url.trim().chars().take(512).collect();
        if !self.webhook_url.is_empty()
            && !self.webhook_url.starts_with("https://")
            && !self.webhook_url.starts_with("http://")
        {
            self.webhook_url.clear();
        }
        self.offline_grace_secs = self.offline_grace_secs.clamp(5, 600);
        self.cpu_threshold_pct = self.cpu_threshold_pct.min(100);
        self.mem_threshold_pct = self.mem_threshold_pct.min(100);
        self.disk_threshold_pct = self.disk_threshold_pct.min(100);
        self.cooldown_mins = self.cooldown_mins.clamp(1, 1440);
    }
}

#[derive(Clone, Debug)]
pub struct AlertEvent {
    pub device_name: String,
    pub key_id: String,
    pub kind: String,
    pub severity: String,
    pub message: String,
}

pub struct AlertManager {
    settings: Mutex<AlertSettings>,
    cooldowns: Mutex<HashMap<(String, String), Instant>>,
}

impl AlertManager {
    pub fn new(initial: AlertSettings) -> Self {
        let mut s = initial;
        s.sanitize();
        Self {
            settings: Mutex::new(s),
            cooldowns: Mutex::new(HashMap::new()),
        }
    }

    pub fn get_settings(&self) -> AlertSettings {
        self.settings
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn update_settings(&self, mut next: AlertSettings) -> AlertSettings {
        next.sanitize();
        if let Ok(mut g) = self.settings.lock() {
            *g = next.clone();
        }
        next
    }

    fn should_fire(&self, device_name: &str, kind: &str, cooldown_mins: u64) -> bool {
        let mut guard = match self.cooldowns.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        let key = (device_name.to_string(), kind.to_string());
        let window = Duration::from_secs(cooldown_mins.max(1) * 60);
        let now = Instant::now();
        if let Some(prev) = guard.get(&key) {
            if now.duration_since(*prev) < window {
                return false;
            }
        }
        guard.insert(key, now);
        true
    }

    pub fn evaluate_telemetry(
        &self,
        device_name: &str,
        key_id: &str,
        t: &SystemTelemetry,
    ) -> Vec<AlertEvent> {
        let cfg = self.get_settings();
        if cfg.webhook_url.is_empty() {
            return Vec::new();
        }

        let mut events = Vec::new();
        if cfg.cpu_threshold_pct > 0 && t.cpu_percent >= cfg.cpu_threshold_pct as f32 {
            if self.should_fire(device_name, "cpu_high", cfg.cooldown_mins) {
                events.push(AlertEvent {
                    device_name: device_name.to_string(),
                    key_id: key_id.to_string(),
                    kind: "cpu_high".to_string(),
                    severity: "warning".to_string(),
                    message: format!(
                        "Device '{}' CPU usage is {:.1}% (threshold {}%)",
                        device_name, t.cpu_percent, cfg.cpu_threshold_pct
                    ),
                });
            }
        }

        if cfg.mem_threshold_pct > 0 && t.mem_total_bytes > 0 {
            let mem_pct = (t.mem_used_bytes as f64 / t.mem_total_bytes as f64) * 100.0;
            if mem_pct >= cfg.mem_threshold_pct as f64 {
                if self.should_fire(device_name, "mem_high", cfg.cooldown_mins) {
                    events.push(AlertEvent {
                        device_name: device_name.to_string(),
                        key_id: key_id.to_string(),
                        kind: "mem_high".to_string(),
                        severity: "warning".to_string(),
                        message: format!(
                            "Device '{}' memory usage is {:.1}% (threshold {}%)",
                            device_name, mem_pct, cfg.mem_threshold_pct
                        ),
                    });
                }
            }
        }

        if cfg.disk_threshold_pct > 0 && t.disk_total_bytes > 0 {
            let disk_pct = (t.disk_used_bytes as f64 / t.disk_total_bytes as f64) * 100.0;
            if disk_pct >= cfg.disk_threshold_pct as f64 {
                if self.should_fire(device_name, "disk_high", cfg.cooldown_mins) {
                    events.push(AlertEvent {
                        device_name: device_name.to_string(),
                        key_id: key_id.to_string(),
                        kind: "disk_high".to_string(),
                        severity: "warning".to_string(),
                        message: format!(
                            "Device '{}' disk usage is {:.1}% (threshold {}%)",
                            device_name, disk_pct, cfg.disk_threshold_pct
                        ),
                    });
                }
            }
        }

        for ev in &events {
            let url = cfg.webhook_url.clone();
            let fmt = cfg.webhook_format;
            let body = format_webhook_payload(fmt, ev);
            tokio::spawn(async move {
                if let Err(e) = deliver_webhook_post(&url, &body).await {
                    eprintln!("[alerts] Webhook delivery failed: {}", e);
                }
            });
        }

        events
    }

    pub fn schedule_offline_check(
        self: &Arc<Self>,
        device_name: String,
        key_id: String,
        sessions: Arc<ActiveSessions>,
    ) {
        let cfg = self.get_settings();
        if !cfg.alert_on_offline || cfg.webhook_url.is_empty() {
            return;
        }
        let mgr = Arc::clone(self);
        let grace = Duration::from_secs(cfg.offline_grace_secs);
        tokio::spawn(async move {
            time::sleep(grace).await;
            if sessions.is_online(&key_id) {
                return;
            }
            let latest = mgr.get_settings();
            if !latest.alert_on_offline || latest.webhook_url.is_empty() {
                return;
            }
            if !mgr.should_fire(&device_name, "device_offline", latest.cooldown_mins) {
                return;
            }
            let ev = AlertEvent {
                device_name: device_name.clone(),
                key_id: key_id.clone(),
                kind: "device_offline".to_string(),
                severity: "critical".to_string(),
                message: format!(
                    "Device '{}' ({}) went offline and did not reconnect within {}s",
                    device_name, key_id, latest.offline_grace_secs
                ),
            };
            let body = format_webhook_payload(latest.webhook_format, &ev);
            if let Err(e) = deliver_webhook_post(&latest.webhook_url, &body).await {
                eprintln!("[alerts] Offline webhook delivery failed: {}", e);
            }
        });
    }

    pub async fn send_test_alert(&self) -> Result<String, String> {
        let cfg = self.get_settings();
        if cfg.webhook_url.is_empty() {
            return Err("Configure and save a Webhook URL first.".to_string());
        }
        let ev = AlertEvent {
            device_name: "Tether".to_string(),
            key_id: "server".to_string(),
            kind: "test".to_string(),
            severity: "info".to_string(),
            message: "Test alert from Tether Server — webhook delivery is working."
                .to_string(),
        };
        let body = format_webhook_payload(cfg.webhook_format, &ev);
        deliver_webhook_post(&cfg.webhook_url, &body).await
    }
}

pub fn format_webhook_payload(format: WebhookFormat, ev: &AlertEvent) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    match format {
        WebhookFormat::Discord => serde_json::json!({
            "content": format!("[Tether][{}] {}", ev.severity.to_uppercase(), ev.message)
        })
        .to_string(),
        WebhookFormat::Slack => serde_json::json!({
            "text": format!("[Tether][{}] {}", ev.severity.to_uppercase(), ev.message)
        })
        .to_string(),
        WebhookFormat::Generic => serde_json::json!({
            "source": "Tether",
            "timestamp": ts,
            "kind": ev.kind,
            "severity": ev.severity,
            "device_name": ev.device_name,
            "key_id": ev.key_id,
            "message": ev.message
        })
        .to_string(),
    }
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path: String,
}

fn parse_webhook_url(raw: &str) -> Result<ParsedUrl, String> {
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("Webhook URL must start with https:// or http://".to_string());
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("Webhook URL is missing host".to_string());
    }

    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(colon) = authority.rfind(':') {
        let maybe_port = &authority[colon + 1..];
        if let Ok(p) = maybe_port.parse::<u16>() {
            (&authority[..colon], p)
        } else {
            (authority, default_port)
        }
    } else {
        (authority, default_port)
    };

    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err("Invalid webhook host".to_string());
    }
    Ok(ParsedUrl {
        https,
        host: host.to_string(),
        port,
        path: path.to_string(),
    })
}

pub async fn deliver_webhook_post(url: &str, json_body: &str) -> Result<String, String> {
    let parsed = parse_webhook_url(url)?;
    let addr = format!("{}:{}", parsed.host, parsed.port);
    let host_header = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80)
    {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let req = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: Tether/1.4\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{}",
        parsed.path,
        host_header,
        json_body.len(),
        json_body
    );

    let tcp = time::timeout(Duration::from_secs(10), TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("Timed out connecting to webhook host {}", addr))?
        .map_err(|e| format!("Failed connecting to webhook host {}: {}", addr, e))?;

    let mut resp_buf = Vec::new();
    if parsed.https {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        #[allow(deprecated)]
        let tls_cfg = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS config error: {}", e))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(parsed.host.clone())
            .map_err(|_| format!("Invalid TLS SNI hostname '{}'", parsed.host))?;
        let mut tls = time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
            .await
            .map_err(|_| "Webhook TLS handshake timed out".to_string())?
            .map_err(|e| format!("Webhook TLS handshake failed: {}", e))?;
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("Failed sending webhook payload: {}", e))?;
        tls.flush().await.ok();
        let mut chunk = [0u8; 1024];
        if let Ok(Ok(n)) = time::timeout(Duration::from_secs(8), tls.read(&mut chunk)).await {
            resp_buf.extend_from_slice(&chunk[..n]);
        }
    } else {
        let mut tcp = tcp;
        tcp.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("Failed sending webhook payload: {}", e))?;
        tcp.flush().await.ok();
        let mut chunk = [0u8; 1024];
        if let Ok(Ok(n)) = time::timeout(Duration::from_secs(8), tcp.read(&mut chunk)).await {
            resp_buf.extend_from_slice(&chunk[..n]);
        }
    }

    let first_line = String::from_utf8_lossy(&resp_buf)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let status_code = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if (200..300).contains(&status_code) {
        Ok(format!("Webhook delivered ({})", first_line))
    } else {
        Err(format!(
            "Webhook endpoint returned non-2xx response: {}",
            if first_line.is_empty() {
                "empty response"
            } else {
                &first_line
            }
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn alert_thresholds_cooldown_and_local_webhook_delivery() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(String::new()));
        let rec_clone = Arc::clone(&received);

        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                *rec_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                let _ = sock
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });

        let mgr = AlertManager::new(AlertSettings {
            webhook_url: format!("http://{}/hook", addr),
            webhook_format: WebhookFormat::Discord,
            alert_on_offline: true,
            offline_grace_secs: 10,
            cpu_threshold_pct: 80,
            mem_threshold_pct: 85,
            disk_threshold_pct: 90,
            cooldown_mins: 15,
        });

        let res = mgr.send_test_alert().await.unwrap();
        assert!(res.contains("204"), "res={}", res);
        let body = received.lock().unwrap().clone();
        assert!(body.contains("\"content\":"));
        assert!(body.contains("Tether"));

        // Verify threshold detection + cooldown suppression on second consecutive sample
        let high = SystemTelemetry {
            cpu_percent: 95.0,
            mem_used_bytes: 90,
            mem_total_bytes: 100,
            disk_used_bytes: 50,
            disk_total_bytes: 100,
            system_uptime_secs: 100,
            local_ips: vec![],
            os_version: "TestOS".to_string(),
        };
        let first = mgr.evaluate_telemetry("Node-1", "key_1", &high);
        assert_eq!(first.len(), 2); // cpu_high + mem_high
        let second = mgr.evaluate_telemetry("Node-1", "key_1", &high);
        assert_eq!(second.len(), 0); // suppressed by cooldown
    }
}

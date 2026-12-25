use crate::actions::{
    clear_remote_lock, disable_install_mode, execute_kid_action, resolve_profile_target_machines,
    ActionActor, KidActionRequest,
};
use crate::auth::now_unix_epoch;
use crate::config::HomeAssistantAdapterConfig;
use crate::error::ServerError;
use crate::event_bus::ServerEvent;
use crate::state::AppState;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

const MAX_MQTT_PACKET_LEN: usize = 1024 * 1024;

/// Sanitize an identifier (machine_id or profile_id) for MQTT topic & Home Assistant unique_id safety.
pub fn sanitize_ha_id(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Encode a minimal MQTT 3.1.1 variable-length integer (1..=4 bytes).
fn encode_remaining_length(mut len: usize, out: &mut Vec<u8>) {
    loop {
        let mut encoded = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            encoded |= 0x80;
        }
        out.push(encoded);
        if len == 0 {
            break;
        }
    }
}

fn encode_utf8_str(s: &str, out: &mut Vec<u8>) {
    let bytes = s.as_bytes();
    let len = bytes.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&bytes[..len as usize]);
}

/// Build an MQTT 3.1.1 `CONNECT` packet (Clean Session = 1, optional username/password).
pub fn encode_mqtt_connect(
    client_id: &str,
    username: Option<&str>,
    password: Option<&str>,
    keep_alive_secs: u16,
) -> Vec<u8> {
    let mut variable = Vec::new();
    encode_utf8_str("MQTT", &mut variable);
    variable.push(0x04); // Protocol Level 4 = MQTT 3.1.1

    let mut flags = 0x02u8; // Clean Session
    let user = username.map(str::trim).filter(|s| !s.is_empty());
    let pass = password.filter(|s| !s.is_empty());
    if user.is_some() {
        flags |= 0x80;
    }
    if pass.is_some() {
        flags |= 0x40;
    }
    variable.push(flags);
    variable.extend_from_slice(&keep_alive_secs.to_be_bytes());

    let mut payload = Vec::new();
    encode_utf8_str(client_id, &mut payload);
    if let Some(u) = user {
        encode_utf8_str(u, &mut payload);
    }
    if let Some(p) = pass {
        encode_utf8_str(p, &mut payload);
    }

    let mut pkt = Vec::with_capacity(2 + variable.len() + payload.len());
    pkt.push(0x10); // CONNECT
    encode_remaining_length(variable.len() + payload.len(), &mut pkt);
    pkt.extend_from_slice(&variable);
    pkt.extend_from_slice(&payload);
    pkt
}

/// Build an MQTT 3.1.1 QoS-0 `PUBLISH` packet (optionally with the `RETAIN` flag set).
pub fn encode_mqtt_publish(topic: &str, payload: &[u8], retain: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(2 + topic.len() + payload.len());
    encode_utf8_str(topic, &mut body);
    body.extend_from_slice(payload);

    let mut pkt = Vec::with_capacity(2 + body.len());
    pkt.push(if retain { 0x31 } else { 0x30 }); // PUBLISH QoS 0
    encode_remaining_length(body.len(), &mut pkt);
    pkt.extend_from_slice(&body);
    pkt
}

/// Build an MQTT 3.1.1 `SUBSCRIBE` packet (Fixed header `0x82`, QoS 1).
pub fn encode_mqtt_subscribe(packet_id: u16, topic_filter: &str, qos: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(5 + topic_filter.len());
    body.extend_from_slice(&packet_id.to_be_bytes());
    encode_utf8_str(topic_filter, &mut body);
    body.push(qos.min(1));

    let mut pkt = Vec::with_capacity(2 + body.len());
    pkt.push(0x82); // SUBSCRIBE with required QoS-1 flags
    encode_remaining_length(body.len(), &mut pkt);
    pkt.extend_from_slice(&body);
    pkt
}

/// Build an MQTT 3.1.1 `PUBACK` packet for an inbound QoS-1 `PUBLISH`.
pub fn encode_mqtt_puback(packet_id: u16) -> [u8; 4] {
    let bytes = packet_id.to_be_bytes();
    [0x40, 0x02, bytes[0], bytes[1]]
}

/// Build an MQTT 3.1.1 `PINGREQ` packet.
pub fn encode_mqtt_pingreq() -> [u8; 2] {
    [0xC0, 0x00]
}

/// Build an MQTT 3.1.1 `DISCONNECT` packet.
pub fn encode_mqtt_disconnect() -> [u8; 2] {
    [0xE0, 0x00]
}

/// Decoded inbound MQTT 3.1.1 packet received from the broker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncomingMqttPacket {
    Publish {
        topic: String,
        payload: Vec<u8>,
        packet_id: Option<u16>,
    },
    SubAck {
        packet_id: u16,
    },
    PingResp,
    Other(u8),
}

/// Read and decode a single MQTT 3.1.1 packet from an async byte stream.
pub async fn read_mqtt_packet<S>(stream: &mut S) -> Result<IncomingMqttPacket, ServerError>
where
    S: AsyncRead + Unpin,
{
    let mut header = [0u8; 1];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|e| ServerError::Adapter(format!("MQTT read header failed: {}", e)))?;
    let packet_type = header[0] >> 4;
    let flags = header[0] & 0x0F;

    let mut multiplier = 1usize;
    let mut remaining_len = 0usize;
    for _ in 0..4 {
        let mut b = [0u8; 1];
        stream
            .read_exact(&mut b)
            .await
            .map_err(|e| ServerError::Adapter(format!("MQTT read length failed: {}", e)))?;
        remaining_len += ((b[0] & 0x7F) as usize) * multiplier;
        if (b[0] & 0x80) == 0 {
            break;
        }
        multiplier *= 128;
    }

    if remaining_len > MAX_MQTT_PACKET_LEN {
        return Err(ServerError::Adapter(format!(
            "MQTT packet exceeds maximum allowed length ({} bytes)",
            remaining_len
        )));
    }

    let mut body = vec![0u8; remaining_len];
    if remaining_len > 0 {
        stream
            .read_exact(&mut body)
            .await
            .map_err(|e| ServerError::Adapter(format!("MQTT read body failed: {}", e)))?;
    }

    match packet_type {
        // PUBLISH
        3 => {
            if body.len() < 2 {
                return Err(ServerError::Adapter("Truncated MQTT PUBLISH packet".to_string()));
            }
            let topic_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            if body.len() < 2 + topic_len {
                return Err(ServerError::Adapter(
                    "Truncated MQTT PUBLISH topic".to_string(),
                ));
            }
            let topic = String::from_utf8(body[2..2 + topic_len].to_vec())
                .map_err(|_| ServerError::Adapter("Invalid UTF-8 in MQTT PUBLISH topic".to_string()))?;
            let qos = (flags >> 1) & 0x03;
            let mut cursor = 2 + topic_len;
            let packet_id = if qos > 0 {
                if body.len() < cursor + 2 {
                    return Err(ServerError::Adapter(
                        "Truncated MQTT PUBLISH packet_id".to_string(),
                    ));
                }
                let pid = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
                cursor += 2;
                Some(pid)
            } else {
                None
            };
            let payload = body[cursor..].to_vec();
            Ok(IncomingMqttPacket::Publish {
                topic,
                payload,
                packet_id,
            })
        }
        // SUBACK
        9 => {
            if body.len() < 2 {
                return Err(ServerError::Adapter("Truncated MQTT SUBACK packet".to_string()));
            }
            let packet_id = u16::from_be_bytes([body[0], body[1]]);
            Ok(IncomingMqttPacket::SubAck { packet_id })
        }
        // PINGRESP
        13 => Ok(IncomingMqttPacket::PingResp),
        other => Ok(IncomingMqttPacket::Other(other)),
    }
}

async fn mqtt_connect_handshake<S>(
    stream: &mut S,
    client_id: &str,
    username: Option<&str>,
    password: Option<&str>,
    keep_alive_secs: u16,
) -> Result<(), ServerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connect = encode_mqtt_connect(client_id, username, password, keep_alive_secs);
    stream
        .write_all(&connect)
        .await
        .map_err(|e| ServerError::Adapter(format!("MQTT write CONNECT failed: {}", e)))?;
    stream.flush().await?;

    let mut connack = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut connack))
        .await
        .map_err(|_| ServerError::Adapter("MQTT CONNACK timed out".to_string()))?
        .map_err(|e| ServerError::Adapter(format!("MQTT read CONNACK failed: {}", e)))?;

    if connack[0] != 0x20 || connack[1] != 0x02 || connack[3] != 0x00 {
        return Err(ServerError::Adapter(format!(
            "MQTT broker rejected connection (CONNACK={:02x?})",
            connack
        )));
    }
    Ok(())
}

async fn write_mqtt_messages<S>(
    stream: &mut S,
    messages: &[(String, Vec<u8>, bool)],
) -> Result<(), ServerError>
where
    S: AsyncWrite + Unpin,
{
    for (topic, payload, retain) in messages {
        let pub_pkt = encode_mqtt_publish(topic, payload, *retain);
        stream
            .write_all(&pub_pkt)
            .await
            .map_err(|e| ServerError::Adapter(format!("MQTT PUBLISH failed: {}", e)))?;
    }
    stream
        .flush()
        .await
        .map_err(|e| ServerError::Adapter(format!("MQTT flush failed: {}", e)))?;
    Ok(())
}

async fn mqtt_handshake_and_publish<S>(
    stream: &mut S,
    client_id: &str,
    username: Option<&str>,
    password: Option<&str>,
    messages: &[(String, Vec<u8>, bool)],
) -> Result<(), ServerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    mqtt_connect_handshake(stream, client_id, username, password, 60).await?;
    write_mqtt_messages(stream, messages).await?;
    let _ = stream.write_all(&encode_mqtt_disconnect()).await;
    let _ = stream.flush().await;
    Ok(())
}

/// Connect to the configured MQTT 3.1.1 broker (plaintext TCP or TLS 1.3 via `webpki-roots`),
/// publish a batch of `(topic, payload, retain)` messages, and disconnect cleanly.
pub async fn publish_mqtt_batch(
    cfg: &HomeAssistantAdapterConfig,
    username: Option<&str>,
    password: Option<&str>,
    messages: &[(String, Vec<u8>, bool)],
) -> Result<(), ServerError> {
    if messages.is_empty() {
        return Ok(());
    }
    let addr = format!("{}:{}", cfg.mqtt_host.trim(), cfg.mqtt_port);
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr))
        .await
        .map_err(|_| ServerError::Adapter(format!("MQTT connect to {} timed out", addr)))?
        .map_err(|e| ServerError::Adapter(format!("MQTT connect to {} failed: {}", addr, e)))?;

    let client_id = "tetherguard-server";
    if cfg.mqtt_tls {
        let mut tls = connect_mqtt_tls(cfg, tcp).await?;
        mqtt_handshake_and_publish(&mut tls, client_id, username, password, messages).await
    } else {
        let mut tcp = tcp;
        mqtt_handshake_and_publish(&mut tcp, client_id, username, password, messages).await
    }
}

async fn connect_mqtt_tls(
    cfg: &HomeAssistantAdapterConfig,
    tcp: TcpStream,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ServerError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let tls_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| ServerError::Adapter(format!("MQTT TLS config error: {}", e)))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from(cfg.mqtt_host.trim().to_string())
        .map_err(|e| ServerError::Adapter(format!("Invalid MQTT TLS host: {}", e)))?;
    connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| ServerError::Adapter(format!("MQTT TLS handshake failed: {}", e)))
}

/// Build Home Assistant MQTT Auto-Discovery configs + live machine status payloads.
pub fn build_ha_status_messages(
    cfg: &HomeAssistantAdapterConfig,
    state: &AppState,
) -> Vec<(String, Vec<u8>, bool)> {
    let mut out = Vec::new();
    let base = cfg.base_topic.trim().trim_end_matches('/');
    let disc = cfg.discovery_prefix.trim().trim_end_matches('/');

    if let Ok(machines) = state.store.list_machines() {
        for m in machines {
            let safe_id = sanitize_ha_id(&m.machine_id);
            let state_topic = format!("{}/machines/{}/state", base, safe_id);
            let discovery_topic = format!("{}/sensor/tetherguard_{}/config", disc, safe_id);

            let discovery_payload = json!({
                "name": format!("TetherGuard {}", m.machine_id),
                "unique_id": format!("tetherguard_machine_{}", safe_id),
                "state_topic": state_topic,
                "value_template": "{{ value_json.status }}",
                "json_attributes_topic": state_topic,
                "device": {
                    "identifiers": [format!("tetherguard_{}", safe_id)],
                    "name": format!("TetherGuard {}", m.machine_id),
                    "manufacturer": "TetherGuard",
                }
            });
            let state_payload = json!({
                "machine_id": m.machine_id,
                "status": if m.online { "online" } else { "offline" },
                "agent_version": m.agent_version,
                "active_revision_id": m.active_revision_id,
                "last_seen_epoch": m.last_seen_epoch,
            });

            if let Ok(d_bytes) = serde_json::to_vec(&discovery_payload) {
                out.push((discovery_topic, d_bytes, true));
            }
            if let Ok(s_bytes) = serde_json::to_vec(&state_payload) {
                out.push((state_topic, s_bytes, true));
            }
        }
    }
    out
}

/// Build Home Assistant MQTT Auto-Discovery configs and live state JSON for every kid profile:
/// - `remaining_minutes` (sensor)
/// - `time_bank_minutes` (sensor)
/// - `status` (sensor)
/// - `active_app` (sensor)
/// - `lock_switch` (switch)
/// - `bonus_30m_button` (button)
/// - `install_mode_switch` (switch)
/// - `homework_mode_switch` (switch)
/// - `holiday_mode_switch` (switch)
pub async fn build_ha_kid_messages(
    cfg: &HomeAssistantAdapterConfig,
    state: &AppState,
) -> Vec<(String, Vec<u8>, bool)> {
    build_ha_kid_messages_inner(cfg, state, true).await
}

/// Build lightweight retained state-only JSON updates (`{base_topic}/kids/{safe_id}/state`)
/// for every kid profile without re-emitting static Home Assistant discovery configs.
pub async fn build_ha_kid_state_messages(
    cfg: &HomeAssistantAdapterConfig,
    state: &AppState,
) -> Vec<(String, Vec<u8>, bool)> {
    build_ha_kid_messages_inner(cfg, state, false).await
}

async fn build_ha_kid_messages_inner(
    cfg: &HomeAssistantAdapterConfig,
    state: &AppState,
    include_discovery: bool,
) -> Vec<(String, Vec<u8>, bool)> {
    let mut out = Vec::new();
    let base = cfg.base_topic.trim().trim_end_matches('/');
    let disc = cfg.discovery_prefix.trim().trim_end_matches('/');
    let Ok((policy, _)) = state.current_policy() else {
        return out;
    };
    let live_map = state.live_kid_statuses.read().await;
    let now = now_unix_epoch();

    for prof in &policy.profiles {
        let safe_id = sanitize_ha_id(&prof.profile_id);
        let state_topic = format!("{}/kids/{}/state", base, safe_id);
        let device = json!({
            "identifiers": [format!("tetherguard_kid_{}", safe_id)],
            "name": format!("TetherGuard {}", prof.display_name),
            "manufacturer": "TetherGuard",
            "model": "Kid Profile",
        });

        let mut remaining_minutes = prof.budgets.weekday_minutes;
        let mut time_bank_minutes = 0u32;
        let mut active_app = "none".to_string();
        let mut online = false;
        let mut is_locked = state.is_remote_lock_active(&prof.profile_id);
        let mut curfew_active = false;
        let mut homework_active = prof.homework_mode.enabled_manual;
        let mut active_machines: Vec<String> = Vec::new();

        for (machine_id, statuses) in live_map.iter() {
            for st in statuses {
                if st.profile_id == prof.profile_id {
                    online = true;
                    active_machines.push(machine_id.clone());
                    remaining_minutes = st.remaining_minutes;
                    time_bank_minutes = st.time_bank_minutes;
                    if let Some(ref app) = st.active_app {
                        if !app.trim().is_empty() {
                            active_app = app.clone();
                        }
                    }
                    if st.is_locked {
                        is_locked = true;
                    }
                    if st.curfew_active {
                        curfew_active = true;
                    }
                    if st.homework_mode_active {
                        homework_active = true;
                    }
                }
            }
        }
        active_machines.sort();

        let install_mode_active = state.is_install_mode_active(&prof.profile_id, now);
        let holiday_active = prof.holiday_override_active;
        let status_label = if is_locked {
            "locked"
        } else if curfew_active {
            "curfew"
        } else if homework_active {
            "homework"
        } else if online {
            "online"
        } else {
            "offline"
        };

        if include_discovery {
            // 1. remaining_minutes (sensor)
            push_discovery(
                &mut out,
                format!("{}/sensor/tetherguard_{}_remaining_minutes/config", disc, safe_id),
                json!({
                    "name": format!("{} Remaining Minutes", prof.display_name),
                    "unique_id": format!("tetherguard_{}_remaining_minutes", safe_id),
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.remaining_minutes }}",
                    "unit_of_measurement": "min",
                    "icon": "mdi:timer-sand",
                    "device": device,
                }),
            );

            // 2. time_bank_minutes (sensor)
            push_discovery(
                &mut out,
                format!("{}/sensor/tetherguard_{}_time_bank_minutes/config", disc, safe_id),
                json!({
                    "name": format!("{} Time Bank Minutes", prof.display_name),
                    "unique_id": format!("tetherguard_{}_time_bank_minutes", safe_id),
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.time_bank_minutes }}",
                    "unit_of_measurement": "min",
                    "icon": "mdi:piggy-bank",
                    "device": device,
                }),
            );

            // 3. status (sensor)
            push_discovery(
                &mut out,
                format!("{}/sensor/tetherguard_{}_status/config", disc, safe_id),
                json!({
                    "name": format!("{} Status", prof.display_name),
                    "unique_id": format!("tetherguard_{}_status", safe_id),
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.status }}",
                    "json_attributes_topic": state_topic,
                    "icon": "mdi:account-child",
                    "device": device,
                }),
            );

            // 4. active_app (sensor)
            push_discovery(
                &mut out,
                format!("{}/sensor/tetherguard_{}_active_app/config", disc, safe_id),
                json!({
                    "name": format!("{} Active App", prof.display_name),
                    "unique_id": format!("tetherguard_{}_active_app", safe_id),
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.active_app }}",
                    "icon": "mdi:application",
                    "device": device,
                }),
            );

            // 5. lock_switch (switch)
            push_discovery(
                &mut out,
                format!("{}/switch/tetherguard_{}_lock_switch/config", disc, safe_id),
                json!({
                    "name": format!("{} Lock Session", prof.display_name),
                    "unique_id": format!("tetherguard_{}_lock_switch", safe_id),
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.lock_switch }}",
                    "command_topic": format!("{}/kids/{}/cmd/lock_switch", base, safe_id),
                    "payload_on": "ON",
                    "payload_off": "OFF",
                    "state_on": "ON",
                    "state_off": "OFF",
                    "icon": "mdi:lock",
                    "device": device,
                }),
            );

            // 6. bonus_30m_button (button)
            push_discovery(
                &mut out,
                format!("{}/button/tetherguard_{}_bonus_30m_button/config", disc, safe_id),
                json!({
                    "name": format!("{} Grant +30m Bonus", prof.display_name),
                    "unique_id": format!("tetherguard_{}_bonus_30m_button", safe_id),
                    "command_topic": format!("{}/kids/{}/cmd/bonus_30m_button", base, safe_id),
                    "payload_press": "PRESS",
                    "icon": "mdi:clock-plus",
                    "device": device,
                }),
            );

            // 7. install_mode_switch (switch)
            push_discovery(
                &mut out,
                format!("{}/switch/tetherguard_{}_install_mode_switch/config", disc, safe_id),
                json!({
                    "name": format!("{} Install Mode (30m)", prof.display_name),
                    "unique_id": format!("tetherguard_{}_install_mode_switch", safe_id),
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.install_mode_switch }}",
                    "command_topic": format!("{}/kids/{}/cmd/install_mode_switch", base, safe_id),
                    "payload_on": "ON",
                    "payload_off": "OFF",
                    "state_on": "ON",
                    "state_off": "OFF",
                    "icon": "mdi:package-down",
                    "device": device,
                }),
            );

            // 8. homework_mode_switch (switch)
            push_discovery(
                &mut out,
                format!("{}/switch/tetherguard_{}_homework_mode_switch/config", disc, safe_id),
                json!({
                    "name": format!("{} Homework Mode", prof.display_name),
                    "unique_id": format!("tetherguard_{}_homework_mode_switch", safe_id),
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.homework_mode_switch }}",
                    "command_topic": format!("{}/kids/{}/cmd/homework_mode_switch", base, safe_id),
                    "payload_on": "ON",
                    "payload_off": "OFF",
                    "state_on": "ON",
                    "state_off": "OFF",
                    "icon": "mdi:book-open-variant",
                    "device": device,
                }),
            );

            // 9. holiday_mode_switch (switch)
            push_discovery(
                &mut out,
                format!("{}/switch/tetherguard_{}_holiday_mode_switch/config", disc, safe_id),
                json!({
                    "name": format!("{} Holiday Mode", prof.display_name),
                    "unique_id": format!("tetherguard_{}_holiday_mode_switch", safe_id),
                    "state_topic": state_topic,
                    "value_template": "{{ value_json.holiday_mode_switch }}",
                    "command_topic": format!("{}/kids/{}/cmd/holiday_mode_switch", base, safe_id),
                    "payload_on": "ON",
                    "payload_off": "OFF",
                    "state_on": "ON",
                    "state_off": "OFF",
                    "icon": "mdi:beach",
                    "device": device,
                }),
            );
        }

        let state_payload = json!({
            "profile_id": prof.profile_id,
            "display_name": prof.display_name,
            "remaining_minutes": remaining_minutes,
            "time_bank_minutes": time_bank_minutes,
            "status": status_label,
            "active_app": active_app,
            "active_machines": active_machines,
            "lock_switch": if is_locked { "ON" } else { "OFF" },
            "install_mode_switch": if install_mode_active { "ON" } else { "OFF" },
            "homework_mode_switch": if homework_active { "ON" } else { "OFF" },
            "holiday_mode_switch": if holiday_active { "ON" } else { "OFF" },
        });
        if let Ok(bytes) = serde_json::to_vec(&state_payload) {
            out.push((state_topic, bytes, true));
        }
    }
    out
}

fn push_discovery(out: &mut Vec<(String, Vec<u8>, bool)>, topic: String, payload: Value) {
    if let Ok(bytes) = serde_json::to_vec(&payload) {
        out.push((topic, bytes, true));
    }
}

/// Build all Home Assistant discovery + state messages (machines + per-kid entities).
pub async fn build_ha_all_messages(
    cfg: &HomeAssistantAdapterConfig,
    state: &AppState,
) -> Vec<(String, Vec<u8>, bool)> {
    let mut msgs = build_ha_status_messages(cfg, state);
    msgs.extend(build_ha_kid_messages(cfg, state).await);
    msgs
}

fn parse_switch_payload(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "ON" | "TRUE" | "1" => Some(true),
        "OFF" | "FALSE" | "0" => Some(false),
        _ => None,
    }
}

/// Dispatch an inbound Home Assistant MQTT command topic (`{base_topic}/kids/{safe_id}/cmd/{entity}`)
/// through the unified server action handler (`actions.rs`).
pub async fn dispatch_ha_command(
    cfg: &HomeAssistantAdapterConfig,
    state: &AppState,
    topic: &str,
    payload: &str,
) -> Result<Option<Value>, ServerError> {
    let base = cfg.base_topic.trim().trim_end_matches('/');
    let prefix = format!("{}/kids/", base);
    let Some(rest) = topic.strip_prefix(&prefix) else {
        return Ok(None);
    };
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 3 || parts[1] != "cmd" {
        return Ok(None);
    }
    let kid_slug = parts[0];
    let entity = parts[2];

    let (policy, _) = state.current_policy()?;
    let Some(profile) = policy
        .profiles
        .iter()
        .find(|p| p.profile_id == kid_slug || sanitize_ha_id(&p.profile_id) == kid_slug)
    else {
        return Err(ServerError::NotFound(format!(
            "Home Assistant MQTT command references unknown kid '{}'",
            kid_slug
        )));
    };
    let profile_id = profile.profile_id.clone();
    let actor = ActionActor::new("adapter:home_assistant", "Home Assistant");

    match entity {
        "lock_switch" => {
            let Some(enable) = parse_switch_payload(payload) else {
                return Err(ServerError::BadRequest(format!(
                    "Invalid lock_switch payload '{}'",
                    payload
                )));
            };
            if enable {
                let res = execute_kid_action(
                    state,
                    &actor,
                    &profile_id,
                    KidActionRequest::Lock {
                        machine_id: None,
                        reason: Some("Locked from Home Assistant".to_string()),
                    },
                )
                .await?;
                Ok(Some(res))
            } else {
                Ok(Some(clear_remote_lock(state, &actor, &profile_id)?))
            }
        }
        "bonus_30m_button" => {
            let trimmed = payload.trim().to_ascii_uppercase();
            if !trimmed.is_empty() && trimmed != "PRESS" && trimmed != "ON" && trimmed != "1" {
                return Err(ServerError::BadRequest(format!(
                    "Invalid bonus_30m_button payload '{}'",
                    payload
                )));
            }
            let res = execute_kid_action(
                state,
                &actor,
                &profile_id,
                KidActionRequest::GrantBonus {
                    minutes: 30,
                    machine_id: None,
                },
            )
            .await?;
            Ok(Some(res))
        }
        "install_mode_switch" => {
            let Some(enable) = parse_switch_payload(payload) else {
                return Err(ServerError::BadRequest(format!(
                    "Invalid install_mode_switch payload '{}'",
                    payload
                )));
            };
            if enable {
                let mut targets = resolve_profile_target_machines(state, &profile_id).await;
                if targets.is_empty() {
                    if let Ok(machines) = state.store.list_machines() {
                        if let Some(first) = machines.first() {
                            targets.push(first.machine_id.clone());
                        }
                    }
                }
                if targets.is_empty() {
                    targets.push("any".to_string());
                }
                let mut results = Vec::new();
                for mid in targets {
                    let r = execute_kid_action(
                        state,
                        &actor,
                        &profile_id,
                        KidActionRequest::AllowInstalls {
                            machine_id: mid,
                            duration_minutes: 30,
                            reason: "Home Assistant Install Mode (30m)".to_string(),
                            allowed_sha256: None,
                        },
                    )
                    .await?;
                    results.push(r);
                }
                Ok(Some(json!({
                    "action": "install_mode_on",
                    "profile_id": profile_id,
                    "results": results,
                })))
            } else {
                Ok(Some(disable_install_mode(state, &actor, &profile_id)?))
            }
        }
        "homework_mode_switch" => {
            let Some(enabled) = parse_switch_payload(payload) else {
                return Err(ServerError::BadRequest(format!(
                    "Invalid homework_mode_switch payload '{}'",
                    payload
                )));
            };
            let res = execute_kid_action(
                state,
                &actor,
                &profile_id,
                KidActionRequest::ToggleHomework {
                    enabled,
                    machine_id: None,
                },
            )
            .await?;
            Ok(Some(res))
        }
        "holiday_mode_switch" => {
            let Some(enabled) = parse_switch_payload(payload) else {
                return Err(ServerError::BadRequest(format!(
                    "Invalid holiday_mode_switch payload '{}'",
                    payload
                )));
            };
            let res = execute_kid_action(
                state,
                &actor,
                &profile_id,
                KidActionRequest::ToggleHoliday {
                    enabled,
                    machine_id: None,
                },
            )
            .await?;
            Ok(Some(res))
        }
        _ => Ok(None),
    }
}

async fn run_mqtt_session<S>(
    stream: &mut S,
    cfg: &HomeAssistantAdapterConfig,
    state: &AppState,
    username: Option<&str>,
    password: Option<&str>,
    shutdown: &CancellationToken,
) -> Result<(), ServerError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let keep_alive = cfg.publish_interval_secs.clamp(10, 300) as u16;
    mqtt_connect_handshake(stream, "tetherguard-server", username, password, keep_alive).await?;

    let base = cfg.base_topic.trim().trim_end_matches('/');
    let cmd_filter = format!("{}/kids/+/cmd/+", base);
    let sub_pkt = encode_mqtt_subscribe(1, &cmd_filter, 0);
    stream
        .write_all(&sub_pkt)
        .await
        .map_err(|e| ServerError::Adapter(format!("MQTT SUBSCRIBE failed: {}", e)))?;
    stream.flush().await?;

    // Publish initial auto-discovery configs + live states for machines and all kid profiles.
    let initial_msgs = build_ha_all_messages(cfg, state).await;
    write_mqtt_messages(stream, &initial_msgs).await?;

    let mut rx = state.event_bus.subscribe();
    let mut interval =
        tokio::time::interval(Duration::from_secs(cfg.publish_interval_secs.max(10)));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Consume immediate first tick since we already published initial_msgs.
    interval.tick().await;

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                let _ = stream.write_all(&encode_mqtt_disconnect()).await;
                let _ = stream.flush().await;
                return Ok(());
            }
            pkt = read_mqtt_packet(stream) => {
                match pkt? {
                    IncomingMqttPacket::Publish { topic, payload, packet_id } => {
                        if let Some(pid) = packet_id {
                            let _ = stream.write_all(&encode_mqtt_puback(pid)).await;
                        }
                        let payload_str = String::from_utf8_lossy(&payload);
                        match dispatch_ha_command(cfg, state, &topic, &payload_str).await {
                            Ok(Some(_)) => {
                                let updated = build_ha_kid_state_messages(cfg, state).await;
                                write_mqtt_messages(stream, &updated).await?;
                            }
                            Ok(None) => {}
                            Err(e) => {
                                tracing::warn!(topic = %topic, error = %e, "Home Assistant MQTT command failed");
                            }
                        }
                    }
                    IncomingMqttPacket::SubAck { .. }
                    | IncomingMqttPacket::PingResp
                    | IncomingMqttPacket::Other(_) => {}
                }
            }
            _ = interval.tick() => {
                stream
                    .write_all(&encode_mqtt_pingreq())
                    .await
                    .map_err(|e| ServerError::Adapter(format!("MQTT PINGREQ failed: {}", e)))?;
                let msgs = build_ha_all_messages(cfg, state).await;
                write_mqtt_messages(stream, &msgs).await?;
            }
            recv = rx.recv() => {
                match recv {
                    Ok(ev) => {
                        match &ev {
                            ServerEvent::AlertRaised { .. } => {
                                if let Ok(bytes) = serde_json::to_vec(&ev) {
                                    write_mqtt_messages(
                                        stream,
                                        &[(format!("{}/alerts/latest", base), bytes, false)],
                                    ).await?;
                                }
                            }
                            ServerEvent::MachineStatusChanged { .. } => {
                                let mut msgs = build_ha_status_messages(cfg, state);
                                if let Ok(bytes) = serde_json::to_vec(&ev) {
                                    msgs.push((format!("{}/machines/event", base), bytes, false));
                                }
                                write_mqtt_messages(stream, &msgs).await?;
                            }
                            ServerEvent::KidTelemetryUpdated { .. }
                            | ServerEvent::ApprovalResolved { .. } => {
                                let msgs = build_ha_kid_state_messages(cfg, state).await;
                                write_mqtt_messages(stream, &msgs).await?;
                            }
                            ServerEvent::PolicyUpdated { .. } => {
                                let msgs = build_ha_kid_messages(cfg, state).await;
                                write_mqtt_messages(stream, &msgs).await?;
                            }
                            _ => {}
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return Ok(()),
                }
            }
        }
    }
}

/// Optional Home Assistant MQTT adapter (only spawned when `adapters.home_assistant.enabled = true`).
/// Maintains a persistent MQTT 3.1.1 session publishing per-kid/machine discovery & live states
/// and subscribing to `{base_topic}/kids/+/cmd/+` for two-way Home Assistant controls.
pub async fn run_home_assistant_adapter(
    cfg: HomeAssistantAdapterConfig,
    state: AppState,
    shutdown: CancellationToken,
) {
    let user = std::env::var(&cfg.mqtt_username_env).ok();
    let pass = std::env::var(&cfg.mqtt_password_env).ok();
    let mut backoff_secs = 2u64;

    loop {
        if shutdown.is_cancelled() {
            break;
        }
        let addr = format!("{}:{}", cfg.mqtt_host.trim(), cfg.mqtt_port);
        let connect_res = tokio::select! {
            _ = shutdown.cancelled() => break,
            r = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(&addr)) => r,
        };

        let session_res = match connect_res {
            Ok(Ok(tcp)) => {
                backoff_secs = 2;
                if cfg.mqtt_tls {
                    match connect_mqtt_tls(&cfg, tcp).await {
                        Ok(mut tls) => {
                            run_mqtt_session(
                                &mut tls,
                                &cfg,
                                &state,
                                user.as_deref(),
                                pass.as_deref(),
                                &shutdown,
                            )
                            .await
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    let mut tcp = tcp;
                    run_mqtt_session(
                        &mut tcp,
                        &cfg,
                        &state,
                        user.as_deref(),
                        pass.as_deref(),
                        &shutdown,
                    )
                    .await
                }
            }
            Ok(Err(e)) => Err(ServerError::Adapter(format!(
                "MQTT connect to {} failed: {}",
                addr, e
            ))),
            Err(_) => Err(ServerError::Adapter(format!(
                "MQTT connect to {} timed out",
                addr
            ))),
        };

        if shutdown.is_cancelled() {
            break;
        }
        if let Err(e) = session_res {
            tracing::warn!(error = %e, retry_secs = backoff_secs, "Home Assistant MQTT session ended; reconnecting");
        }
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
        }
        backoff_secs = (backoff_secs * 2).min(30);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use std::path::PathBuf;
    use tokio::io::duplex;
    use uuid::Uuid;

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("tg-ha-unit-{}-{}", label, Uuid::new_v4()));
        std::fs::create_dir_all(&p).expect("create temp dir");
        p
    }

    #[tokio::test]
    async fn ha_kid_discovery_emits_all_nine_entities_per_kid() {
        let dir = temp_dir("disc");
        let state = AppState::bootstrap(ServerConfig::default(), dir.clone()).expect("bootstrap");
        let cfg = HomeAssistantAdapterConfig {
            enabled: true,
            ..HomeAssistantAdapterConfig::default()
        };

        let msgs = build_ha_kid_messages(&cfg, &state).await;
        let topics: Vec<&str> = msgs.iter().map(|(t, _, _)| t.as_str()).collect();

        // Starter policy has `kid_younger` and `kid_older`; verify all 9 required entities + state topic for `kid_younger`.
        let expected_topics = [
            "homeassistant/sensor/tetherguard_kid_younger_remaining_minutes/config",
            "homeassistant/sensor/tetherguard_kid_younger_time_bank_minutes/config",
            "homeassistant/sensor/tetherguard_kid_younger_status/config",
            "homeassistant/sensor/tetherguard_kid_younger_active_app/config",
            "homeassistant/switch/tetherguard_kid_younger_lock_switch/config",
            "homeassistant/button/tetherguard_kid_younger_bonus_30m_button/config",
            "homeassistant/switch/tetherguard_kid_younger_install_mode_switch/config",
            "homeassistant/switch/tetherguard_kid_younger_homework_mode_switch/config",
            "homeassistant/switch/tetherguard_kid_younger_holiday_mode_switch/config",
            "tetherguard/kids/kid_younger/state",
        ];
        for expected in expected_topics {
            assert!(
                topics.contains(&expected),
                "Missing expected Home Assistant topic '{}'",
                expected
            );
        }

        let state_msg = msgs
            .iter()
            .find(|(t, _, _)| t == "tetherguard/kids/kid_younger/state")
            .expect("kid_younger state msg");
        let state_json: Value = serde_json::from_slice(&state_msg.1).expect("state json");
        assert_eq!(state_json["profile_id"], "kid_younger");
        assert_eq!(state_json["status"], "offline");
        assert_eq!(state_json["lock_switch"], "OFF");
        assert_eq!(state_json["homework_mode_switch"], "OFF");
        assert_eq!(state_json["holiday_mode_switch"], "OFF");
        assert_eq!(state_json["install_mode_switch"], "OFF");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mqtt_subscribe_and_publish_packet_roundtrip() {
        let sub = encode_mqtt_subscribe(7, "tetherguard/kids/+/cmd/+", 0);
        assert_eq!(sub[0], 0x82);

        let (mut tx, mut rx) = duplex(1024);
        let pub_pkt = encode_mqtt_publish("tetherguard/kids/kid_leo/cmd/homework_mode_switch", b"ON", false);
        tx.write_all(&pub_pkt).await.expect("write publish");
        let decoded = read_mqtt_packet(&mut rx).await.expect("decode publish");
        assert_eq!(
            decoded,
            IncomingMqttPacket::Publish {
                topic: "tetherguard/kids/kid_leo/cmd/homework_mode_switch".to_string(),
                payload: b"ON".to_vec(),
                packet_id: None,
            }
        );
    }
}

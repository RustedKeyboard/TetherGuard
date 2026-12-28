//! `tether-core`: Shared zero-trust mTLS 1.3 PKI, ChaCha20-Poly1305 at-rest encryption,
//! Ed25519 signing & binary stamping, multiplexed wire framing, reverse-tunnel transport,
//! and Windows Service Control Manager (SCM) lifecycle primitives.

pub mod crypto;
pub mod pki;
pub mod protocol;
pub mod signing;
pub mod tunnel;
pub mod win_service;

// Top-level re-exports for ergonomic imports across server, agents, and mobile bridges.
pub use crypto::{
    set_private_dir_permissions, set_private_file_permissions, sha256_hex,
    write_private_file_atomic, EncryptedEnvelope, MasterKey, MasterKeySource,
    DEFAULT_MASTER_KEY_ENV, ENVELOPE_ALG, ENVELOPE_FORMAT, TETHERGUARD_MASTER_KEY_ENV,
};
pub use pki::{
    build_group_server_config, build_server_config_from_pems, build_tls_client_config,
    build_tls_client_config_for_stamped, group_sni, parse_group_id_from_sni,
    pem_to_private_key_der, pem_to_single_cert_der, sanitize_permissions, ClientKeyRecord,
    KeyGroup, KeyGroupPublic, PkiStore, ALLOWED_PERMISSIONS, CA_CERT_LIFETIME_DAYS,
    CLIENT_CERT_LIFETIME_DAYS, DEFAULT_ENROLLMENT_TTL_HOURS, DEFAULT_MAX_ENROLLMENTS,
    DEFAULT_PERMISSIONS, SERVER_CERT_LIFETIME_DAYS,
};
pub use protocol::{
    read_frame, read_frame_with_timeout, write_frame, ClientMessage, FrameType, FsEntry,
    FsShortcut, MonitorInfo, MouseButtonKind, PowerCommand, ProcessInfo, RemoteInput, ScriptShell,
    ServerMessage, ServiceAction, ServiceInfo, SystemTelemetry, WireFrame,
    DESKTOP_WIRE_CODEC_H264, DESKTOP_WIRE_CODEC_JPEG_TILES, FILE_CHUNK_SIZE, FILE_FLAG_CANCEL,
    FILE_FLAG_DATA, FILE_FLAG_EOF, MAX_FRAME_BYTES,
};
pub use signing::{
    create_signed_profile, decode_profile_uri, encode_profile_uri, extract_and_verify_config,
    extract_ed25519_pubkey_from_cert_der, stamp_client_binary, strip_existing_trailer,
    verify_ed25519_signature, verify_ed25519_signature_hex, verify_profile_input,
    verify_signed_profile, ClientTarget, DesktopCodec, Ed25519SigningKey, SignedClientProfile,
    StampedClientConfig, LEN_FIELD_BYTES, MAX_PAYLOAD_LEN, PROFILE_URI_PREFIX, SIGNATURE_LEN,
    STAMPED_CONFIG_VERSION, TRAILER_FIXED_LEN, TRAILER_MAGIC,
};
pub use tunnel::{
    accept_client_hello, complete_mtls_handshake, connect_mtls, AcceptedTunnel, FramedTunnel,
    HandshakeRateLimiter, HandshakeReject, InspectedClientHello, ReconnectBackoff,
    TunnelClientConfig,
};

pub mod daemon;
pub mod ipc;

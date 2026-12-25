use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tether_core::{
    accept_client_hello, build_tls_client_config_for_stamped, complete_mtls_handshake,
    connect_mtls, extract_and_verify_config, verify_ed25519_signature, ClientMessage, DesktopCodec,
    Ed25519SigningKey, FramedTunnel, HandshakeRateLimiter, MasterKey, MasterKeySource, PkiStore,
    ReconnectBackoff, ServerMessage, WireFrame, TRAILER_FIXED_LEN,
};
use tokio::net::TcpListener;

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "tether-core-it-{}-{}-{}",
        tag,
        std::process::id(),
        nanos
    ))
}

#[tokio::test]
async fn mtls_reverse_tunnel_roundtrip_and_rogue_rejection() {
    let dir = unique_temp_dir("mtls-roundtrip");
    let mk = Arc::new(MasterKey::load_or_create_with_env(&dir, "").unwrap());
    let mut pki = PkiStore::load_or_create(&dir, Arc::clone(&mk)).unwrap();

    let group_a = pki
        .create_group("Home".to_string(), "Home devices".to_string(), None)
        .unwrap();
    let group_b = pki
        .create_group("Other".to_string(), "Isolated group".to_string(), None)
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let fake_template = b"MZ\x90\x00dummy-agent-template-binary-payload";
    let (key_a, stamped_exe_a) = pki
        .mint_and_stamp_client(
            &group_a.id,
            "Kids-PC".to_string(),
            "home".to_string(),
            addr.to_string(),
            None,
            DesktopCodec::Auto,
            false,
            fake_template,
        )
        .unwrap();
    let (_, stamped_exe_b) = pki
        .mint_and_stamp_client(
            &group_b.id,
            "Rogue-PC".to_string(),
            "other".to_string(),
            addr.to_string(),
            None,
            DesktopCodec::Auto,
            false,
            fake_template,
        )
        .unwrap();

    let cfg_a = extract_and_verify_config(&stamped_exe_a).unwrap();
    let cfg_b = extract_and_verify_config(&stamped_exe_b).unwrap();

    // Tampered stamped binary must be rejected.
    let mut tampered = stamped_exe_a.clone();
    let idx = tampered.len() - TRAILER_FIXED_LEN - 3;
    tampered[idx] ^= 0xFF;
    assert!(extract_and_verify_config(&tampered).is_err());

    let server_tls_a = pki.get_group_tls_config(&group_a.id).unwrap();
    let expected_sha = key_a.cert_sha256.clone();
    let expected_group_id = group_a.id.clone();

    // Spawn server accepting 2 connections:
    // 1) Valid client from group A -> succeeds and exchanges ControlJson frames.
    // 2) Client from group B presenting group A SNI -> rejected by mTLS CA verification.
    let server_task = tokio::spawn(async move {
        // Connection 1: valid client
        let (tcp1, _) = listener.accept().await.unwrap();
        let hello1 = accept_client_hello(tcp1, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(hello1.group_id, expected_group_id);

        let accepted1 = complete_mtls_handshake(
            hello1.start_handshake,
            Arc::clone(&server_tls_a),
            Duration::from_secs(5),
            &hello1.peer_addr,
            &hello1.peer_ip,
            &hello1.group_id,
        )
        .await
        .unwrap();
        assert_eq!(accepted1.peer_cert_sha256, expected_sha);

        let mut server_tunnel = FramedTunnel::new(accepted1.stream);
        let inbound = server_tunnel.recv_frame().await.unwrap().unwrap();
        let client_msg: ClientMessage = inbound.parse_control().unwrap();
        match client_msg {
            ClientMessage::Hello { hostname, .. } => assert_eq!(hostname, "KIDS-PC"),
            other => panic!("Expected Hello, got {:?}", other),
        }

        let welcome = WireFrame::control(&ServerMessage::Welcome {
            client_key_id: "key_test".to_string(),
            group_id: expected_group_id.clone(),
            group_name: "Home".to_string(),
            permissions: vec!["connect".to_string()],
            heartbeat_interval_secs: 15,
            thumbnail_interval_secs: 0,
        })
        .unwrap();
        server_tunnel.send_frame(&welcome).await.unwrap();

        // Connection 2: wrong-CA client must fail mTLS handshake.
        let (tcp2, _) = listener.accept().await.unwrap();
        let hello2 = accept_client_hello(tcp2, Duration::from_secs(5))
            .await
            .unwrap();
        let res2 = complete_mtls_handshake(
            hello2.start_handshake,
            server_tls_a,
            Duration::from_secs(5),
            &hello2.peer_addr,
            &hello2.peer_ip,
            &hello2.group_id,
        )
        .await;
        assert!(res2.is_err(), "Cross-group client cert must be rejected");
    });

    // Client 1: valid group A identity
    let client_tls_a = build_tls_client_config_for_stamped(&cfg_a).unwrap();
    let mut client_tunnel = connect_mtls(
        &addr.to_string(),
        &cfg_a.server_sni,
        client_tls_a,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    let hello_frame = WireFrame::control(&ClientMessage::Hello {
        hostname: "KIDS-PC".to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        agent_version: "1.5.6".to_string(),
        desktop_codec: DesktopCodec::Auto,
        persistence_installed: false,
        target_id: None,
        machine_id: None,
    })
    .unwrap();
    client_tunnel.send_frame(&hello_frame).await.unwrap();

    let reply = client_tunnel.recv_frame().await.unwrap().unwrap();
    let srv_msg: ServerMessage = reply.parse_control().unwrap();
    match srv_msg {
        ServerMessage::Welcome {
            heartbeat_interval_secs,
            ..
        } => assert_eq!(heartbeat_interval_secs, 15),
        other => panic!("Expected Welcome, got {:?}", other),
    }

    // Client 2: group B credentials attempting to connect to group A SNI -> rejected.
    let client_tls_b = build_tls_client_config_for_stamped(&cfg_b).unwrap();
    let rogue_res = connect_mtls(
        &addr.to_string(),
        &cfg_a.server_sni,
        client_tls_b,
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .await;
    assert!(
        rogue_res.is_err(),
        "Client with wrong CA must fail TLS verification"
    );

    server_task.await.unwrap();

    // Revoking key A denies future authorization lookups.
    pki.revoke_client_key(&key_a.id).unwrap();
    assert!(pki
        .authorize_client_cert(&group_a.id, &key_a.cert_sha256)
        .is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detached_signing_and_rate_limiter_and_backoff_primitives() {
    let signer = Ed25519SigningKey::generate().unwrap();
    let msg = b"tetherguard:allow-installs:v1";
    let sig = signer.sign(msg);
    assert!(verify_ed25519_signature(&signer.public_key_bytes(), msg, &sig).is_ok());
    assert!(verify_ed25519_signature(&signer.public_key_bytes(), b"other", &sig).is_err());

    let mk = MasterKey::from_secret(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        MasterKeySource::EnvVar("TETHERGUARD_MASTER_KEY".to_string()),
    );
    assert_eq!(mk.source().label(), "TETHERGUARD_MASTER_KEY env var");
    let env = mk.seal_bytes(b"policy-v1", b"{\"ok\":true}").unwrap();
    assert_eq!(mk.open_bytes(b"policy-v1", &env).unwrap(), b"{\"ok\":true}");

    let mut limiter =
        HandshakeRateLimiter::new(2, Duration::from_secs(60), Duration::from_secs(5));
    assert!(!limiter.is_limited("10.0.0.5"));
    assert_eq!(limiter.record_failure("10.0.0.5"), (false, true));
    assert_eq!(limiter.record_failure("10.0.0.5"), (true, false));
    assert!(limiter.is_limited("10.0.0.5"));

    let eps = vec!["127.0.0.1:9443".to_string()];
    let mut backoff = ReconnectBackoff::new(2, 30, Duration::from_secs(30));
    assert_eq!(backoff.current_endpoint(&eps), Some("127.0.0.1:9443"));
    assert_eq!(
        backoff.on_disconnect(Duration::from_secs(2), eps.len()),
        Duration::from_secs(2)
    );
    assert_eq!(
        backoff.on_disconnect(Duration::from_secs(2), eps.len()),
        Duration::from_secs(4)
    );
}

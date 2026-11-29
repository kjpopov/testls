//! Standalone DTLS checks on UDP-only loopback endpoints, including certificate failures.

use bytes::BytesMut;
use rtci_dtls::{
    config::{ConfigBuilder, DtlsVersion, RustlsVerifierAdapter},
    crypto::Certificate,
    endpoint::Endpoint,
};
use std::{
    io,
    net::SocketAddr,
    process::{Command, Output},
    sync::Arc,
    time::Instant,
};
use tokio::net::UdpSocket;

/// Configure a single-version server using the repository's localhost test identity.
fn endpoint(local: SocketAddr, version: DtlsVersion) -> Endpoint {
    let provider = rtci_dtls::crypto_provider::default_provider().unwrap();
    // The fixture codec expects its private key under the library's PRIVATE_KEY tag.
    let pem = include_str!("../../../tests/servers/server.key")
        .replace("PRIVATE KEY", "PRIVATE_KEY")
        + include_str!("../../../tests/servers/server.pem");
    let cert = Certificate::from_pem(&pem, provider.crypto()).unwrap();
    let config = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_rustls_verifier_adapter(RustlsVerifierAdapter::ring())
        .with_certificates(vec![cert])
        .with_protocol_versions(version, version)
        .build(false, None)
        .unwrap();
    Endpoint::new(
        local,
        rtci_shared::TransportProtocol::UDP,
        Some(Arc::new(config)),
    )
}

/// Service incoming handshake flights until the client exits or the socket reports an error.
async fn serve(socket: UdpSocket, mut ep: Endpoint) -> io::Result<()> {
    let mut buf = vec![0; 65536];
    loop {
        let (size, peer) = socket.recv_from(&mut buf).await?;
        let _ = ep.read(Instant::now(), peer, None, BytesMut::from(&buf[..size]));
        while let Some(packet) = ep.poll_transmit() {
            socket.send_to(&packet.message, peer).await?;
        }
    }
}

/// Run one CLI with a bounded handshake and optionally the test root.
async fn check(version: DtlsVersion, identity: &'static str, trust: bool) -> Output {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let local = socket.local_addr().unwrap();
    let server = serve(socket, endpoint(local, version));
    let mut child = tokio::task::spawn_blocking(move || {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_testls"));
        cmd.args([
            "dtls",
            &format!("{identity}:{}", local.port()),
            "--resolve",
            &format!("{identity}:{}:127.0.0.1", local.port()),
            "--source-ip",
            "127.0.0.1",
            "--connect-timeout",
            "3",
        ]);
        if trust {
            cmd.args([
                "--ca-file",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/servers/ca.pem"),
            ]);
        }
        cmd.output().unwrap()
    });
    tokio::select! {
        out = &mut child => return out.unwrap(),
        result = server => {
            // Winsock can report a port-unreachable reset after the CLI closes
            // its UDP socket, before the process output is ready to collect.
            let err = result.expect_err("fixture stopped without a socket error");
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset, "{err}");
        }
    }
    child.await.unwrap()
}

/// Both protocol versions need a completed handshake and a trusted identity.
#[tokio::test]
async fn authenticated_versions() {
    for (v, label) in [
        (DtlsVersion::Dtls1_2, "DTLS 1.2"),
        (DtlsVersion::Dtls1_3, "DTLS 1.3"),
    ] {
        let out = check(v, "localhost", true).await;
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("DTLS: confirmed ({label})"),
            "{out:?}"
        );
        assert_eq!(out.status.code(), Some(0));
        for (name, trust) in [("wrong.test", true), ("localhost", false)] {
            let out = check(v, name, trust).await;
            assert_eq!(out.status.code(), Some(2));
            assert!(String::from_utf8_lossy(&out.stdout).contains("inconclusive"));
        }
    }
}

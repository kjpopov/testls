//! Exercise the standalone CLI against an authenticated, UDP-only HTTP/3 origin.

use std::{
    net::SocketAddr,
    process::{Command, Output},
    sync::Arc,
    time::Duration,
};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

/// Start a QUIC endpoint with the project's localhost certificate.
fn endpoint() -> quinn::Endpoint {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/servers/");
    let cert = CertificateDer::from_pem_file(format!("{dir}server.pem")).unwrap();
    let key = PrivateKeyDer::from_pem_file(format!("{dir}server.key")).unwrap();
    let mut tls =
        rustls::ServerConfig::builder_with_provider(Arc::new(testls_probe::crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap()
}

/// Pin the target to loopback, optionally selecting the trusted test CA.
async fn run(addr: SocketAddr, identity: &'static str, trust: bool) -> Output {
    tokio::task::spawn_blocking(move || {
        let origin = format!("{identity}:{}", addr.port());
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_testls"));
        cmd.args([
            "http3",
            &origin,
            "--resolve",
            &format!("{origin}:127.0.0.1"),
            "--source-ip",
            "127.0.0.1",
            "--connect-timeout",
            "2",
            "--read-timeout",
            "1",
        ]);
        if trust {
            cmd.args([
                "--ca-file",
                concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/servers/ca.pem"),
            ]);
        }
        cmd.output().unwrap()
    })
    .await
    .unwrap()
}

/// A verified H3 response confirms even for HTTP 404, after early hints.
#[tokio::test]
async fn udp_only_origin_confirms_final_response() {
    let ep = endpoint();
    let addr = ep.local_addr().unwrap();
    let (finished, client_done) = tokio::sync::oneshot::channel();
    let server = async {
        let conn = ep.accept().await.unwrap().await.unwrap();
        let mut h3 = h3::server::builder()
            .build::<_, bytes::Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .unwrap();
        let (req, mut stream) = h3
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        assert_eq!(req.method(), http::Method::HEAD);
        assert_eq!(
            req.uri().authority().unwrap().as_str(),
            format!("localhost:{}", addr.port())
        );
        assert_eq!(req.uri().path(), "/");
        for code in [103, 404] {
            stream
                .send_response(http::Response::builder().status(code).body(()).unwrap())
                .await
                .unwrap();
        }
        stream.finish().await.unwrap();
        // Keep the endpoint alive while the client receives the response.
        // A short-lived CLI need not deliver a QUIC close before exiting.
        client_done.await.unwrap();
    };
    let (out, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            async {
                let out = run(addr, "localhost", true).await;
                let _ = finished.send(());
                out
            },
            server
        )
    })
    .await
    .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("confirmed (HEAD / returned 404)")
    );
}

/// A bare handshake, an untrusted chain and a valid chain for a different name
/// never confirm HTTP/3, even though all three reach the same QUIC server.
#[tokio::test]
async fn authentication_and_application_evidence_required() {
    for (name, trust, reason) in [
        ("localhost", true, "exchange timed out"),
        ("localhost", false, "certificate validation failed"),
        ("wrong.invalid", true, "certificate validation failed"),
    ] {
        let ep = endpoint();
        let addr = ep.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _conn = ep.accept().await.unwrap().await;
            std::future::pending::<()>().await;
        });
        let out = tokio::time::timeout(Duration::from_secs(8), run(addr, name, trust))
            .await
            .unwrap();
        server.abort();
        assert_eq!(out.status.code(), Some(2));
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.contains("inconclusive") && text.contains(reason),
            "{text}"
        );
    }
}

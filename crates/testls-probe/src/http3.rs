//! One authenticated HTTP/3 `HEAD /` exchange on the target's UDP endpoint (RFC 9114).

mod budget;

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use quinn::{Endpoint, crypto::rustls::QuicClientConfig};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use tokio::time::timeout;

use crate::Transport;

/// HTTP/3 evidence for the requested endpoint, independent of advertisements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http3Result {
    /// The authenticated peer returned final HTTP/3 headers with this status.
    Confirmed(u16),
    /// The exchange could not establish support; this does not rule out HTTP/3.
    Inconclusive(&'static str),
}

/// Connect to the supplied address (without following redirects or alternative authorities).
/// Authenticate the DNS name or IP using the primary roots and the real clock. A proxy or
/// STARTTLS transport is inapplicable: no direct UDP connection is made in those modes.
pub async fn probe_http3(
    transport: &Transport,
    sni: Option<&str>,
    roots: RootCertStore,
) -> Http3Result {
    if transport.proxy.is_some() || transport.starttls.is_some() {
        return Http3Result::Inconclusive("requires direct HTTPS");
    }
    let ip = transport.addr.ip().to_string();
    let name = sni.unwrap_or(&ip);
    if ServerName::try_from(name).is_err() {
        return Http3Result::Inconclusive("invalid server identity");
    }
    let host = if name.parse::<Ipv6Addr>().is_ok() {
        format!("[{name}]")
    } else {
        name.to_owned()
    };
    let Ok(req) =
        http::Request::head(format!("https://{host}:{}/", transport.addr.port())).body(())
    else {
        return Http3Result::Inconclusive("invalid HTTPS authority");
    };
    crate::pacing::wait().await;
    match exchange(transport, name, req, roots).await {
        Ok(code) => Http3Result::Confirmed(code),
        Err(reason) => Http3Result::Inconclusive(reason),
    }
}

/// Apply separate handshake and application deadlines, driving H3 concurrently with the request.
async fn exchange(
    transport: &Transport,
    name: &str,
    req: http::Request<()>,
    roots: RootCertStore,
) -> Result<u16, &'static str> {
    let source = transport.source.unwrap_or(if transport.addr.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    });
    let (endpoint, socket) = budget::LimitedSocket::bind(SocketAddr::new(source, 0))
        .map_err(|_| "cannot bind UDP source")?;
    let outcome = exchange_on(endpoint, transport, name, req, roots).await;
    if socket.exhausted() {
        Err("HTTP/3 receive limit reached")
    } else {
        outcome
    }
}

/// Authenticate and request headers on a dedicated input-limited endpoint.
async fn exchange_on(
    mut endpoint: Endpoint,
    transport: &Transport,
    name: &str,
    req: http::Request<()>,
    roots: RootCertStore,
) -> Result<u16, &'static str> {
    let mut tls =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| "cannot configure TLS 1.3")?
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicClientConfig::try_from(tls).map_err(|_| "cannot configure QUIC TLS")?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut limits = quinn::TransportConfig::default();
    limits
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(8u32.into())
        .stream_receive_window((128u32 * 1024).into())
        .receive_window((512u32 * 1024).into());
    config.transport_config(Arc::new(limits));
    endpoint.set_default_client_config(config);
    let connecting = endpoint
        .connect(transport.addr, name)
        .map_err(|_| "cannot start QUIC handshake")?;
    let conn = timeout(transport.connect_timeout, connecting)
        .await
        .map_err(|_| "QUIC handshake timed out")?
        .map_err(|_| "QUIC handshake or certificate validation failed")?;
    let negotiated = conn
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok());
    if negotiated
        .as_ref()
        .and_then(|data| data.protocol.as_deref())
        != Some(b"h3")
    {
        return Err("HTTP/3 ALPN was not negotiated");
    }
    timeout(transport.read_timeout, async {
        let (mut driver, mut sender) = h3::client::builder()
            .max_field_section_size(64 * 1024)
            .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(conn))
            .await
            .map_err(|_| "cannot open HTTP/3 control streams")?;
        let request = async {
            let mut stream = sender
                .send_request(req)
                .await
                .map_err(|_| "HTTP/3 request failed")?;
            stream
                .finish()
                .await
                .map_err(|_| "HTTP/3 request did not finish")?;
            // RFC 9110 §15.2 permits interim responses; none confirms the final status.
            for _ in 0..=8 {
                let status = stream
                    .recv_response()
                    .await
                    .map_err(|_| "invalid or missing HTTP/3 response")?
                    .status()
                    .as_u16();
                match status {
                    200..=599 => return Ok(status),
                    100 | 102..=199 => (),
                    _ => return Err("invalid HTTP/3 status"),
                }
            }
            Err("too many interim HTTP/3 responses")
        };
        tokio::select! {
            biased;
            result = request => result,
            _ = driver.wait_idle() => Err("HTTP/3 connection closed before response"),
        }
    })
    .await
    .map_err(|_| "HTTP/3 exchange timed out")?
}

//! An authenticated DTLS handshake on the selected UDP endpoint (RFCs 6347 and 9147).

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Instant,
};

use bytes::BytesMut;
use rtci_dtls::{
    config::{ConfigBuilder, DtlsVersion, RustlsVerifierAdapter},
    endpoint::{Endpoint, EndpointEvent},
};
use rtci_shared::TransportProtocol;
use rustls::{RootCertStore, pki_types::ServerName};
use tokio::{
    net::UdpSocket,
    time::{sleep_until, timeout},
};

use crate::Transport;

/// Evidence from one certificate-authenticated handshake, never a version inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DtlsResult {
    /// Negotiated protocol version after verification of the peer and its Finished.
    Confirmed(&'static str),
    /// No authenticated handshake completed; this does not rule out DTLS.
    Inconclusive(&'static str),
}

/// Offer DTLS 1.2 and 1.3 directly, checking the target identity against the primary roots.
pub async fn probe_dtls(
    transport: &Transport,
    sni: Option<&str>,
    roots: RootCertStore,
) -> DtlsResult {
    if transport.starttls.is_some() || transport.proxy.is_some() {
        return DtlsResult::Inconclusive("requires direct UDP");
    }
    let name = sni.map_or_else(|| transport.addr.ip().to_string(), str::to_owned);
    if ServerName::try_from(name.as_str()).is_err() || roots.is_empty() {
        return DtlsResult::Inconclusive("invalid server identity or empty trust store");
    }
    crate::pacing::wait().await;
    match timeout(transport.connect_timeout, handshake(transport, name, roots)).await {
        Ok(Ok(version)) => DtlsResult::Confirmed(version),
        Ok(Err(reason)) => DtlsResult::Inconclusive(reason),
        Err(_) => DtlsResult::Inconclusive("DTLS handshake timed out"),
    }
}

/// Configure a certificate-only client and pin all datagrams to the selected peer.
async fn handshake(
    transport: &Transport,
    name: String,
    roots: RootCertStore,
) -> Result<&'static str, &'static str> {
    let remote = transport.addr;
    let source = transport.source.unwrap_or(if remote.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    });
    let socket = UdpSocket::bind(SocketAddr::new(source, 0))
        .await
        .map_err(|_| "cannot bind UDP source")?;
    socket
        .connect(remote)
        .await
        .map_err(|_| "cannot connect UDP socket")?;
    let local = socket.local_addr().map_err(|_| "cannot read UDP source")?;
    let provider = rtci_dtls::crypto_provider::default_provider()
        .map_err(|_| "cannot configure DTLS crypto")?;
    let config = ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_rustls_verifier_adapter(RustlsVerifierAdapter::ring())
        .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_3)
        .with_roots_cas(roots)
        .with_server_name(name)
        .build(true, Some(remote))
        .map_err(|_| "cannot configure DTLS")?;
    let mut endpoint = Endpoint::new(local, TransportProtocol::UDP, None);
    endpoint
        .connect(Instant::now(), remote, Arc::new(config), None)
        .map_err(|_| "cannot start DTLS handshake")?;
    drive(&mut endpoint, &socket, remote).await
}

/// Cap all handshake traffic, including retransmissions and empty datagrams.
#[derive(Default)]
struct Budget {
    packets: usize,
    bytes: usize,
}

impl Budget {
    /// Charge before feeding input to the DTLS implementation or transmitting a flight.
    fn charge(&mut self, size: usize) -> Result<(), &'static str> {
        self.packets += 1;
        self.bytes += size;
        if self.packets > 512 || self.bytes > 1024 * 1024 {
            Err("DTLS traffic limit reached")
        } else {
            Ok(())
        }
    }
}

/// Drive one association to Finished, including the final outgoing flight. No application data.
async fn drive(
    endpoint: &mut Endpoint,
    socket: &UdpSocket,
    remote: SocketAddr,
) -> Result<&'static str, &'static str> {
    let mut buf = vec![0; 65536];
    let mut budget = Budget::default();
    let mut complete = false;
    loop {
        while let Some(packet) = endpoint.poll_transmit() {
            budget.charge(packet.message.len())?;
            socket
                .send(&packet.message)
                .await
                .map_err(|_| "UDP send failed")?;
        }
        if endpoint.is_connection_failed(&remote) {
            return Err("DTLS handshake or certificate validation failed");
        }
        if complete {
            return match endpoint
                .get_connection_state(remote)
                .and_then(rtci_dtls::state::State::negotiated_version)
            {
                Some(DtlsVersion::Dtls1_2) => Ok("DTLS 1.2"),
                Some(DtlsVersion::Dtls1_3) => Ok("DTLS 1.3"),
                _ => Err("unknown DTLS version"),
            };
        }
        let next = endpoint.poll_timeout(&remote);
        let timer = async move {
            match next {
                Some(at) => sleep_until(at.into()).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = timer => endpoint.handle_timeout(remote, Instant::now()).map_err(|_| "DTLS handshake failed")?,
            packet = socket.recv(&mut buf) => {
                let size = packet.map_err(|_| "UDP receive failed")?;
                budget.charge(size)?;
                let events = endpoint.read(Instant::now(), remote, None, BytesMut::from(&buf[..size])).map_err(|_| "DTLS handshake or certificate validation failed")?;
                complete = events.iter().any(|event| matches!(event, EndpointEvent::HandshakeComplete));
            }
        }
    }
}

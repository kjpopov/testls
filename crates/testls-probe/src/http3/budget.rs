//! Cumulative wire-input limit for one QUIC endpoint used for one HTTP/3 request.

use std::{
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, ready},
};

use quinn::{
    AsyncUdpSocket, Endpoint, Runtime, UdpPoller,
    udp::{RecvMeta, Transmit},
};

/// Accepted UDP payload bytes across the handshake and every stream combined.
const MAX_INPUT: usize = 1024 * 1024;
/// Latched before an over-budget batch can be passed to QUIC.
const EXHAUSTED: usize = usize::MAX;

/// Dedicated one-exchange socket; QUIC flow-control windows alone refill on read.
#[derive(Debug)]
pub(super) struct LimitedSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    remaining: AtomicUsize,
}

impl LimitedSocket {
    /// Bind one endpoint to the requested source address and meter all inbound datagrams.
    pub(super) fn bind(source: SocketAddr) -> io::Result<(Endpoint, Arc<Self>)> {
        let runtime = Arc::new(quinn::TokioRuntime);
        let socket = Arc::new(Self {
            inner: runtime.wrap_udp_socket(UdpSocket::bind(source)?)?,
            remaining: AtomicUsize::new(MAX_INPUT),
        });
        let endpoint = Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket.clone(),
            runtime,
        )?;
        Ok((endpoint, socket))
    }

    /// A failed receive ends the endpoint; retain the reason for its caller.
    pub(super) fn exhausted(&self) -> bool {
        self.remaining.load(Ordering::Relaxed) == EXHAUSTED
    }
}

impl AsyncUdpSocket for LimitedSocket {
    /// Preserve the runtime's independent send readiness notifications.
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    /// Outbound packets use the runtime's normal segmentation support.
    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(transmit)
    }

    /// Count bytes before Quinn sees them, including coalesced datagrams. This
    /// bounds encoded input before h3 can buffer an incomplete frame (RFC 9114 §10.5.1).
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        let size = meta[..n].iter().map(|m| m.len).sum::<usize>();
        let old = self
            .remaining
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |remaining| {
                (remaining != EXHAUSTED).then(|| remaining.checked_sub(size).unwrap_or(EXHAUSTED))
            });
        if old.is_ok_and(|remaining| size <= remaining) {
            Poll::Ready(Ok(n))
        } else {
            Poll::Ready(Err(io::Error::other("HTTP/3 receive limit reached")))
        }
    }

    /// Report the actual bound address, including its ephemeral port.
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Preserve send offload capabilities of the underlying socket.
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    /// Use the underlying GRO capacity (the full received length is counted).
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    /// Preserve Quinn's usual path MTU discovery behavior.
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Small ordinary datagrams at the exact boundary pass; the next is never delivered.
    #[tokio::test]
    async fn receive_budget_spans_datagrams() {
        let rx = LimitedSocket {
            inner: quinn::TokioRuntime
                .wrap_udp_socket(UdpSocket::bind("127.0.0.1:0").unwrap())
                .unwrap(),
            remaining: AtomicUsize::new(5),
        };
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        for (payload, allowed) in [
            (b"ab".as_slice(), true),
            (b"cde", true),
            (b"f", false),
            (b"g", false),
        ] {
            sender.send_to(payload, rx.local_addr().unwrap()).unwrap();
            let mut data = [0; 64];
            let mut metas = [RecvMeta::default()];
            let result = std::future::poll_fn(|cx| {
                rx.poll_recv(cx, &mut [IoSliceMut::new(&mut data)], &mut metas)
            })
            .await;
            assert_eq!(result.is_ok(), allowed);
            assert_eq!(rx.exhausted(), !allowed);
            if allowed {
                assert_eq!(&data[..metas[0].len], payload);
            }
        }
    }
}

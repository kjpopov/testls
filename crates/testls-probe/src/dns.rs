//! Resolver configuration shared by opt-in DNS lookups.

use std::{net::SocketAddr, time::Duration};

use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::net::{DnsError, NetError, NoRecords, runtime::TokioRuntimeProvider};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::{ResolverBuilder, TokioResolver};

/// Where to send an explicitly requested DNS lookup.
#[derive(Debug, Clone, Copy, Default)]
pub enum LookupDns {
    /// Use the operating system's resolver configuration.
    #[default]
    System,
    /// Use a specific UDP resolver, e.g. a local DNS fixture.
    Udp(SocketAddr),
}

impl LookupDns {
    /// Build a resolver with a per-query timeout; retain aliases for owner attribution.
    pub(crate) fn build(self, timeout: Duration) -> Result<TokioResolver, NetError> {
        self.builder(timeout)?.build()
    }

    /// Preserve the same upstream settings when a lookup requires local DNSSEC validation.
    pub(crate) fn builder(
        self,
        timeout: Duration,
    ) -> Result<ResolverBuilder<TokioRuntimeProvider>, NetError> {
        let mut builder = match self {
            Self::System => TokioResolver::builder_tokio()?,
            Self::Udp(server) => {
                let mut ns = NameServerConfig::udp(server.ip());
                for connection in &mut ns.connections {
                    connection.port = server.port();
                }
                let config = ResolverConfig::from_name_servers(vec![ns]);
                let mut b =
                    TokioResolver::builder_with_config(config, TokioRuntimeProvider::default());
                b.options_mut().attempts = 1;
                b.options_mut().cache_size = 0;
                b.options_mut().use_hosts_file = ResolveHosts::Never;
                b
            }
        };
        builder.options_mut().timeout = timeout;
        builder.options_mut().preserve_intermediates = true;
        Ok(builder)
    }
}

/// True only for NODATA, not SERVFAIL or another indeterminate response.
pub(crate) fn no_records(e: &NetError) -> bool {
    matches!(
        e,
        NetError::Dns(DnsError::NoRecordsFound(NoRecords {
            response_code: ResponseCode::NoError,
            ..
        }))
    )
}

/// Isolate synchronous OS configuration reads from Tokio shutdown. A read
/// already in progress cannot be cancelled; it keeps its slot until it exits.
/// Callers waiting for a free slot remain cancellable under the lookup deadline.
pub(crate) async fn resolver_setup(
    build: impl FnOnce() -> Result<TokioResolver, NetError> + Send + 'static,
) -> Result<TokioResolver, String> {
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let slot = SLOTS
        .acquire()
        .await
        .expect("private semaphore never closed");
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("testls-resolver-setup".into())
        .spawn(move || {
            let _slot = slot;
            if !tx.is_closed() {
                let _ = tx.send(build());
            }
        })
        .map_err(|e| e.to_string())?;
    rx.await
        .map_err(|_| "resolver setup failed".to_owned())?
        .map_err(|e| e.to_string())
}

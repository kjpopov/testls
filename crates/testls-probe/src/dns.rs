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

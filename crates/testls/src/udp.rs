//! Standalone authenticated checks for UDP-only services.

use std::{net::IpAddr, path::PathBuf, process::ExitCode, time::Duration};

use testls_probe::{DtlsResult, Http3Result, Transport};
use testls_scan::target::{ResolveOverride, Target};

/// HTTP/3 needs a second deadline for receiving final response headers.
#[derive(Debug, clap::Args)]
pub(super) struct Http3Args {
    #[command(flatten)]
    pub(super) target: TargetArgs,
    /// Timeout for the HTTP/3 exchange, in seconds.
    #[arg(long, default_value_t = 10)]
    pub(super) read_timeout: u32,
}

/// Shared direct UDP connection and server authentication settings.
#[derive(Debug, clap::Args)]
pub(super) struct TargetArgs {
    /// Server host or host:port (default UDP 443).
    target: Target,
    /// TLS identity and HTTP authority; defaults to the target name or IP.
    #[arg(long)]
    sni: Option<String>,
    /// Pin the target address while retaining its DNS identity (HOST:PORT:ADDR).
    #[arg(long)]
    resolve: Option<ResolveOverride>,
    /// Local UDP source address.
    #[arg(long)]
    source_ip: Option<IpAddr>,
    /// Timeout for the handshake after target resolution, in seconds.
    #[arg(long, default_value_t = 5)]
    connect_timeout: u32,
    /// Trust only the roots in this PEM bundle.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    /// Use the operating system's roots instead of bundled Mozilla roots.
    #[arg(long, conflicts_with = "ca_file")]
    system_roots: bool,
}

/// Resolve one target and report the same evidence as the opt-in scan section.
pub(super) async fn command(args: &TargetArgs, http3_read_timeout: Option<u32>) -> ExitCode {
    match run(args, http3_read_timeout).await {
        Ok((text, confirmed)) => {
            print!("{text}");
            if confirmed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

/// Select the first eligible address. Do not follow Alt-Svc or Location headers.
async fn run(args: &TargetArgs, http3_read_timeout: Option<u32>) -> Result<(String, bool), String> {
    let roots = super::trust_store(args.ca_file.as_deref(), args.system_roots)?;
    let connect = Duration::from_secs(args.connect_timeout.into());
    let addrs = super::addresses(&args.target, args.resolve.as_slice(), args.source_ip)
        .await
        .map_err(|e| e.to_string())?;
    let mut transport = Transport::new(addrs[0]);
    transport.source = args.source_ip;
    transport.connect_timeout = connect;
    let sni = args.sni.as_deref().or(args.target.default_sni());
    Ok(if let Some(seconds) = http3_read_timeout {
        transport.read_timeout = Duration::from_secs(seconds.into());
        let r = testls_scan::http3(&transport, sni, &roots).await;
        (
            testls_report::text::http3(r),
            matches!(r, Http3Result::Confirmed(_)),
        )
    } else {
        let r = testls_scan::dtls(&transport, sni, &roots).await;
        (
            testls_report::text::dtls(r),
            matches!(r, DtlsResult::Confirmed(_)),
        )
    })
}

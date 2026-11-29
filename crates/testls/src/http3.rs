//! Single-target HTTP/3 check for UDP-only origins.

use std::{net::IpAddr, path::PathBuf, process::ExitCode, time::Duration};

use testls_probe::{Http3Result, Transport};
use testls_scan::target::{ResolveOverride, Target};

/// Direct UDP connection and authentication settings for `testls http3`.
#[derive(Debug, clap::Args)]
pub(super) struct Args {
    /// HTTPS origin: host or host:port (default UDP 443).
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
    /// Timeout for the QUIC handshake after target resolution, in seconds.
    #[arg(long, default_value_t = 5)]
    connect_timeout: u32,
    /// Timeout for the HTTP/3 exchange, in seconds.
    #[arg(long, default_value_t = 10)]
    read_timeout: u32,
    /// Trust only the roots in this PEM bundle.
    #[arg(long)]
    ca_file: Option<PathBuf>,
    /// Use the operating system's roots instead of bundled Mozilla roots.
    #[arg(long, conflicts_with = "ca_file")]
    system_roots: bool,
}

/// Resolve one target and check it using the same authenticated exchange as `--http3`.
pub(super) async fn command(args: &Args) -> ExitCode {
    match run(args).await {
        Ok(result) => {
            print!("{}", testls_report::text::http3(result));
            if matches!(result, Http3Result::Confirmed(_)) {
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
async fn run(args: &Args) -> Result<Http3Result, String> {
    let roots = super::trust_store(args.ca_file.as_deref(), args.system_roots)?;
    let connect = Duration::from_secs(args.connect_timeout.into());
    let addrs = super::addresses(&args.target, args.resolve.as_slice(), args.source_ip)
        .await
        .map_err(|e| e.to_string())?;
    let mut transport = Transport::new(addrs[0]);
    transport.source = args.source_ip;
    transport.connect_timeout = connect;
    transport.read_timeout = Duration::from_secs(args.read_timeout.into());
    let sni = args.sni.as_deref().or(args.target.default_sni());
    Ok(testls_scan::http3(&transport, sni, &roots).await)
}

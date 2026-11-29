//! The `testls` scan pipeline: probes one server address section by section,
//! reports each section as it finishes, and returns the collected results
//! with their findings and grade.
//!
//! The command-line tool renders the [`Event`]s as text; other front ends
//! can serialise them instead.

#![doc = include_str!("native.md")]

mod aia;
mod profile;
mod revocation;
mod sections;
pub mod target;

use std::fmt;
use std::net::SocketAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use testls_checks::{
    Finding, Grade, Policy, PostQuantum, RevocationCheck, TrustStore, Vulnerability,
    post_quantum_readiness, protocol_findings,
};
use testls_probe::{
    CaaResult, HandshakeDetails, HttpResponse, Intolerance, LookupDns, ProtocolResult,
    ProtocolSupport, TlsaResult, Transport, detect_protocols_with_limit, lookup_caa, lookup_tlsa,
    with_connection_delay,
};
use testls_report::Painter;
use testls_report::text::{self, CertificateSection, CipherSection, KeyExchangeSection};
use testls_wire::ProtocolVersion;

pub use profile::{SKIPPED, ScanProfile};
pub use testls_probe::Parallelism;

/// Network policy for Authority Information Access issuer discovery.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AiaPolicy {
    /// No third-party issuer requests.
    #[default]
    Disabled,
    /// Bounded, direct HTTP requests to public issuer addresses on port 80.
    PublicHttp,
}

use sections::{
    certificate_section, later_sections, measured, policy_section, revocation_section,
    suite_sections,
};

/// How a scan should obtain HTTP/3 evidence in addition to TCP advertisements.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Http3Policy {
    /// No direct UDP traffic.
    #[default]
    Disabled,
    /// Authenticate the requested endpoint and send one HEAD request.
    DirectHead,
}

/// Whether to make an additional direct, authenticated DTLS handshake.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DtlsPolicy {
    /// Do not contact a DTLS endpoint.
    #[default]
    Disabled,
    /// Negotiate DTLS on the same numbered UDP port as the scan.
    DirectHandshake,
}

/// What to scan beyond the address itself. Start from
/// [`Options::default`] and set the fields you need.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct Options {
    /// Discover an HTTPS record and test ECH acceptance on the original TCP endpoint.
    pub ech: Option<LookupDns>,
    /// Request a separate HTTP/3 exchange on the target's UDP port.
    pub http3: Http3Policy,
    /// Optional certificate-authenticated DTLS handshake.
    pub dtls: DtlsPolicy,
    /// Fetch public HTTP caIssuers intermediates for a separate path check.
    pub aia: AiaPolicy,
    /// Query CAA for the scan's DNS identity; disabled in all profiles by default.
    pub caa: Option<LookupDns>,
    /// Look up TLSA for the exact TCP service with local DNSSEC validation.
    pub tlsa: Option<LookupDns>,
    /// Named trust stores to compare with the primary store, without changing
    /// findings or grading. May be shared across targets; empty by default.
    pub compare_roots: std::sync::Arc<std::collections::BTreeMap<String, TrustStore>>,
    /// Server name to send in SNI and check the certificate against; the
    /// target IP is checked when `None`.
    pub sni: Option<String>,
    /// How thorough the scan is.
    pub profile: ScanProfile,
    /// Minimum time between target connection starts; the first starts immediately.
    pub delay: std::time::Duration,
    /// Maximum concurrent independent version offers (default one).
    pub parallel: Parallelism,
    /// Check revocation even when the profile does not.
    pub revocation: bool,
    /// Enable intrusive Heartbleed, CCS, Ticketbleed and ROBOT probes; never implied by a profile.
    pub intrusive: bool,
    /// Let revocation lookups reach non-public addresses.
    pub revocation_allow_private: bool,
    /// Policies to check the server against.
    pub policies: Vec<Policy>,
}

/// A section of the scan that has just finished, in scan order.
#[derive(Debug, Clone, Copy)]
pub enum Event<'a> {
    /// Protocol version support.
    Protocols(&'a [ProtocolResult]),
    /// Cipher suites of one supported protocol version.
    Ciphers(&'a CipherSection),
    /// Key exchange groups of one supported protocol version.
    KeyExchange(&'a KeyExchangeSection),
    /// Post-quantum readiness, after every key exchange section.
    PostQuantum(&'a PostQuantum),
    /// Certificate chain, or why it could not be retrieved.
    Certificate(&'a Result<CertificateSection, String>),
    /// Current CAA issuance policy observed via DNS (only when requested).
    Caa(&'a CaaResult),
    /// DNSSEC and leaf association evidence (only when requested).
    Tlsa(&'a TlsaResult),
    /// Revocation checks, or why they could not run.
    Revocation(&'a Result<Vec<RevocationCheck>, String>),
    /// Reply to `GET /`, or why it could not be fetched.
    Http(&'a Result<HttpResponse, String>),
    /// Direct HTTP/3 exchange, independent of TCP Alt-Svc advertisements.
    Http3(testls_probe::Http3Result),
    /// Authenticated handshake evidence for the original target's UDP endpoint.
    Dtls(testls_probe::DtlsResult),
    /// ECH advertisement and authenticated handshake evidence.
    Ech(testls_probe::EchResult),
    /// Why HTTP headers were not fetched at all, such as STARTTLS.
    HttpSkipped(&'a str),
    /// Named vulnerability verdicts.
    Vulnerabilities(&'a [Vulnerability]),
    /// `ClientHello` tolerance, or why it could not be tested.
    Intolerance(&'a Result<Intolerance, String>),
    /// Handshake details, or why they could not be probed.
    Details(&'a Result<HandshakeDetails, String>),
}

impl Event<'_> {
    /// Stable name of the section, such as `ciphers`.
    #[must_use]
    pub fn section(&self) -> &'static str {
        match self {
            Self::Protocols(_) => "protocols",
            Self::Ciphers(_) => "ciphers",
            Self::KeyExchange(_) => "key_exchange",
            Self::PostQuantum(_) => "post_quantum",
            Self::Certificate(_) => "certificate",
            Self::Caa(_) => "caa",
            Self::Tlsa(_) => "tlsa",
            Self::Revocation(_) => "revocation",
            Self::Http(_) | Self::HttpSkipped(_) => "http",
            Self::Http3(_) => "http3",
            Self::Dtls(_) => "dtls",
            Self::Ech(_) => "ech",
            Self::Vulnerabilities(_) => "vulnerabilities",
            Self::Intolerance(_) => "intolerance",
            Self::Details(_) => "details",
        }
    }

    /// Protocol version the section covers, for the per-version sections.
    #[must_use]
    pub fn version(&self) -> Option<ProtocolVersion> {
        match self {
            Self::Ciphers(s) => Some(s.version),
            Self::KeyExchange(s) => Some(s.version),
            _ => None,
        }
    }

    /// Text rendering of the section, as the CLI prints it.
    #[must_use]
    pub fn text(&self, paint: Painter) -> String {
        match *self {
            Self::Protocols(p) => text::protocols(p, paint),
            Self::Ciphers(s) => text::ciphers(s, paint),
            Self::KeyExchange(s) => text::key_exchange(s, paint),
            Self::PostQuantum(pq) => text::post_quantum(pq, paint),
            Self::Certificate(c) => text::certificate(c, paint),
            Self::Caa(c) => text::caa(c),
            Self::Tlsa(t) => text::tlsa(t),
            Self::Revocation(r) => text::revocation(r, paint),
            Self::Http(h) => text::http(h, paint),
            Self::Http3(result) => text::http3(result),
            Self::Dtls(result) => text::dtls(result),
            Self::Ech(result) => text::ech(result),
            Self::HttpSkipped(reason) => format!("HTTP headers: {reason}"),
            Self::Vulnerabilities(v) => text::vulnerabilities(v, paint),
            Self::Intolerance(i) => text::intolerance(i, paint),
            Self::Details(d) => text::details(d, paint),
        }
    }
}

/// Receiver of the [`Event`]s of a running scan.
pub type OnEvent<'a> = dyn FnMut(Event<'_>) + Send + 'a;

/// Why a scan stopped before collecting any results.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScanError {
    /// Every protocol probe failed, so nothing else can be tested.
    NoProtocol,
}

impl fmt::Display for ScanError {
    /// Describes the error in the CLI's wording.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoProtocol => f.write_str("no protocol could be tested"),
        }
    }
}

impl std::error::Error for ScanError {}

/// Everything one scan collected. Sections the profile skips hold
/// [`SKIPPED`] as their error.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Scan {
    /// Address that was scanned.
    pub addr: SocketAddr,
    /// SNI name sent, if any.
    pub sni: Option<String>,
    /// Unix time the scan started.
    pub started_at: i64,
    /// Protocol support results.
    pub protocols: Vec<ProtocolResult>,
    /// Cipher enumeration per supported protocol.
    pub ciphers: Vec<CipherSection>,
    /// Key exchange probe per supported protocol; empty for `quick`.
    pub key_exchange: Vec<KeyExchangeSection>,
    /// Post-quantum readiness of the TLSv1.3 key exchange.
    pub post_quantum: PostQuantum,
    /// Certificate chain description, or why it could not be retrieved.
    pub certificate: Result<CertificateSection, String>,
    /// Relevant CAA records for the DNS identity, when explicitly requested.
    pub caa: Option<CaaResult>,
    /// Service-specific TLSA evidence, when explicitly requested.
    pub tlsa: Option<TlsaResult>,
    /// DER certificate chain when it was retrieved.
    pub chain: Option<Vec<Vec<u8>>>,
    /// Revocation checks; `None` when not requested.
    pub revocation: Option<Result<Vec<RevocationCheck>, String>>,
    /// Reply to `GET /`, or why it was not fetched.
    pub http: Result<HttpResponse, String>,
    /// HTTP/3 exchange, present only when requested.
    pub http3: Option<testls_probe::Http3Result>,
    /// DTLS evidence, present only when requested.
    pub dtls: Option<testls_probe::DtlsResult>,
    /// ECH evidence, present only when requested.
    pub ech: Option<testls_probe::EchResult>,
    /// Named vulnerability verdicts.
    pub vulnerabilities: Vec<Vulnerability>,
    /// `ClientHello` tolerance, or why it was not tested.
    pub intolerance: Result<Intolerance, String>,
    /// Handshake details, or why they were not probed.
    pub details: Result<HandshakeDetails, String>,
    /// Grade derived from all findings.
    pub grade: Grade,
    /// All findings in scan order, `ok` ones included.
    pub findings: Vec<Finding>,
}

/// Check one UDP endpoint even when the target has no TCP listener.
pub async fn http3(
    transport: &Transport,
    sni: Option<&str>,
    store: &TrustStore,
) -> testls_probe::Http3Result {
    testls_probe::probe_http3(transport, sni, store.anchors().iter().cloned().collect()).await
}

/// Check DTLS on one UDP endpoint independently of any TCP service.
pub async fn dtls(
    transport: &Transport,
    sni: Option<&str>,
    store: &TrustStore,
) -> testls_probe::DtlsResult {
    testls_probe::probe_dtls(transport, sni, store.anchors().iter().cloned().collect()).await
}

/// Scans the server at `transport` with `options`, checking certificates
/// against `store` and handing each finished section to `on_event`.
///
/// The SNI name also becomes [`Transport::host`] (used by STARTTLS) unless
/// the caller has set one.
///
/// # Errors
///
/// [`ScanError::NoProtocol`] when no protocol version could be tested.
pub async fn scan(
    transport: Transport,
    options: &Options,
    store: &TrustStore,
    on_event: &mut OnEvent<'_>,
) -> Result<Scan, ScanError> {
    with_connection_delay(
        options.delay,
        scan_target(transport, options, store, on_event),
    )
    .await
}

/// Runs the sections within one target's connection pacing scope.
async fn scan_target(
    mut transport: Transport,
    options: &Options,
    store: &TrustStore,
    on_event: &mut OnEvent<'_>,
) -> Result<Scan, ScanError> {
    let sni = options.sni.as_deref();
    default_host(&mut transport, sni);
    let addr = transport.addr;
    let started_at = unix_now();

    let protocols = detect_protocols_with_limit(&transport, sni, options.parallel).await;
    on_event(Event::Protocols(&protocols));
    if protocols
        .iter()
        .all(|r| matches!(r.support, ProtocolSupport::Error(_)))
    {
        return Err(ScanError::NoProtocol);
    }
    let mut findings = protocol_findings(&protocols);

    let deep = options.profile.deep();
    let (ciphers, key_exchange) =
        suite_sections(&transport, &protocols, sni, deep, &mut findings, on_event).await;
    let post_quantum = post_quantum_readiness(&measured(&key_exchange));
    if deep {
        on_event(Event::PostQuantum(&post_quantum));
    }

    let host = sni.map_or_else(|| addr.ip().to_string(), str::to_owned);
    let (certificate, cert_findings, chain) =
        certificate_section(&transport, sni, &host, store, options).await;
    on_event(Event::Certificate(&certificate));
    findings.extend(cert_findings);

    let caa = if let Some(dns) = options.caa {
        let result = lookup_caa(sni, dns, transport.read_timeout).await;
        on_event(Event::Caa(&result));
        Some(result)
    } else {
        None
    };

    let tlsa = if let Some(dns) = options.tlsa {
        let leaf = chain.as_deref().and_then(|c| c.first()).map(Vec::as_slice);
        let result = lookup_tlsa(sni, addr.port(), dns, transport.read_timeout, leaf).await;
        on_event(Event::Tlsa(&result));
        Some(result)
    } else {
        None
    };

    let revocation = if options.revocation || options.profile.full() {
        let allow_private = options.revocation_allow_private;
        let (section, more) = revocation_section(&transport, chain.as_deref(), allow_private).await;
        on_event(Event::Revocation(&section));
        findings.extend(more);
        Some(section)
    } else {
        None
    };

    let (http, vulnerabilities, intolerance, details) = later_sections(
        &transport,
        (&protocols, &ciphers, &key_exchange),
        sni,
        (deep, options.intrusive),
        &mut findings,
        on_event,
    )
    .await;
    let measured_parts = (&protocols[..], &ciphers[..], &key_exchange[..]);
    let http3 = if options.http3 == Http3Policy::DirectHead {
        let result = Box::pin(http3(&transport, sni, store)).await;
        on_event(Event::Http3(result));
        Some(result)
    } else {
        None
    };
    let ech = ech_section(&transport, sni, options.ech, store, on_event).await;
    let dtls = dtls_section(&transport, sni, options.dtls, store, on_event).await;
    findings.extend(policy_section(
        options,
        measured_parts,
        chain.as_deref(),
        &http,
    ));
    let grade = testls_checks::grade(&findings, &protocols, http.as_ref().ok());

    Ok(Scan {
        addr,
        sni: options.sni.clone(),
        started_at,
        protocols,
        ciphers,
        key_exchange,
        post_quantum,
        certificate,
        caa,
        tlsa,
        chain,
        revocation,
        http,
        http3,
        dtls,
        ech,
        vulnerabilities,
        intolerance,
        details,
        grade,
        findings,
    })
}

/// Emit DTLS evidence only when explicitly requested; exclude it from grading.
async fn dtls_section(
    transport: &Transport,
    sni: Option<&str>,
    policy: DtlsPolicy,
    store: &TrustStore,
    on_event: &mut OnEvent<'_>,
) -> Option<testls_probe::DtlsResult> {
    if policy == DtlsPolicy::Disabled {
        return None;
    }
    let result = Box::pin(dtls(transport, sni, store)).await;
    on_event(Event::Dtls(result));
    Some(result)
}

/// Run an explicitly requested ECH check against the primary trust store.
async fn ech_section(
    transport: &Transport,
    sni: Option<&str>,
    dns: Option<LookupDns>,
    store: &TrustStore,
    on_event: &mut OnEvent<'_>,
) -> Option<testls_probe::EchResult> {
    let dns = dns?;
    let roots = store.anchors().iter().cloned().collect();
    let result = Box::pin(testls_probe::probe_ech(transport, sni, dns, roots)).await;
    on_event(Event::Ech(result));
    Some(result)
}

/// Sets `transport.host` to `sni` when the caller left it unset.
fn default_host(transport: &mut Transport, sni: Option<&str>) {
    if transport.host.is_none() {
        transport.host = sni.map(str::to_owned);
    }
}

/// Current time as a Unix timestamp.
#[must_use]
pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    //! Unit tests for the scan entry point.

    use super::*;

    /// Exercise the full scan entry point against a listener that declines every offer.
    /// Even with concurrent offers the last TCP start needs five spacing intervals.
    #[tokio::test]
    async fn target_connections_observe_delay() {
        use std::time::Duration;
        use tokio::{
            net::TcpListener,
            time::{Instant, timeout},
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let transport = Transport::new(listener.local_addr().unwrap());
        let gap = Duration::from_millis(30);
        let options = Options {
            delay: gap,
            parallel: Parallelism::new(4).unwrap(),
            profile: ScanProfile::Quick,
            ..Options::default()
        };
        let start = Instant::now();
        let peer = async move {
            for _ in ProtocolVersion::ALL {
                drop(listener.accept().await.unwrap());
            }
            start.elapsed()
        };
        let store = TrustStore::webpki();
        let mut events = |_: Event<'_>| {};
        let scan = Box::pin(scan(transport, &options, &store, &mut events));
        let (_, elapsed) = timeout(Duration::from_secs(5), async { tokio::join!(scan, peer) })
            .await
            .unwrap();
        let intervals = u32::try_from(ProtocolVersion::ALL.len() - 1).unwrap();
        assert!(elapsed >= gap * intervals, "{elapsed:?}");
    }

    /// The scan future can run on a multi-threaded runtime, as a server
    /// needs.
    #[test]
    fn scan_is_send() {
        /// Compiles only for `Send` values.
        fn assert_send<T: Send>(_: &T) {}
        let transport = Transport::new(SocketAddr::from(([127, 0, 0, 1], 9)));
        let options = Options::default();
        let store = TrustStore::webpki();
        let mut on_event = |_: Event<'_>| {};
        let future = scan(transport, &options, &store, &mut on_event);
        assert_send(&future);
    }

    /// The no-protocol error keeps the CLI's wording.
    #[test]
    fn error_message() {
        assert_eq!(
            ScanError::NoProtocol.to_string(),
            "no protocol could be tested"
        );
    }

    /// An explicit transport host survives; otherwise the SNI name fills it.
    #[test]
    fn host_defaults_to_sni() {
        let mut transport = Transport::new(SocketAddr::from(([127, 0, 0, 1], 9)));
        default_host(&mut transport, Some("sni.example"));
        assert_eq!(transport.host.as_deref(), Some("sni.example"));
        transport.host = Some("xmpp.example".to_owned());
        default_host(&mut transport, None);
        assert_eq!(transport.host.as_deref(), Some("xmpp.example"));
        default_host(&mut transport, Some("sni.example"));
        assert_eq!(transport.host.as_deref(), Some("xmpp.example"));
    }

    /// A server that refuses every connection yields only the protocols
    /// event, then the no-protocol error.
    #[tokio::test]
    async fn refused_reports_protocols_only() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        drop(listener);
        let mut events = Vec::new();
        let mut on_event = |event: Event<'_>| events.push(format!("{event:?}"));
        let result = scan(
            Transport::new(addr),
            &Options::default(),
            &TrustStore::webpki(),
            &mut on_event,
        )
        .await;
        assert_eq!(result.err(), Some(ScanError::NoProtocol));
        assert_eq!(events.len(), 1);
        assert!(events[0].starts_with("Protocols("), "{events:?}");
    }

    /// Events name their section, carry a version only for per-version
    /// sections, and render the CLI text.
    #[test]
    fn event_metadata() {
        let skipped = Event::HttpSkipped("not over STARTTLS");
        assert_eq!(skipped.section(), "http");
        assert_eq!(skipped.version(), None);
        assert_eq!(
            skipped.text(Painter::new(false)),
            "HTTP headers: not over STARTTLS"
        );

        let tls12 = ProtocolVersion(0x0303);
        let ciphers = CipherSection {
            version: tls12,
            outcome: Err("reset".into()),
        };
        let kx = KeyExchangeSection {
            version: tls12,
            outcome: Err("reset".into()),
        };
        let failed = "unreachable".to_owned();
        let certificate = Err(failed.clone());
        let revocation = Err(failed.clone());
        let http = Err(failed.clone());
        let intolerance = Err(failed.clone());
        let details = Err(failed);
        let pq = post_quantum_readiness(&[]);
        for (event, name, version) in [
            (Event::Protocols(&[]), "protocols", None),
            (Event::Ciphers(&ciphers), "ciphers", Some(tls12)),
            (Event::KeyExchange(&kx), "key_exchange", Some(tls12)),
            (Event::PostQuantum(&pq), "post_quantum", None),
            (Event::Certificate(&certificate), "certificate", None),
            (Event::Revocation(&revocation), "revocation", None),
            (Event::Http(&http), "http", None),
            (Event::Vulnerabilities(&[]), "vulnerabilities", None),
            (Event::Intolerance(&intolerance), "intolerance", None),
            (Event::Details(&details), "details", None),
        ] {
            assert_eq!(event.section(), name);
            assert_eq!(event.version(), version, "{name}");
            let _ = event.text(Painter::new(false));
        }
    }
}

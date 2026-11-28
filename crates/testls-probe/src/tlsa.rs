//! TLSA records for a TCP service (RFC 6698 §§2–3; RFC 7671 §§5–6).

use std::{net::IpAddr, time::Duration};

use hickory_resolver::{
    TokioResolver,
    net::{DnsError, NetError},
    proto::{
        dnssec::Proof,
        rr::{DNSClass, Name, RData, Record, RecordType, rdata::TLSA},
    },
};
use ring::digest::{self, Digest};
use x509_parser::parse_x509_certificate;

use crate::dns::{LookupDns, no_records};

/// One TLSA record and, where applicable, its comparison against the observed leaf.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TlsaAssociation {
    /// Usage, selector, matching type and hex data in DNS presentation format.
    pub record: String,
    /// Only set for locally authenticated and supported DANE-EE records with a parsed leaf.
    pub leaf_match: Option<bool>,
}

/// DNS evidence, independent of handshake authentication and PKIX grading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsaResult {
    /// TLSA records for the specific service, possibly via a CNAME chain.
    Found {
        /// Fully qualified terminal owner.
        owner: String,
        /// Local DNSSEC proof covered each alias and the entire terminal record set.
        authenticated: bool,
        /// Distinct records, sorted in presentation order.
        records: Vec<TlsaAssociation>,
    },
    /// No TLSA records returned; not a claim of authenticated denial.
    NoRecords,
    /// No DNS service identity, e.g. an IP with no SNI override.
    NoName,
    /// DNSSEC validation, transport or input error.
    Error(String),
}

/// Looks up `_port._tcp.name` with local root-anchored DNSSEC validation. The
/// recursive server's AD flag alone is never evidence of authenticity.
pub async fn lookup_tlsa(
    domain: Option<&str>,
    port: u16,
    dns: LookupDns,
    budget: Duration,
    leaf: Option<&[u8]>,
) -> TlsaResult {
    let Some(domain) = domain else {
        return TlsaResult::NoName;
    };
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.parse::<IpAddr>().is_ok() {
        return TlsaResult::NoName;
    }
    if domain.len() > 253
        || domain.split('.').any(|s| {
            s.is_empty()
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return TlsaResult::Error("invalid DNS service identity".into());
    }
    let Ok(query) = Name::from_ascii(format!("_{port}._tcp.{domain}.")) else {
        return TlsaResult::Error("invalid TLSA owner name".into());
    };
    tokio::time::timeout(budget, async {
        // System resolver setup reads files or the registry synchronously. A slow
        // configuration read must not hold the scan or restart its DNS budget.
        let setup = resolver_setup(move || {
            let mut builder = dns.builder(budget)?;
            builder.options_mut().validate = true;
            builder.build()
        });
        match setup.await {
            Ok(resolver) => lookup(&resolver, query, leaf).await,
            Err(reason) => TlsaResult::Error(reason),
        }
    })
    .await
    .unwrap_or_else(|_| TlsaResult::Error("TLSA lookup timed out".into()))
}

/// Isolate synchronous OS configuration reads from Tokio shutdown. A read
/// already in progress cannot be cancelled; it keeps its slot until it exits.
/// Callers waiting for a free slot remain cancellable under the lookup deadline.
async fn resolver_setup(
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
        .map_err(|_| "TLSA resolver setup failed".to_owned())?
        .map_err(|e| e.to_string())
}

/// Query a fully qualified service owner; negative answers carry no trust claim.
async fn lookup(resolver: &TokioResolver, query: Name, leaf: Option<&[u8]>) -> TlsaResult {
    match resolver.lookup(query.clone(), RecordType::TLSA).await {
        Ok(answer) => rrset(&query, answer.answers(), leaf),
        Err(NetError::Dns(DnsError::Nsec {
            proof: Proof::Secure | Proof::Insecure,
            ..
        })) => TlsaResult::NoRecords,
        Err(e) if e.is_nx_domain() || no_records(&e) => TlsaResult::NoRecords,
        Err(e) => TlsaResult::Error(e.to_string()),
    }
}

/// Bind records to the requested name. Every alias traversed must also be
/// secure for a comparison, even when the terminal TLSA record set is signed.
fn rrset(query: &Name, answers: &[Record], leaf: Option<&[u8]>) -> TlsaResult {
    let mut owner = query;
    let mut authenticated = true;
    for _ in 0..=16 {
        let mut alias = None;
        let mut rr = Vec::new();
        for r in answers
            .iter()
            .filter(|r| r.name == *owner && r.dns_class == DNSClass::IN)
        {
            match &r.data {
                RData::CNAME(c) => {
                    if alias.is_some_and(|previous| previous != &c.0) {
                        return TlsaResult::Error("conflicting TLSA aliases".into());
                    }
                    alias = Some(&c.0);
                }
                RData::TLSA(t) => rr.push(t),
                _ => continue,
            }
            if r.proof == Proof::Bogus {
                return TlsaResult::Error("DNSSEC validation failed".into());
            }
            authenticated &= r.proof.is_secure();
        }
        match (alias, rr.is_empty()) {
            (Some(next), true) => owner = next,
            (None, false) => {
                let selected = leaf.filter(|_| authenticated).and_then(select_leaf);
                let mut records: Vec<_> = rr
                    .into_iter()
                    .map(|t| TlsaAssociation {
                        record: t.to_string(),
                        leaf_match: selected.as_ref().and_then(|s| match_ee(t, s)),
                    })
                    .collect();
                records.sort_unstable();
                records.dedup();
                return TlsaResult::Found {
                    owner: owner.to_lowercase().to_ascii(),
                    authenticated,
                    records,
                };
            }
            _ => return TlsaResult::Error("inconsistent TLSA answer".into()),
        }
    }
    TlsaResult::Error("TLSA alias chain too long".into())
}

/// Precompute both digests just once per selector, independent of record count.
struct Selected<'a> {
    raw: &'a [u8],
    sha256: Digest,
    sha512: Digest,
}

/// RFC 6698 §2.1.2: selectors are the complete DER leaf and DER `SubjectPublicKeyInfo`.
fn select_leaf(der: &[u8]) -> Option<[Selected<'_>; 2]> {
    let ([], cert) = parse_x509_certificate(der).ok()? else {
        return None;
    };
    Some(
        [der, cert.tbs_certificate.subject_pki.raw].map(|raw| Selected {
            raw,
            sha256: digest::digest(&digest::SHA256, raw),
            sha512: digest::digest(&digest::SHA512, raw),
        }),
    )
}

/// Compare only DANE-EE associations: usages 0–2 require path processing.
fn match_ee(record: &TLSA, selected: &[Selected<'_>; 2]) -> Option<bool> {
    if u8::from(record.cert_usage) != 3 {
        return None;
    }
    let s = selected.get(usize::from(u8::from(record.selector)))?;
    let expected = match u8::from(record.matching) {
        0 if !record.cert_data.is_empty() => s.raw,
        1 if record.cert_data.len() == 32 => s.sha256.as_ref(),
        2 if record.cert_data.len() == 64 => s.sha512.as_ref(),
        _ => return None,
    };
    Some(expected == record.cert_data)
}

#[cfg(test)]
mod tests;

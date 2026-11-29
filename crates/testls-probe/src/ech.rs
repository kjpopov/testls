//! HTTPS record discovery (RFC 9460, RFC 9848) and authenticated TLS ECH (RFC 9849).

use crate::{
    LookupDns, Transport,
    certificates::connect_tls,
    dns::{no_records, resolver_setup},
};
use hickory_resolver::{
    TokioResolver,
    proto::rr::{
        DNSClass, Name, RData, Record, RecordType,
        rdata::svcb::{SVCB, SvcParamKey, SvcParamValue},
    },
};
use rustls::{
    ClientConfig, RootCertStore,
    client::{EchConfig, EchStatus},
    crypto::{aws_lc_rs::hpke::ALL_SUPPORTED_SUITES, ring},
    pki_types::{EchConfigListBytes, ServerName},
};
use std::sync::Arc;

/// ECH evidence for this scan's DNS identity and pinned TCP endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EchResult {
    /// A trusted TLS 1.3 handshake finished with authenticated ECH acceptance.
    Confirmed,
    /// An HTTPS record carried `ech`, but acceptance was not confirmed.
    Advertised(&'static str),
    /// The service lookup completed without an `ech` parameter.
    NotAdvertised,
    /// DNS or transport policy did not establish whether ECH was advertised.
    Inconclusive(&'static str),
}

/// Look up the HTTPS service binding and attempt at most one ECH handshake on
/// the original address. Never use DNS address hints, retry configs or a plaintext fallback.
pub async fn probe_ech(
    transport: &Transport,
    sni: Option<&str>,
    dns: LookupDns,
    roots: RootCertStore,
) -> EchResult {
    if transport.starttls.is_some() || transport.proxy.is_some() {
        return EchResult::Inconclusive("requires direct HTTPS");
    }
    let Some(host) = sni.map(|s| s.strip_suffix('.').unwrap_or(s)) else {
        return EchResult::Inconclusive("no DNS identity");
    };
    if !matches!(ServerName::try_from(host), Ok(ServerName::DnsName(_))) || host.contains('_') {
        return EchResult::Inconclusive("invalid DNS identity");
    }
    let port = transport.addr.port();
    let owner = if port == 443 {
        format!("{host}.")
    } else {
        format!("_{port}._https.{host}.")
    };
    let Ok(owner) = Name::from_ascii(owner) else {
        return EchResult::Inconclusive("invalid HTTPS owner");
    };
    let budget = transport.read_timeout;
    let config = tokio::time::timeout(budget, async {
        let resolver = resolver_setup(move || dns.build(budget))
            .await
            .map_err(|_| EchResult::Inconclusive("DNS setup failed"))?;
        discover(&resolver, owner, port).await
    })
    .await;
    let offer = match config {
        Ok(Ok(offer)) => offer,
        Ok(Err(result)) => return result,
        Err(_) => return EchResult::Inconclusive("HTTPS lookup timed out"),
    };
    let Ok(builder) = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_ech(offer.config.into())
    else {
        return EchResult::Advertised("cannot configure ECH");
    };
    let mut tls = builder.with_root_certificates(roots).with_no_client_auth();
    tls.alpn_protocols = offer.protocols;
    match connect_tls(transport, Some(host), tls).await {
        Ok(stream) if stream.get_ref().1.ech_status() == EchStatus::Accepted => {
            EchResult::Confirmed
        }
        Err(crate::ProbeError::Timeout) => EchResult::Advertised("handshake timed out"),
        _ => EchResult::Advertised("authenticated ECH acceptance not observed"),
    }
}

/// Follow DNS aliases under one deadline. Service targets never change the scan address.
async fn discover(
    resolver: &TokioResolver,
    mut owner: Name,
    port: u16,
) -> Result<Offer, EchResult> {
    let mut seen = Vec::new();
    for _ in 0..8 {
        if seen.contains(&owner) {
            return Err(EchResult::Inconclusive("HTTPS alias loop"));
        }
        seen.push(owner.clone());
        let answer = match resolver.lookup(owner.clone(), RecordType::HTTPS).await {
            Ok(answer) => answer,
            Err(e) if no_records(&e) || e.is_nx_domain() => return Err(EchResult::NotAdvertised),
            Err(_) => return Err(EchResult::Inconclusive("HTTPS lookup failed")),
        };
        match select(&owner, answer.answers(), port)? {
            Binding::Alias(next) => owner = next,
            Binding::Config(ech) => return Ok(ech),
        }
    }
    Err(EchResult::Inconclusive("HTTPS alias limit reached"))
}

/// A DNS alias to query or the compatible configuration selected for one offer.
enum Binding {
    Alias(Name),
    Config(Offer),
}

/// A usable ECH config and the TCP application protocols for its service binding.
struct Offer {
    config: EchConfig,
    protocols: Vec<Vec<u8>>,
}

/// Keep only answers reachable from this query. `AliasMode` overrides `ServiceMode`;
/// priorities choose among compatible advertisements at the terminal owner.
fn select<'a>(mut owner: &'a Name, answers: &'a [Record], port: u16) -> Result<Binding, EchResult> {
    for _ in 0..=16 {
        let mut services = Vec::new();
        let mut cname = None;
        for r in answers
            .iter()
            .filter(|r| r.name == *owner && r.dns_class == DNSClass::IN)
        {
            match &r.data {
                RData::CNAME(c) if cname.is_none_or(|n| n == &c.0) => cname = Some(&c.0),
                RData::CNAME(_) => return Err(EchResult::Inconclusive("conflicting DNS aliases")),
                RData::HTTPS(h) => services.push(&h.0),
                _ => (),
            }
        }
        if let Some(next) = cname {
            if !services.is_empty() {
                return Err(EchResult::Inconclusive(
                    "conflicting HTTPS and CNAME answers",
                ));
            }
            owner = next;
            continue;
        }
        if services.is_empty() {
            return Err(EchResult::Inconclusive("missing HTTPS answer owner"));
        }
        services.sort_by_key(|s| s.svc_priority);
        if services[0].svc_priority == 0 {
            let next = &services[0].target_name;
            if next.is_root() {
                return Err(EchResult::NotAdvertised);
            }
            return Ok(Binding::Alias(next.clone()));
        }
        let mut miss = EchResult::NotAdvertised;
        for svc in services {
            if let Some(bytes) = svc.svc_params.iter().find_map(|(_, v)| match v {
                SvcParamValue::EchConfigList(e) => Some(e.0.as_slice()),
                _ => None,
            }) {
                miss = EchResult::Advertised("no compatible HTTPS binding or ECH configuration");
                if let Some(protocols) = protocols(svc, port)
                    && let Ok(config) =
                        EchConfig::new(EchConfigListBytes::from(bytes), ALL_SUPPORTED_SUITES)
                {
                    return Ok(Binding::Config(Offer { config, protocols }));
                }
            }
        }
        return Err(miss);
    }
    Err(EchResult::Inconclusive("CNAME limit reached"))
}

/// RFC 9460 §7.1.2: use the service ALPN set to select the transport, then
/// offer every supported protocol for that transport at the pinned endpoint.
fn protocols(svc: &SVCB, port: u16) -> Option<Vec<Vec<u8>>> {
    use SvcParamKey as K;
    let params = &svc.svc_params;
    // HTTP/1.1 is the HTTPS default unless no-default-alpn suppresses it.
    let mut tcp_eligible = !params.iter().any(|(k, _)| *k == K::NoDefaultAlpn);
    for (_, v) in params {
        match v {
            SvcParamValue::Port(p) if *p != port => return None,
            SvcParamValue::Mandatory(m)
                if m.0.iter().any(|k| {
                    !matches!(k, K::Alpn | K::NoDefaultAlpn | K::Port | K::EchConfigList)
                        || !params.iter().any(|(present, _)| present == k)
                }) =>
            {
                return None;
            }
            SvcParamValue::Alpn(a) => {
                tcp_eligible |= a.0.iter().any(|p| matches!(p.as_str(), "h2" | "http/1.1"));
            }
            _ => (),
        }
    }
    tcp_eligible.then(|| vec![b"h2".to_vec(), b"http/1.1".to_vec()])
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::rdata::{
        CNAME, HTTPS,
        svcb::{Alpn, Mandatory},
    };

    /// A default-only or h2-only service admits a full TCP offer; a QUIC-only service does not.
    #[test]
    fn service_constraints() {
        use SvcParamKey as K;
        use SvcParamValue as V;
        let offered = |params| protocols(&SVCB::new(1, Name::root(), params), 8443);
        let h2 = (K::Alpn, V::Alpn(Alpn(vec!["h2".into()])));
        let nodefault = (K::NoDefaultAlpn, V::NoDefaultAlpn);
        let h3 = (K::Alpn, V::Alpn(Alpn(vec!["h3".into()])));
        for params in [vec![], vec![h2, nodefault.clone()], vec![h3.clone()]] {
            assert_eq!(
                offered(params).unwrap(),
                [b"h2".to_vec(), b"http/1.1".to_vec()]
            );
        }
        assert!(offered(vec![h3, nodefault]).is_none());
        assert!(offered(vec![(K::Port, V::Port(443))]).is_none());
        assert!(
            offered(vec![(
                K::Mandatory,
                V::Mandatory(Mandatory(vec![K::Ipv4Hint]))
            )])
            .is_none()
        );
    }

    /// DNS aliases take precedence over service records, and unrelated owners cannot advertise ECH.
    #[test]
    fn alias_selection() {
        let name = |s| Name::from_ascii(s).unwrap();
        let owner = name("a.test.");
        let target = name("b.test.");
        let edge = name("edge.test.");
        let record = |n: &Name, r| Record::from_rdata(n.clone(), 30, r);
        let service = |priority, target| RData::HTTPS(HTTPS(SVCB::new(priority, target, vec![])));
        let alias = record(&owner, RData::CNAME(CNAME(target.clone())));
        let svc = record(&target, service(1, Name::root()));
        assert!(matches!(
            select(&owner, std::slice::from_ref(&svc), 443),
            Err(EchResult::Inconclusive(_))
        ));
        assert!(
            matches!(select(&owner, &[alias.clone(),svc.clone(),record(&target, service(0,edge.clone()))],443),Ok(Binding::Alias(n)) if n == edge)
        );
        assert!(matches!(
            select(&owner, &[alias.clone(), svc], 443),
            Err(EchResult::NotAdvertised)
        ));
        assert!(matches!(
            select(
                &owner,
                &[alias, record(&owner, service(1, Name::root()))],
                443
            ),
            Err(EchResult::Inconclusive(_))
        ));
    }
}

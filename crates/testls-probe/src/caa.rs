//! Current CAA issuance policy (RFC 8659 §§3–4), independent of certificate trust.

use std::{fmt::Write as _, net::IpAddr, time::Duration};

use hickory_resolver::proto::rr::{DNSClass, Name, RData, Record, RecordType, rdata::CAA};

use crate::dns::{LookupDns, no_records};

/// Evidence from an explicitly requested CAA lookup, without a DNSSEC claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaaResult {
    /// The nearest relevant record set; the owner can be an alias target.
    Found {
        /// Fully qualified owner of the records returned.
        owner: String,
        /// Sorted, distinct records in DNS presentation format.
        records: Vec<String>,
    },
    /// The search reached the root without a relevant record set.
    Absent,
    /// An IP target without a DNS identity has no applicable CAA lookup.
    NoName,
    /// Resolution was incomplete; absence cannot be inferred.
    Error(String),
}

/// Looks up the relevant CAA record set for a DNS identity, using at most `budget`
/// for the whole walk. Only climb parents of the requested name, never parents
/// of a CNAME target (RFC 8659 §3). Do not visit the DNS root.
pub async fn lookup_caa(domain: Option<&str>, dns: LookupDns, budget: Duration) -> CaaResult {
    let Some(domain) = domain else {
        return CaaResult::NoName;
    };
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if domain.parse::<IpAddr>().is_ok() {
        return CaaResult::NoName;
    }
    let domain = domain.strip_prefix("*.").unwrap_or(domain);
    if domain.split('.').any(|label| {
        label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return CaaResult::Error("invalid DNS identity".into());
    }
    let Ok(mut name) = Name::from_ascii(domain) else {
        return CaaResult::Error("invalid DNS identity".into());
    };
    name.set_fqdn(true);
    let resolver = match dns.build(budget) {
        Ok(resolver) => resolver,
        Err(e) => return CaaResult::Error(e.to_string()),
    };
    tokio::time::timeout(budget, async {
        while !name.is_root() {
            match resolver.lookup(name.clone(), RecordType::CAA).await {
                Ok(reply) => return rrset(&name, reply.answers()),
                Err(e) if no_records(&e) || e.is_nx_domain() => name = name.base_name(),
                Err(e) => return CaaResult::Error(e.to_string()),
            }
        }
        CaaResult::Absent
    })
    .await
    .unwrap_or_else(|_| CaaResult::Error("CAA lookup timed out".into()))
}

/// Accept only IN-class CAA records at the query name or its terminal alias.
fn rrset(query: &Name, answers: &[Record]) -> CaaResult {
    let mut owner = query;
    for _ in 0..=16 {
        let mut alias = None;
        let mut records = Vec::new();
        for r in answers
            .iter()
            .filter(|r| r.name == *owner && r.dns_class == DNSClass::IN)
        {
            match &r.data {
                RData::CNAME(c) => {
                    if alias.is_some_and(|other| other != &c.0) {
                        return CaaResult::Error("conflicting CNAME answers".into());
                    }
                    alias = Some(&c.0);
                }
                RData::CAA(c) => records.push(presentation(c)),
                _ => (),
            }
        }
        match (alias, records.is_empty()) {
            (None, false) => {
                records.sort_unstable();
                records.dedup();
                return CaaResult::Found {
                    owner: owner.to_lowercase().to_ascii(),
                    records,
                };
            }
            (Some(next), true) => owner = next,
            _ => return CaaResult::Error("inconsistent CAA answer".into()),
        }
    }
    CaaResult::Error("CAA alias chain too long".into())
}

/// Quote arbitrary value octets losslessly in RFC 1035 §5.1 presentation form.
fn presentation(caa: &CAA) -> String {
    let mut out = format!("{} {} \"", caa.flags(), caa.tag.to_ascii_lowercase());
    for &byte in &caa.value {
        match byte {
            b'"' | b'\\' => {
                out.push('\\');
                out.push(char::from(byte));
            }
            b' '..=b'~' => out.push(char::from(byte)),
            _ => {
                let _ = write!(out, "\\{byte:03}");
            }
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::{
        op::{Message, MessageType, OpCode, ResponseCode},
        rr::rdata::CNAME,
    };
    use tokio::net::UdpSocket;

    /// Creates a fully qualified DNS owner for the scripted responses.
    fn name(domain: &str) -> Name {
        Name::from_ascii(domain).unwrap()
    }

    /// Builds a record containing arbitrary bytes, including unknown critical properties.
    fn policy(owner: &str, bytes: &[u8]) -> Record {
        let mut caa = CAA::new_issue(true, None, Vec::new());
        caa.tag = "Future".into();
        caa.value = bytes.into();
        Record::from_rdata(name(owner), 10, RData::CAA(caa))
    }

    /// Alias ownership is explicit; unrelated records never enter the result.
    #[test]
    fn terminal_owner_and_opaque_octets() {
        let source = name("shop.example.");
        let cname = Record::from_rdata(
            source.clone(),
            10,
            RData::CNAME(CNAME(name("edge.example.net."))),
        );
        let record = policy("edge.example.net.", b"\x1b\xff\"\\");
        assert_eq!(
            rrset(
                &source,
                &[
                    cname.clone(),
                    record.clone(),
                    record,
                    policy("unrelated.net.", b"bad")
                ]
            ),
            CaaResult::Found {
                owner: "edge.example.net.".into(),
                records: vec![r#"128 future "\027\255\"\\""#.into()]
            }
        );
        assert!(matches!(
            rrset(&source, &[cname, policy("shop.example.", b"conflict")]),
            CaaResult::Error(_)
        ));
    }

    /// Serve the expected CAA questions in order, never using public DNS.
    async fn scripted(
        domain: &str,
        replies: Vec<(&'static str, ResponseCode, Vec<Record>)>,
    ) -> CaaResult {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let serve = async move {
            for (expected, code, records) in replies {
                let mut buf = [0; 1024];
                let (size, peer) = socket.recv_from(&mut buf).await.unwrap();
                let request = Message::from_vec(&buf[..size]).unwrap();
                let query = &request.queries[0];
                assert_eq!(query.name(), &name(expected));
                assert_eq!(query.query_type(), RecordType::CAA);
                let mut reply =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                reply.metadata.recursion_available = true;
                reply.metadata.response_code = code;
                reply.add_query(query.clone());
                reply.add_answers(records);
                socket
                    .send_to(&reply.to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        };
        let budget = Duration::from_secs(2);
        let lookup = lookup_caa(Some(domain), LookupDns::Udp(addr), budget);
        tokio::time::timeout(budget * 2, async { tokio::join!(lookup, serve).0 })
            .await
            .unwrap()
    }

    /// Negative answers advance through original parents, but a resolver failure stops the walk.
    #[tokio::test]
    async fn parent_walk_and_errors() {
        use ResponseCode::{NXDomain, NoError, ServFail};
        let domain = "*.one.two.example.org.";
        let found = scripted(
            domain,
            vec![
                ("one.two.example.org.", NXDomain, vec![]),
                ("two.example.org.", NoError, vec![]),
                ("example.org.", NoError, vec![policy("example.org.", b"ok")]),
            ],
        )
        .await;
        assert_eq!(
            found,
            CaaResult::Found {
                owner: "example.org.".into(),
                records: vec!["128 future \"ok\"".into()]
            }
        );
        assert_eq!(
            scripted("org", vec![("org.", NoError, vec![])]).await,
            CaaResult::Absent
        );
        assert!(matches!(
            scripted(domain, vec![("one.two.example.org.", ServFail, vec![])]).await,
            CaaResult::Error(_)
        ));
    }

    /// Resolve an alias even if its answer arrives separately; on alias NODATA
    /// resume at the original parent, not at the alias target's parent.
    #[tokio::test]
    async fn alias_across_responses() {
        use ResponseCode::NoError;
        let source = "alias.example.org.";
        let edge = "edge.other.net.";
        let cname = Record::from_rdata(name(source), 10, RData::CNAME(CNAME(name(edge))));
        let found = scripted(
            source,
            vec![
                (source, NoError, vec![cname.clone()]),
                (edge, NoError, vec![policy(edge, b"edge")]),
            ],
        )
        .await;
        assert_eq!(
            found,
            CaaResult::Found {
                owner: edge.into(),
                records: vec!["128 future \"edge\"".into()]
            }
        );
        let found = scripted(
            source,
            vec![
                (source, NoError, vec![cname]),
                (edge, NoError, vec![]),
                (
                    "example.org.",
                    NoError,
                    vec![policy("example.org.", b"parent")],
                ),
            ],
        )
        .await;
        assert_eq!(
            found,
            CaaResult::Found {
                owner: "example.org.".into(),
                records: vec!["128 future \"parent\"".into()]
            }
        );
    }

    /// A missing DNS identity or invalid name never starts a DNS query.
    #[tokio::test]
    async fn identity_required() {
        for input in [None, Some("127.0.0.1"), Some("2001:db8::1")] {
            assert_eq!(
                lookup_caa(input, LookupDns::System, Duration::ZERO).await,
                CaaResult::NoName
            );
        }
        assert!(matches!(
            lookup_caa(Some("bad..org"), LookupDns::System, Duration::ZERO).await,
            CaaResult::Error(_)
        ));
    }
}

//! Loopback DNSSEC validation and TLSA service-binding tests.

use super::*;
use hickory_resolver::proto::{
    dnssec::{
        SigningKey, TBS, TrustAnchors,
        crypto::Ed25519SigningKey,
        rdata::{DNSKEY, RRSIG, sig::SigInput},
    },
    op::{Message, MessageType, OpCode},
    rr::{RecordData, rdata::CNAME},
};
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::UdpSocket;

const LEAF: &[u8] = include_bytes!("../testdata/localhost.cert.der");

/// Constructs a fixture TLSA in wire field order.
fn association(usage: u8, selector: u8, matching: u8, value: &[u8]) -> TLSA {
    TLSA::new(
        usage.into(),
        selector.into(),
        matching.into(),
        value.to_vec(),
    )
}

/// Hash selectors cover DER `SubjectPublicKeyInfo`, not the inner public key bits.
#[test]
fn ee_matching() {
    let selected = select_leaf(LEAF).unwrap();
    let (_, cert) = parse_x509_certificate(LEAF).unwrap();
    for (selector, raw) in [(0, LEAF), (1, cert.public_key().raw)] {
        for (matching, data) in [
            (0, raw.to_vec()),
            (1, digest::digest(&digest::SHA256, raw).as_ref().to_vec()),
            (2, digest::digest(&digest::SHA512, raw).as_ref().to_vec()),
        ] {
            let record = association(3, selector, matching, &data);
            assert_eq!(match_ee(&record, &selected), Some(true));
        }
    }
    assert_eq!(
        match_ee(&association(3, 1, 1, &[1; 32]), &selected),
        Some(false)
    );
    for record in [
        association(3, 1, 1, &[1; 31]),
        association(2, 0, 0, LEAF),
        association(3, 2, 0, LEAF),
        association(3, 1, 3, LEAF),
    ] {
        assert_eq!(match_ee(&record, &selected), None);
    }
}

/// Ignore off-owner TLSA and withhold matches across insecure aliases.
#[test]
fn alias_proofs_bind_the_rrset() {
    let owner = Name::from_ascii("_443._tcp.host.example.").unwrap();
    let edge = Name::from_ascii("other.example.").unwrap();
    let mut alias = Record::from_rdata(owner.clone(), 60, RData::CNAME(CNAME(edge.clone())));
    let mut rr = Record::from_rdata(edge, 60, association(3, 0, 0, LEAF).into_rdata());
    rr.proof = Proof::Secure;
    assert!(matches!(
        rrset(&owner, std::slice::from_ref(&rr), Some(LEAF)),
        TlsaResult::Error(_)
    ));
    for proof in [Proof::Secure, Proof::Insecure, Proof::Indeterminate] {
        alias.proof = proof;
        let TlsaResult::Found {
            authenticated,
            records,
            ..
        } = rrset(&owner, &[alias.clone(), rr.clone()], Some(LEAF))
        else {
            panic!("missing TLSA")
        };
        assert_eq!(authenticated, proof.is_secure());
        assert_eq!(records[0].leaf_match, proof.is_secure().then_some(true));
    }
}

/// Sign one record set with a fresh test-only zone key and a short validity interval.
fn signed(record: Record, key: &Ed25519SigningKey, zone: &Name, key_tag: u16) -> Vec<Record> {
    let now = u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();
    let input = SigInput {
        type_covered: record.record_type(),
        algorithm: key.algorithm(),
        num_labels: record.name.num_labels(),
        original_ttl: record.ttl,
        sig_expiration: (now + 600).into(),
        sig_inception: (now - 600).into(),
        key_tag,
        signer_name: zone.clone(),
    };
    let tbs =
        TBS::from_input(&record.name, DNSClass::IN, &input, std::iter::once(&record)).unwrap();
    let sig = RRSIG::from_sig(input, key.sign(&tbs).unwrap());
    let signature = Record::from_rdata(record.name.clone(), record.ttl, sig.into_rdata());
    vec![record, signature]
}

/// Exercise the actual validating resolver against a locally signed zone, then
/// change a signed byte. AD is set in both replies and must not excuse a bad signature.
#[tokio::test]
async fn signed_zone_and_modified_data() {
    let zone = Name::from_ascii("example.org.").unwrap();
    let query = Name::from_ascii("_8443._tcp.example.org.").unwrap();
    let key = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let public = key.to_public_key().unwrap();
    let mut anchors = TrustAnchors::empty();
    anchors.insert_with_name(&public, zone.clone().into());
    let dnskey = DNSKEY::from_key(&public);
    let tag = dnskey.calculate_key_tag().unwrap();
    let keys = signed(
        Record::from_rdata(zone.clone(), 60, dnskey.into_rdata()),
        &key,
        &zone,
        tag,
    );
    let data = digest::digest(&digest::SHA256, LEAF);
    let mut records = signed(
        Record::from_rdata(
            query.clone(),
            60,
            association(3, 0, 1, data.as_ref()).into_rdata(),
        ),
        &key,
        &zone,
        tag,
    );
    for valid in [true, false] {
        if !valid {
            records[0].data = association(3, 0, 1, &[0; 32]).into_rdata();
        }
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = LookupDns::Udp(sock.local_addr().unwrap())
            .builder(Duration::from_secs(1))
            .unwrap()
            .with_trust_anchor(Arc::new(anchors.clone()))
            .build()
            .unwrap();
        let serve = async {
            let mut buf = [0; 4096];
            loop {
                let (len, peer) = sock.recv_from(&mut buf).await.unwrap();
                let request = Message::from_vec(&buf[..len]).unwrap();
                let q = request.queries[0].clone();
                let mut reply =
                    Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
                reply.metadata.authentic_data = true;
                reply.metadata.recursion_available = true;
                match q.query_type() {
                    RecordType::TLSA if q.name() == &query => reply.add_answers(records.clone()),
                    RecordType::DNSKEY if q.name() == &zone => reply.add_answers(keys.clone()),
                    _ => panic!("unexpected question {q}"),
                };
                reply.add_query(q);
                sock.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
            }
        };
        let result = tokio::select! { () = serve => unreachable!(), r = tokio::time::timeout(Duration::from_secs(3),lookup(&resolver,query.clone(),Some(LEAF))) => r.unwrap() };
        if valid {
            let TlsaResult::Found {
                authenticated: true,
                records,
                ..
            } = result
            else {
                panic!("expected validated TLSA, got {result:?}")
            };
            assert_eq!(records[0].leaf_match, Some(true));
        } else {
            assert!(matches!(result, TlsaResult::Error(_)), "{result:?}");
        }
    }
}

/// A late TLSA answer followed by a silent DNSKEY query shares the original deadline.
#[tokio::test]
async fn validation_shares_initial_deadline() {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns = LookupDns::Udp(sock.local_addr().unwrap());
    let zone = Name::from_ascii("example.org.").unwrap();
    let owner = Name::from_ascii("_8443._tcp.example.org.").unwrap();
    let key = Ed25519SigningKey::from_pkcs8(&Ed25519SigningKey::generate_pkcs8().unwrap()).unwrap();
    let tag = DNSKEY::from_key(&key.to_public_key().unwrap())
        .calculate_key_tag()
        .unwrap();
    let records = signed(
        Record::from_rdata(
            owner.clone(),
            60,
            association(3, 0, 1, &[0; 32]).into_rdata(),
        ),
        &key,
        &zone,
        tag,
    );
    let serve = async {
        let mut buf = [0; 4096];
        let ready = tokio::time::Instant::now() + Duration::from_millis(1100);
        loop {
            let (len, peer) = sock.recv_from(&mut buf).await.unwrap();
            let request = Message::from_vec(&buf[..len]).unwrap();
            let q = &request.queries[0];
            if q.query_type() == RecordType::DNSKEY {
                assert_eq!(q.name(), &zone);
                break;
            }
            assert_eq!((q.name(), q.query_type()), (&owner, RecordType::TLSA));
            let mut reply = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            reply.metadata.recursion_available = true;
            reply.add_query(q.clone()).add_answers(records.clone());
            tokio::time::sleep_until(ready).await;
            sock.send_to(&reply.to_vec().unwrap(), peer).await.unwrap();
        }
    };
    let result = tokio::time::timeout(Duration::from_millis(2800), async {
        tokio::join!(
            lookup_tlsa(
                Some("example.org"),
                8443,
                dns,
                Duration::from_secs(2),
                Some(LEAF)
            ),
            serve
        )
        .0
    })
    .await
    .expect("validation must not start a second two-second budget");
    assert_eq!(result, TlsaResult::Error("TLSA lookup timed out".into()));
}

/// Cancelling a setup that is already blocked must allow its runtime to shut down.
#[test]
fn stalled_setup_does_not_hold_runtime() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (started, ready) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let (finished, outcome) = std::sync::mpsc::channel();
    runtime.block_on(async {
        let task = tokio::spawn(resolver_setup(move || {
            started.send(()).unwrap();
            let released = wait.recv_timeout(Duration::from_secs(5)).is_ok();
            finished.send(released).unwrap();
            LookupDns::Udp("127.0.0.1:53".parse().unwrap()).build(Duration::from_secs(1))
        }));
        ready.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    });
    drop(runtime);
    release.send(()).unwrap();
    assert!(outcome.recv_timeout(Duration::from_secs(5)).unwrap());
}

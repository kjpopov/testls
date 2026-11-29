//! Bounded AIA issuer discovery on a temporary copy of the presented chain.

use std::collections::{BTreeMap, VecDeque, btree_map::Entry};

use testls_checks::{TrustStore, is_trusted, issuer_urls, signs_certificate};
use testls_probe::{Fetcher, Transport};
use testls_report::text::AiaReport;
use tokio::time::{Instant, timeout_at};

/// Bound both third-party downloads and signature checks on peer-supplied chains.
const MAX_URLS: usize = 4;
/// At most eight presented certificates participate in discovery; path validation uses them all.
const MAX_PRESENTED: usize = 8;
/// Largest single DER issuer accepted, including after transfer decoding.
const MAX_DER: usize = 128 * 1024;

/// Try the primary trust store with supplemental intermediates; never install anchors.
pub(super) async fn check(
    transport: &Transport,
    sent: &[Vec<u8>],
    store: &TrustStore,
    now: i64,
    primary: Option<bool>,
) -> AiaReport {
    let fetcher = Fetcher {
        source: transport.source,
        proxy: transport.proxy,
        allow_private: false,
        connect_timeout: transport.connect_timeout,
        read_timeout: transport.read_timeout,
        max_body: MAX_DER,
    };
    let deadline = Instant::now().checked_add(transport.read_timeout);
    discover(sent, store, now, primary, |url: String| async move {
        let deadline = deadline.ok_or("invalid AIA time budget")?;
        if Instant::now() >= deadline {
            return Err("AIA lookup timed out".into());
        }
        let response = timeout_at(deadline, fetcher.get_public_issuer(&url))
            .await
            .map_err(|_| "AIA lookup timed out".to_owned())?
            .map_err(|e| e.to_string())?;
        if response.status == 200 {
            Ok(response.body)
        } else {
            Err(format!("HTTP status {}", response.status))
        }
    })
    .await
}

/// Follow issuer links from the leaf, authenticating each edge before using it for discovery.
async fn discover<F: Future<Output = Result<Vec<u8>, String>> + Send>(
    sent: &[Vec<u8>],
    store: &TrustStore,
    now: i64,
    primary: Option<bool>,
    mut get: impl FnMut(String) -> F + Send,
) -> AiaReport {
    let mut result = AiaReport {
        attempted: 0,
        added: 0,
        trusted: primary,
        detail: match primary {
            None => "presented leaf cannot be evaluated",
            Some(true) => "presented chain already builds a trusted path",
            Some(false) => "no usable HTTP issuer location",
        }
        .into(),
    };
    if primary != Some(false) || sent.is_empty() {
        return result;
    }
    let mut candidates = sent.to_vec();
    let mut queue = VecDeque::from([0]);
    let mut visited = vec![0];
    let mut replies = BTreeMap::new();
    while let Some(i) = queue.pop_front() {
        // Process already-sent issuers too: a server can omit a higher intermediate.
        for (j, ca) in sent.iter().enumerate().take(MAX_PRESENTED).skip(1) {
            if !visited.contains(&j) && signs_certificate(ca, &candidates[i]) {
                visited.push(j);
                queue.push_back(j);
            }
        }
        let urls = match issuer_urls(&candidates[i], MAX_URLS) {
            Ok(urls) => urls,
            Err(e) => {
                result.detail = e;
                continue;
            }
        };
        for url in urls {
            // A shared URL may supply the issuer of a later child even when
            // its bytes did not sign the first certificate that advertised it.
            let reply = match replies.entry(url) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) if result.attempted < MAX_URLS => {
                    result.attempted += 1;
                    let reply = get(entry.key().clone()).await;
                    entry.insert(reply)
                }
                Entry::Vacant(_) => {
                    result.detail = "issuer URL limit reached".into();
                    continue;
                }
            };
            match &*reply {
                Err(e) => result.detail.clone_from(e),
                Ok(body) if !signs_certificate(body, &candidates[i]) => {
                    result.detail =
                        "response is not a single DER CA that signed the referring certificate"
                            .into();
                }
                Ok(body) if candidates.contains(body) => {
                    result.detail = "issuer already available".into();
                }
                Ok(body) => {
                    queue.push_back(candidates.len());
                    candidates.push(body.clone());
                    result.added += 1;
                    if is_trusted(&candidates, now, store) {
                        result.trusted = Some(true);
                        result.detail = "path builds with fetched intermediates".into();
                        return result;
                    }
                    result.detail = "issuer added; no trusted path".into();
                }
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same URL on the leaf and a cross-signed intermediate is fetched
    /// once. Its response signs only the intermediate and completes the path.
    #[tokio::test]
    async fn shared_location_is_rechecked() {
        let sent = [
            include_bytes!("../../testls-checks/src/testdata/ocsp-aia-leaf.der").to_vec(),
            include_bytes!("../../testls-checks/src/testdata/ocsp-aia-cross.der").to_vec(),
        ];
        let parent = include_bytes!("../../testls-checks/src/testdata/ocsp-aia-parent.der");
        let root = include_bytes!("../../testls-checks/src/testdata/ocsp-ca.der");
        let store = TrustStore::from_certificates([root.as_slice()]).unwrap();
        let now = crate::unix_now();
        assert!(!is_trusted(&sent, now, &store));
        let mut calls = 0;
        let result = discover(&sent, &store, now, Some(false), |url| {
            calls += 1;
            assert_eq!(url, "http://ca.example.test/ca.der");
            std::future::ready(Ok(parent.to_vec()))
        })
        .await;
        assert_eq!(
            (calls, result.attempted, result.added, result.trusted),
            (1, 1, 1, Some(true))
        );
    }

    /// Missing issuer can complete the path but never become an anchor; a wrong CA cannot help.
    #[tokio::test]
    async fn supplemental_path() {
        let sent = [include_bytes!("../../testls-checks/src/testdata/ocsp-aia-leaf.der").to_vec()];
        let ca = include_bytes!("../../testls-checks/src/testdata/ocsp-aia-issuer.der");
        let root = include_bytes!("../../testls-checks/src/testdata/ocsp-ca.der");
        let primary = TrustStore::from_certificates([root.as_slice()]).unwrap();
        let now = crate::unix_now();
        for (store, body, added, trusted) in [
            (&primary, ca.as_slice(), 1, true),
            (&primary, root.as_slice(), 0, false),
            (&TrustStore::webpki(), ca.as_slice(), 1, false),
        ] {
            let result = discover(&sent, store, now, Some(false), |url: String| async move {
                assert_eq!(url, "http://ca.example.test/ca.der");
                Ok(body.to_vec())
            })
            .await;
            assert_eq!(
                (result.attempted, result.added, result.trusted),
                (1, added, Some(trusted))
            );
            assert!(!is_trusted(&sent, now, store));
        }
    }
}

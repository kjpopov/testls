//! Issuer discovery through Authority Information Access (RFC 5280 §4.2.2.1).

use x509_parser::{
    extensions::{GeneralName, ParsedExtension},
    oid_registry::{OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS, OID_PKIX_AUTHORITY_INFO_ACCESS},
};

use crate::ocsp::certificate;

/// Extracts HTTP `caIssuers` locations, excluding OCSP and other access methods.
/// Only the first `limit` distinct, printable URLs of at most 2048 bytes are returned.
///
/// # Errors
/// Returns a description if the certificate or its AIA extension is malformed.
pub fn issuer_urls(der: &[u8], limit: usize) -> Result<Vec<String>, String> {
    let cert = certificate(der)?;
    let mut urls = Vec::new();
    for ext in cert
        .extensions()
        .iter()
        .filter(|e| e.oid == OID_PKIX_AUTHORITY_INFO_ACCESS)
    {
        let ParsedExtension::AuthorityInfoAccess(aia) = ext.parsed_extension() else {
            return Err("invalid Authority Information Access extension".into());
        };
        for desc in &aia.accessdescs {
            if urls.len() == limit {
                return Ok(urls);
            }
            if desc.access_method == OID_PKIX_ACCESS_DESCRIPTOR_CA_ISSUERS
                && let GeneralName::URI(uri) = desc.access_location
                && uri.len() <= 2048
                && uri.bytes().all(|b| b.is_ascii_graphic())
                && uri
                    .get(..7)
                    .is_some_and(|s| s.eq_ignore_ascii_case("http://"))
                && !urls.iter().any(|u| u == uri)
            {
                urls.push(uri.to_owned());
            }
        }
    }
    Ok(urls)
}

/// Whether exactly one DER CA certificate names and signs the referring child.
/// This establishes an issuer relationship, not trust in the fetched CA.
#[must_use]
pub fn signs_certificate(issuer: &[u8], child: &[u8]) -> bool {
    let (Ok(ca), Ok(child)) = (certificate(issuer), certificate(child)) else {
        return false;
    };
    ca.is_ca()
        && child.issuer().as_raw() == ca.subject().as_raw()
        && child.verify_signature(Some(ca.public_key())).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An AIA containing both OCSP and caIssuers yields only the latter; a
    /// certificate with trailing data is not a single DER issuer.
    #[test]
    fn ca_issuer_only() {
        let leaf = include_bytes!("testdata/ocsp-urls.der");
        let ca = include_bytes!("testdata/ocsp-ca.der");
        assert_eq!(
            issuer_urls(leaf, 4).unwrap(),
            ["http://ca.example.test/ca.der"]
        );
        assert!(signs_certificate(ca, leaf));
        assert!(!signs_certificate(&[ca.as_slice(), &[0]].concat(), leaf));
    }
}

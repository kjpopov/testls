//! The rustls crypto provider shared by every rustls-based probe.

use rustls::crypto::CryptoProvider;

/// Returns rustls' AWS-LC-backed crypto provider.
///
/// It offers the X25519MLKEM768 hybrid post-quantum key exchange first, as
/// rustls' default provider does (decision #116 in `docs/PLAN.md`).
#[must_use]
pub fn crypto_provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

#[cfg(test)]
mod tests {
    use super::crypto_provider;
    use rustls::NamedGroup;

    /// The provider offers cipher suites and leads with the hybrid
    /// post-quantum group.
    #[test]
    fn provider_prefers_post_quantum() {
        let provider = crypto_provider();
        assert_ne!(provider.cipher_suites.len(), 0);
        assert_eq!(
            provider.kx_groups.first().map(|group| group.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
    }
}

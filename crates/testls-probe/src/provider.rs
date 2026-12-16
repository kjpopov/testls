//! The rustls crypto provider shared by every rustls-based probe.

use rustls::crypto::CryptoProvider;

/// Returns rustls' ring-backed crypto provider.
///
/// rustls 0.23.48 deprecated `ring::default_provider` because ring has no
/// post-quantum key exchange. testls keeps ring on purpose (decision #14 in
/// `docs/PLAN.md`: no C toolchain for static musl and Windows builds), so the
/// deprecation is silenced here, in one place, instead of at every caller.
#[must_use]
pub fn ring_provider() -> CryptoProvider {
    // Deprecated only for the missing post-quantum groups; see above.
    #[allow(deprecated)]
    rustls::crypto::ring::default_provider()
}

#[cfg(test)]
mod tests {
    use super::ring_provider;

    /// The provider offers cipher suites and key exchange groups.
    #[test]
    fn provider_is_usable() {
        let provider = ring_provider();
        assert_ne!(provider.cipher_suites.len(), 0);
        assert_ne!(provider.kx_groups.len(), 0);
    }
}

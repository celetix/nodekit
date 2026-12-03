//! Shared CA/Nodekit binding policy, independent of HTTP or another transport.
//! Evidence binds a verifier's nonce to this process's key; it does not
//! authorize a role, approve an image, or issue a certificate.

use ::attestation::{Attester as _, Evidence, ReportData, tdx::Attester};
use rcgen::{KeyPair, PublicKeyData};
use sha2::{Digest, Sha256};

/// Attests a validated nonce and the application's own process key.
/// Supply the same key used by the transport, never a key supplied by a peer.
/// The verifier owns challenge freshness and measurement/TCB approval.
/// Callers own deadlines; cancelling a wait cannot stop the underlying TSM I/O
/// or release its worker permit early.
///
/// # Errors
/// Returns evidence generation errors, including busy capacity, provider or
/// binding failures. Transport adapters decide how to present these failures.
pub async fn attest(
    nonce: &[u8; 32],
    key: &KeyPair,
    attester: &Attester,
) -> Result<Evidence, Box<dyn std::error::Error + Send + Sync>> {
    attester
        .attest(report_data(nonce, &key.subject_public_key_info()))
        .await
}

/// Expected binding for a fresh challenge and the actual TLS peer's SPKI DER.
/// The caller must obtain SPKI from its established connection, never a response
/// field. Computing this value does not authenticate a quote or approve a peer.
#[must_use]
pub fn report_data(nonce: &[u8; 32], spki: &[u8]) -> [u8; 64] {
    // This shared protocol domain is not CA role authorization.
    ReportData::new("nodekit/key-attestation/v1")
        .with(nonce)
        .with(&Sha256::digest(spki))
        .build()
}

#[cfg(test)]
mod tests {
    use rcgen::PKCS_ECDSA_P256_SHA256;
    use sha2::Sha512;

    use super::*;

    #[test]
    fn binding_preserves_the_protocol_and_uses_nonce_and_own_key() {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let nonce = [7; 32];
        let public_key_hash = Sha256::digest(key.subject_public_key_info());
        let mut expected = Sha512::new();
        for field in [
            b"nodekit/key-attestation/v1".as_slice(),
            nonce.as_slice(),
            public_key_hash.as_ref(),
        ] {
            expected.update((field.len() as u64).to_be_bytes());
            expected.update(field);
        }
        let actual = report_data(&nonce, &key.subject_public_key_info());
        let expected: [u8; 64] = expected.finalize().into();
        assert_eq!(actual, expected);
        assert_eq!(actual, report_data(&nonce, &key.subject_public_key_info()));
        assert_ne!(
            actual,
            report_data(&[8; 32], &key.subject_public_key_info())
        );
        let other = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        assert_ne!(
            actual,
            report_data(&nonce, &other.subject_public_key_info())
        );
    }

    #[test]
    fn application_api_borrows_inputs_and_returns_send_evidence_without_http() {
        fn require_send(_: impl Send) {}

        // Type-check the application API without polling it or requiring a TSM
        // slot. Real issuance/binding attempts remain covered by process tests.
        async fn usage(
            key: &KeyPair,
            attester: &Attester,
        ) -> Result<Evidence, Box<dyn std::error::Error + Send + Sync>> {
            attest(&[0; 32], key, attester).await
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let future = async {
            let attester = Attester::open()?;
            usage(&key, &attester).await
        };
        require_send(future);
    }
}

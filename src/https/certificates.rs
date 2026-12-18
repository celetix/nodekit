//! TLS presentation state. Stored issuers are independent public namespaces,
//! not trusted callers. No install operation grants request/management access.
use super::Error;
use crate::certificate::{self, Certificate};
use rcgen::PublicKeyData as _;
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, RwLock},
};
use time::OffsetDateTime;
use tokio::time::Instant;

const CAPACITY: usize = 32;

pub struct Certificates {
    bootstrap: RwLock<Arc<Certificate>>,
    spki: Vec<u8>,
    public_raw: Vec<u8>,
    signing: Arc<dyn rustls::sign::SigningKey>,
    issued: RwLock<BTreeMap<String, Arc<Certificate>>>,
    admission: Mutex<(Instant, u32)>,
}

impl Certificates {
    /// # Errors
    /// Rejects mismatched keys or an invalid Rustls signing key.
    pub fn new(key: &rcgen::KeyPair, bootstrap: Certificate) -> Result<Self, Error> {
        if bootstrap.spki() != key.subject_public_key_info() {
            return Err("TLS key differs from bootstrap certificate".into());
        }
        Ok(Self {
            spki: bootstrap.spki().to_vec(),
            public_raw: key.public_key_raw().to_vec(),
            bootstrap: RwLock::new(Arc::new(bootstrap)),
            signing: rustls::crypto::ring::sign::any_supported_type(
                &PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )?,
            issued: RwLock::new(BTreeMap::new()),
            admission: Mutex::new((Instant::now(), 0)),
        })
    }

    /// Snapshot of the current self-signed certificate, never an authorization.
    /// # Errors
    /// Rejects poisoned state.
    pub fn bootstrap(&self) -> Result<Arc<Certificate>, Error> {
        let current = self
            .bootstrap
            .read()
            .map_err(|_| "bootstrap state unavailable")?;
        Ok(Arc::clone(&current))
    }

    /// Renew the self-signed certificate with the SAME process key before its
    /// deadline. Called by the accept loop timer, never inside the TLS resolver.
    /// # Errors
    /// Rejects poisoned state, entropy or signing failures.
    pub fn renew_bootstrap(&self) -> Result<(), Error> {
        let mut current = self
            .bootstrap
            .write()
            .map_err(|_| "bootstrap state unavailable")?;
        if current.not_after() - OffsetDateTime::now_utc().unix_timestamp()
            > certificate::RENEW_SECONDS
        {
            return Ok(());
        }
        let key = TlsSigning {
            signing: &self.signing,
            public: &self.public_raw,
        };
        *current = Arc::new(Certificate::create_self_signed(&key, current.is_ca())?);
        Ok(())
    }

    /// Snapshot the existing TLS signer and client certificate without exporting
    /// another private key. The caller renews its process identity before use.
    /// # Errors
    /// Rejects expired/wrong client profiles and poisoned state.
    pub fn client_identity(&self) -> Result<(Arc<Certificate>, Arc<CertifiedKey>), Error> {
        let certificate = self.bootstrap()?;
        Certificate::verify_client(
            certificate.der(),
            OffsetDateTime::now_utc().unix_timestamp(),
        )?;
        let key = Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(certificate.der().to_vec())],
            Arc::clone(&self.signing),
        ));
        Ok((certificate, key))
    }

    /// At most eight installation attempts per second across all connections.
    /// Public issuer slots are bounded availability, never management authority.
    #[must_use]
    pub fn admit(&self) -> bool {
        let Ok(mut state) = self.admission.lock() else {
            return false;
        };
        if state.0.elapsed().as_secs() >= 1 {
            *state = (Instant::now(), 0);
        }
        if state.1 >= 8 {
            return false;
        }
        state.1 += 1;
        true
    }

    /// Validate outside the lock, then atomically recheck expiry, rollback and
    /// capacity under the lock. A sender can replace only its own key namespace.
    /// # Errors
    /// Rejects bad certificates, rollback, full capacity or poisoned state.
    pub fn install(&self, issuer: &Certificate, der: &[u8]) -> Result<(), Error> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let certificate = Certificate::verify_issued(der, issuer, &self.spki, now)?;
        let mut stored = self
            .issued
            .write()
            .map_err(|_| "certificate store unavailable")?;
        let now = OffsetDateTime::now_utc().unix_timestamp();
        if certificate.not_after() <= now || certificate.not_before() > now {
            return Err("certificate expired before installation".into());
        }
        stored.retain(|_, item| item.not_after() > now);
        if let Some(current) = stored.get(certificate.name()) {
            if current.der() == certificate.der() {
                return Ok(());
            }
            if certificate.not_before() < current.not_before()
                || certificate.not_after() <= current.not_after()
            {
                return Err("certificate rollback rejected".into());
            }
        } else if stored.len() >= CAPACITY {
            return Err("certificate store is full".into());
        }
        stored.insert(certificate.name().to_owned(), Arc::new(certificate));
        Ok(())
    }

    fn select(&self, name: &str) -> Option<Arc<Certificate>> {
        let selected = if name == certificate::BOOTSTRAP_NAME {
            self.bootstrap().ok()?
        } else if matches!(super::routing::ca_hint(name), Ok(Some(_))) {
            let bootstrap = self.bootstrap().ok()?;
            // Only CA servers accept advisory routing aliases, including a hint
            // for a DIFFERENT CA. Node issued-SNI selection remains exact.
            if !bootstrap.is_ca() {
                return None;
            }
            bootstrap
        } else {
            Arc::clone(self.issued.read().ok()?.get(name)?)
        };
        let now = OffsetDateTime::now_utc().unix_timestamp();
        (selected.not_before() <= now && selected.not_after() > now).then_some(selected)
    }
}

// Adapt the transport's existing signer without exporting or copying a key.
// This signs a public self-certificate only; leaf issuance remains CA policy.
struct TlsSigning<'a> {
    signing: &'a Arc<dyn rustls::sign::SigningKey>,
    public: &'a [u8],
}

impl rcgen::PublicKeyData for TlsSigning<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.public
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for TlsSigning<'_> {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.signing
            .choose_scheme(&[rustls::SignatureScheme::ECDSA_NISTP256_SHA256])
            .ok_or(rcgen::Error::RemoteKeyError)?
            .sign(message)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

// One resolver per handshake captures the EXACT selected certificate, so a
// concurrent replacement cannot extend that connection's original expiry.
pub(super) struct Selection {
    store: Arc<Certificates>,
    chosen: Mutex<Option<Arc<Certificate>>>,
}

impl Selection {
    pub(super) fn new(store: Arc<Certificates>) -> Self {
        Self {
            store,
            chosen: Mutex::new(None),
        }
    }

    pub(super) fn selected(&self) -> Option<Arc<Certificate>> {
        self.chosen.lock().ok()?.clone()
    }
}

impl std::fmt::Debug for Selection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CertificateSelection")
    }
}

impl rustls::server::ResolvesServerCert for Selection {
    fn resolve(&self, hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let certificate = self.store.select(hello.server_name()?)?;
        self.store
            .signing
            .choose_scheme(hello.signature_schemes())?;
        *self.chosen.lock().ok()? = Some(Arc::clone(&certificate));
        Some(Arc::new(CertifiedKey::new(
            vec![CertificateDer::from(certificate.der().to_vec())],
            Arc::clone(&self.store.signing),
        )))
    }
}

/// Immutable identity from a completed, client-authenticated TLS handshake.
/// Possession of this key grants only its issuer namespace, not global trust.
pub struct TlsContext {
    bootstrap: bool,
    client: Option<Certificate>,
    selected: Option<Arc<Certificate>>,
}

impl TlsContext {
    pub(super) fn new(client: Option<Certificate>, bootstrap: bool) -> Self {
        Self {
            bootstrap,
            client,
            selected: None,
        }
    }

    pub(super) fn with_selected(mut self, selected: Option<Arc<Certificate>>) -> Self {
        self.selected = selected;
        self
    }

    pub(crate) fn client_at(&self, now: i64) -> Option<&Certificate> {
        self.client
            .as_ref()
            .filter(|cert| cert.not_before() <= now && now < cert.not_after())
    }

    // The selected server leaf, not the identity or authority of the caller.
    // Never treat a bootstrap or superseded leaf as an issued channel.
    #[must_use]
    pub fn current_issued(&self, store: &Certificates) -> Option<&Certificate> {
        let leaf = self.selected.as_deref()?;
        (!self.bootstrap && !leaf.is_ca() && leaf.der() == store.select(leaf.name())?.der())
            .then_some(leaf)
    }

    /// Namespace of the current issued leaf, usable for installation only by its issuing mTLS peer.
    pub(crate) fn binding_issuer(&self, store: &Certificates, now: i64) -> Option<(&str, i64)> {
        let client = self.client_at(now)?;
        let leaf = self.current_issued(store)?;
        if !client.is_ca() || leaf.name() != certificate::issuer_sni(client.spki()) {
            return None;
        }
        Some((leaf.name(), leaf.not_after().min(client.not_after())))
    }

    /// Install only in the namespace of the authenticated TLS client's key.
    /// A same-key renewed issuer may differ from the handshake's exact DER.
    /// # Errors
    /// Rejects missing/expired clients, foreign issuers and invalid certificates.
    pub fn install(&self, store: &Certificates, issuer: &[u8], leaf: &[u8]) -> Result<(), Error> {
        if !self.bootstrap {
            return Err("installation requires bootstrap connection".into());
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let client = self.client.as_ref().ok_or("client certificate required")?;
        if client.not_before() > now || client.not_after() <= now {
            return Err("client certificate expired".into());
        }
        let issuer = Certificate::verify_self_signed(issuer, true, now)?;
        if issuer.spki() != client.spki() {
            return Err("issuer differs from authenticated client key".into());
        }
        store.install(&issuer, leaf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_alias_is_advisory_but_never_a_node_issued_certificate_fallback() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let route = super::super::routing::ca_name(Some(&"a".repeat(64))).unwrap();
        for ca in [true, false] {
            let certificate = Certificate::create_self_signed(&key, ca).unwrap();
            let store = Certificates::new(&key, certificate).unwrap();
            assert_eq!(store.select(&route).is_some(), ca);
            assert!(store.select(certificate::BOOTSTRAP_NAME).is_some());
            assert!(store.select("unknown.nodekit").is_none());
            assert!(store.select(&route.to_uppercase()).is_none());
            assert!(store.select(&format!("{route}.extra")).is_none());
        }
    }

    #[test]
    fn bootstrap_renews_with_same_key_and_role_without_changing_issued_slots() {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa,
            KeyUsagePurpose,
        };
        for ca in [false, true] {
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
            let mut params = CertificateParams::new(vec!["nodekit".into()]).unwrap();
            params.distinguished_name = DistinguishedName::new();
            if ca {
                params
                    .distinguished_name
                    .push(rcgen::DnType::OrganizationName, "nodekit");
            }
            params.is_ca = if ca {
                IsCa::Ca(BasicConstraints::Constrained(0))
            } else {
                IsCa::ExplicitNoCa
            };
            params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
            if ca {
                params.key_usages.push(KeyUsagePurpose::KeyCertSign);
            }
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
            if ca {
                params
                    .extended_key_usages
                    .push(ExtendedKeyUsagePurpose::ClientAuth);
            }
            params.not_before = OffsetDateTime::now_utc() - time::Duration::seconds(30);
            params.not_after = OffsetDateTime::now_utc() + time::Duration::seconds(60);
            let old = Certificate::verify_self_signed(
                params.self_signed(&key).unwrap().der(),
                ca,
                OffsetDateTime::now_utc().unix_timestamp(),
            )
            .unwrap();
            let store = Certificates::new(&key, old.clone()).unwrap();
            store.renew_bootstrap().unwrap();
            let renewed = store.bootstrap().unwrap();
            assert_eq!(renewed.spki(), old.spki());
            assert_eq!(renewed.is_ca(), ca);
            assert_ne!(renewed.der(), old.der());
            assert!(renewed.not_after() > old.not_after());
            let before = renewed.der().to_vec();
            store.renew_bootstrap().unwrap();
            assert_eq!(store.bootstrap().unwrap().der(), before);
        }
    }

    #[test]
    fn installation_requires_live_client_key_and_bootstrap_context() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let issuer = Certificate::create_self_signed(&key, true).unwrap();
        let node = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let store = Certificates::new(
            &node,
            Certificate::create_self_signed(&node, false).unwrap(),
        )
        .unwrap();
        let leaf = issuer
            .issue(
                &key,
                &node.subject_public_key_info(),
                OffsetDateTime::now_utc().unix_timestamp() + 3600,
            )
            .unwrap();
        let foreign = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let other = Certificate::create_self_signed(&foreign, true).unwrap();
        for context in [
            TlsContext::new(None, true),
            TlsContext::new(Some(other), true),
            TlsContext::new(Some(issuer.clone()), false),
        ] {
            assert!(context.install(&store, issuer.der(), leaf.der()).is_err());
        }
        assert!(store.select(leaf.name()).is_none());
        let context = TlsContext::new(Some(issuer.clone()), true);
        context.install(&store, issuer.der(), leaf.der()).unwrap();
        context.install(&store, issuer.der(), leaf.der()).unwrap();
    }
}

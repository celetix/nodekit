//! Certificate primitives shared by the CA and node. No assignment policy,
//! HTTP, trust discovery, persistence or task management lives here.
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, PublicKeyData, SerialNumber, SigningKey, SubjectPublicKeyInfo,
};
use rustls::{
    client::danger::ServerCertVerifier as _,
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use time::OffsetDateTime;
use x509_parser::{
    extensions::GeneralName,
    prelude::{FromDer, parse_x509_certificate},
};

use crate::https::Error;

pub const BOOTSTRAP_NAME: &str = "nodekit";
pub const DER_LIMIT: usize = 4096;
pub const LEAF_SECONDS: i64 = 24 * 60 * 60;
pub const RENEW_SECONDS: i64 = 600;

/// Parsed and profile-checked certificate, NOT a trusted identity or permission.
/// Only an independently chosen issuer or fresh attestation can supply trust.
#[derive(Clone, Debug)]
pub struct Certificate {
    der: Vec<u8>,
    spki: Vec<u8>,
    name: String,
    ca: bool,
    not_before: i64,
    not_after: i64,
}

impl Certificate {
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    #[must_use]
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    #[must_use]
    pub const fn not_before(&self) -> i64 {
        self.not_before
    }

    #[must_use]
    pub const fn not_after(&self) -> i64 {
        self.not_after
    }

    #[must_use]
    pub const fn is_ca(&self) -> bool {
        self.ca
    }

    /// Create one process certificate. The CA deliberately uses the same key
    /// and self-signed CA:true certificate for its TLS endpoint and issuance.
    /// # Errors
    /// Rejects entropy, signing and profile errors.
    pub fn create_self_signed(key: &impl SigningKey, ca: bool) -> Result<Self, Error> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let mut params = parameters(BOOTSTRAP_NAME, now, now + 86400)?;
        // RFC 5280 requires a nonempty issuer DN. SAN still supplies the TLS
        // name; no CN or shared trust hierarchy is introduced.
        params
            .distinguished_name
            .push(DnType::OrganizationName, "nodekit");
        if ca {
            params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
            params.key_usages.push(KeyUsagePurpose::KeyCertSign);
            params
                .extended_key_usages
                .push(ExtendedKeyUsagePurpose::ClientAuth);
        }
        let cert = params.self_signed(key)?;
        Self::verify_self_signed(cert.der(), ca, now)
    }

    /// Check exact bounded self-signed P256 profile and possession certificate.
    /// Unlike `WebPKI`'s end-entity path this explicitly permits CA:true when the
    /// caller selects that role. It does NOT approve the CA or install a root.
    /// # Errors
    /// Rejects signature, constraints, name, algorithm and time violations.
    pub fn verify_self_signed(der: &[u8], ca: bool, now: i64) -> Result<Self, Error> {
        let cert = Self::parse(der, BOOTSTRAP_NAME, ca, ca, now)?;
        let (_, parsed) = parse_x509_certificate(der)?;
        if parsed.subject() != parsed.issuer() || parsed.verify_signature(None).is_err() {
            return Err("invalid self-signed certificate".into());
        }
        Ok(cert)
    }

    /// Check a bounded self-signed client certificate, not an approved caller.
    /// CA clients use the dual ServerAuth/ClientAuth issuer profile; ordinary
    /// clients use a non-CA, ClientAuth-only profile. No root/identity allowlist.
    /// TLS `CertificateVerify` must independently prove possession of this key.
    /// # Errors
    /// Rejects malformed profiles, self-signatures, algorithms and lifetimes.
    pub fn verify_client(der: &[u8], now: i64) -> Result<Self, Error> {
        if der.is_empty() || der.len() > DER_LIMIT {
            return Err("certificate exceeds limit".into());
        }
        let (_, parsed) = parse_x509_certificate(der)?;
        let cert = Self::parse(der, BOOTSTRAP_NAME, parsed.is_ca(), true, now)?;
        if parsed.subject().iter_rdn().next().is_none()
            || parsed.subject() != parsed.issuer()
            || parsed.verify_signature(None).is_err()
        {
            return Err("invalid self-signed client certificate".into());
        }
        Ok(cert)
    }

    /// Sign the verified peer's PUBLIC key with the issuer's PRIVATE key.
    /// The caller owns assignment, attestation and issuance authorization.
    /// # Errors
    /// Rejects wrong issuer key/profile, peer key, expiry or signing failure.
    pub fn issue(
        &self,
        key: &KeyPair,
        peer_spki: &[u8],
        evidence_expires: i64,
    ) -> Result<Self, Error> {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        Self::verify_self_signed(&self.der, true, now)?;
        if self.spki != key.subject_public_key_info() {
            return Err("issuer private key differs from certificate".into());
        }
        check_spki(peer_spki)?;
        let expiry = (now + LEAF_SECONDS)
            .min(self.not_after)
            .min(evidence_expires);
        if expiry <= now + RENEW_SECONDS {
            return Err("insufficient issuer or evidence lifetime".into());
        }
        let name = issuer_sni(&self.spki);
        let mut params = parameters(&name, now, expiry)?;
        params.use_authority_key_identifier_extension = true;
        let issuer = rcgen::Issuer::from_ca_cert_der(&CertificateDer::from(self.der.clone()), key)?;
        let leaf = params.signed_by(&SubjectPublicKeyInfo::from_der(peer_spki)?, &issuer)?;
        Self::verify_issued(leaf.der(), self, peer_spki, now)
    }

    /// Validate a leaf against an explicitly selected issuer and node key.
    /// On the node, a received issuer is a namespaced storage owner only, NOT
    /// an administrator/trust anchor for requests. On the CA it is its own key.
    /// # Errors
    /// Rejects foreign keys, wrong SAN/usage, invalid chains and excessive TTL.
    pub fn verify_issued(
        der: &[u8],
        issuer: &Self,
        peer_spki: &[u8],
        now: i64,
    ) -> Result<Self, Error> {
        Self::verify_self_signed(issuer.der(), true, now)?;
        let name = issuer_sni(issuer.spki());
        let leaf = Self::parse(der, &name, false, false, now)?;
        if leaf.spki != peer_spki
            || leaf.not_after > issuer.not_after
            || leaf.not_before < issuer.not_before
            || leaf.not_after - leaf.not_before > LEAF_SECONDS + 30
        {
            return Err("issued certificate key or lifetime differs".into());
        }
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(issuer.der.clone()))?;
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()?;
        verifier.verify_server_cert(
            &CertificateDer::from(der),
            &[],
            &ServerName::try_from(name)?,
            &[],
            UnixTime::since_unix_epoch(Duration::from_secs(u64::try_from(now)?)),
        )?;
        Ok(leaf)
    }

    fn parse(der: &[u8], name: &str, ca: bool, client: bool, now: i64) -> Result<Self, Error> {
        if der.is_empty() || der.len() > DER_LIMIT {
            return Err("certificate exceeds limit".into());
        }
        let (remaining, cert) = parse_x509_certificate(der)?;
        if !remaining.is_empty()
            || cert.signature_value.unused_bits != 0
            || cert.raw_serial().is_empty()
            || cert.raw_serial().len() > 20
            || cert.raw_serial()[0] & 0x80 != 0
            || cert.raw_serial().iter().all(|byte| *byte == 0)
            || cert.signature_algorithm.algorithm.to_id_string() != "1.2.840.10045.4.3.2"
            || cert.signature_algorithm.parameters.is_some()
            || cert.signature_algorithm != cert.tbs_certificate.signature
        {
            return Err("invalid certificate framing or signature algorithm".into());
        }
        check_spki(cert.public_key().raw)?;
        // Reject duplicates and all extensions outside our deliberately small
        // profile; no unhandled critical policy is silently ignored.
        let mut seen = std::collections::BTreeSet::new();
        for extension in cert.extensions() {
            let oid = extension.oid.to_id_string();
            if matches!(
                extension.parsed_extension(),
                x509_parser::extensions::ParsedExtension::ParseError { .. }
            ) || !seen.insert(oid.clone())
                || !matches!(
                    oid.as_str(),
                    "2.5.29.14"
                        | "2.5.29.15"
                        | "2.5.29.17"
                        | "2.5.29.19"
                        | "2.5.29.35"
                        | "2.5.29.37"
                )
            {
                return Err("unsupported or duplicate certificate extension".into());
            }
        }
        let constraints = cert.basic_constraints()?;
        if ca {
            if cert.subject().iter_rdn().next().is_none()
                || !constraints.is_some_and(|v| {
                    v.critical && v.value.ca && v.value.path_len_constraint == Some(0)
                })
            {
                return Err("invalid issuer constraints".into());
            }
        } else if constraints.is_some_and(|v| v.value.ca || v.value.path_len_constraint.is_some()) {
            return Err("unexpected CA constraints".into());
        }
        let usage = cert.key_usage()?.ok_or("missing key usage")?;
        let expected = if ca { 1 | (1 << 5) } else { 1 };
        if usage.value.flags != expected {
            return Err("invalid certificate key usage".into());
        }
        let eku = cert
            .extended_key_usage()?
            .ok_or("missing extended key usage")?;
        if eku.value.server_auth != (ca || !client)
            || eku.value.any
            || eku.value.client_auth != client
            || eku.value.code_signing
            || eku.value.email_protection
            || eku.value.time_stamping
            || eku.value.ocsp_signing
            || !eku.value.other.is_empty()
        {
            return Err("invalid certificate extended key usage".into());
        }
        let san = cert.subject_alternative_name()?.ok_or("missing SAN")?;
        if san.value.general_names != vec![GeneralName::DNSName(name)] {
            return Err("certificate name differs".into());
        }
        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();
        if not_before > now
            || now >= not_after
            || not_after <= not_before
            || not_after - not_before > 86430
        {
            return Err("invalid certificate validity".into());
        }
        Ok(Self {
            der: der.to_vec(),
            spki: cert.public_key().raw.to_vec(),
            name: name.into(),
            ca,
            not_before,
            not_after,
        })
    }
}

fn parameters(name: &str, now: i64, expiry: i64) -> Result<CertificateParams, Error> {
    let mut params = CertificateParams::new(vec![name.to_owned()])?;
    params.distinguished_name = DistinguishedName::new();
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.not_before = OffsetDateTime::from_unix_timestamp(now - 30)?;
    params.not_after = OffsetDateTime::from_unix_timestamp(expiry)?;
    params.serial_number = Some(SerialNumber::from_slice(&entropy::<19>()?));
    Ok(params)
}

fn check_spki(spki: &[u8]) -> Result<(), Error> {
    let (rest, key) = x509_parser::x509::SubjectPublicKeyInfo::from_der(spki)?;
    if !rest.is_empty()
        || key.algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1"
        || key
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.as_oid().ok())
            .is_none_or(|oid| oid.to_id_string() != "1.2.840.10045.3.1.7")
        || key.subject_public_key.unused_bits != 0
        || key.subject_public_key.data.len() != 65
        || key.subject_public_key.data[0] != 4
    {
        return Err("expected P256 public key".into());
    }
    Ok(())
}

/// SHA-256 encoded as two DNS-safe hex labels (a single 64-byte label is invalid).
/// No DNS lookup is performed. This selector is never client authentication.
#[must_use]
pub fn issuer_sni(spki: &[u8]) -> String {
    let digest = format!("{:x}", Sha256::digest(spki));
    format!("{}.{}.nodekit", &digest[..32], &digest[32..])
}

/// # Errors
/// Returns an error rather than substituting predictable entropy.
pub fn entropy<const N: usize>() -> Result<[u8; N], Error> {
    let mut bytes = [0; N];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| "certificate entropy unavailable")?;
    Ok(bytes)
}

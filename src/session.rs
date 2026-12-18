//! Application sessions initialized on a CA TLS connection. The metadata is
//! public; neither exporter material nor the derived root is a wire value.
use crate::{certificate, https::Error, verification::EvidenceBody, wire};
use hyper::{
    HeaderMap, StatusCode,
    header::{self, HeaderValue},
};
use ring::hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

pub const LIFETIME_SECONDS: i64 = 3600;
const LABEL: &[u8] = b"EXPORTER-nodekit-ca-session-v1";
const PURPOSE: &[u8] = b"nodekit/session-root/v1";

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Metadata {
    #[serde(
        serialize_with = "wire::serialize",
        deserialize_with = "wire::deserialize_array"
    )]
    pub id: [u8; 32],
    pub expires_at: i64,
}

impl Metadata {
    /// # Errors
    /// Fails closed on entropy or clock failure.
    pub fn fresh(now: i64) -> Result<Self, Error> {
        Ok(Self {
            id: certificate::entropy::<32>()?,
            expires_at: now
                .checked_add(LIFETIME_SECONDS)
                .ok_or("invalid session clock")?,
        })
    }

    #[must_use]
    pub fn live(&self, now: i64) -> bool {
        matches!(self.expires_at.checked_sub(now), Some(1..=LIFETIME_SECONDS))
    }
}

// No Debug, Serialize or Clone for key-bearing objects. An owned root does
// not retain the TLS connection or expose the exporter to application callers.
pub struct SessionRoot(Zeroizing<[u8; 32]>);

pub mod input;
pub mod output;

impl SessionRoot {
    /// Derive a stable data key without exporting the root or binding it to one Node.
    /// # Errors
    /// Fails if HKDF cannot fill the fixed output.
    pub fn data_key(&self, id: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let prk =
            hkdf::Salt::new(hkdf::HKDF_SHA256, b"nodekit/session-data/v1").extract(&self.0[..]);
        let mut key = Zeroizing::new([0; 32]);
        prk.expand(&[id], hkdf::HKDF_SHA256)
            .and_then(|okm| okm.fill(&mut key[..]))
            .map_err(|_| "session data derivation failed")?;
        Ok(key)
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Owned independently of the transport. Never serialize or log this state.
pub struct Session {
    metadata: Metadata,
    root: SessionRoot,
    deadline: tokio::time::Instant,
}

impl Session {
    /// # Errors
    /// Rejects expired metadata or lifetime outside this profile's bound.
    pub fn new(metadata: Metadata, root: SessionRoot, now: i64) -> Result<Self, Error> {
        if !metadata.live(now) {
            return Err("invalid session lifetime".into());
        }
        let remaining = (metadata.expires_at - now).unsigned_abs();
        Ok(Self {
            metadata,
            root,
            deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(remaining),
        })
    }

    #[must_use]
    pub fn deadline(&self) -> tokio::time::Instant {
        self.deadline
    }

    #[must_use]
    pub fn metadata(&self) -> &Metadata {
        &self.metadata
    }

    #[must_use]
    pub fn root_at(&self, now: i64) -> Option<&SessionRoot> {
        (self.metadata.live(now) && tokio::time::Instant::now() < self.deadline)
            .then_some(&self.root)
    }
}

pub(crate) struct SessionExporter(Zeroizing<[u8; 32]>);

impl SessionExporter {
    pub(crate) fn capture(
        export: impl FnOnce(&mut [u8], &[u8], Option<&[u8]>) -> Result<(), rustls::Error>,
        ca_spki: &[u8],
    ) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0; 32]);
        let context = ring::digest::digest(&ring::digest::SHA256, ca_spki);
        export(&mut bytes[..], LABEL, Some(context.as_ref()))?;
        Ok(Self(bytes))
    }

    /// Derive only after independently accepting the peer evidence (client),
    /// or after issuing evidence on this connection (CA).
    /// # Errors
    /// Returns an error if HKDF cannot produce the fixed-size output.
    pub fn derive(&self, meta: &Metadata) -> Result<SessionRoot, Error> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, PURPOSE).extract(&self.0[..]);
        let expires = meta.expires_at.to_be_bytes();
        let info = [&meta.id[..], &expires[..]];
        let mut root = Zeroizing::new([0; 32]);
        prk.expand(&info, hkdf::HKDF_SHA256)
            .and_then(|output| output.fill(&mut root[..]))
            .map_err(|_| "session key derivation failed")?;
        Ok(SessionRoot(root))
    }
}

// RFC 6750 b64token (syntax only, not the issuer's credential policy).
fn valid_token(key: &[u8]) -> bool {
    let end = key.iter().position(|&c| c == b'=').unwrap_or(key.len());
    (1..=1024).contains(&key.len())
        && end > 0
        && key[..end]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"-._~+/".contains(c))
        && key[end..].iter().all(|&c| c == b'=')
}

/// Builds a sensitive header for a CA attestation POST, not for Node traffic.
#[must_use]
pub fn bearer_header(key: &str) -> Option<HeaderValue> {
    if !valid_token(key.as_bytes()) {
        return None;
    }
    let mut value = HeaderValue::from_maybe_shared(format!("Bearer {key}")).ok()?;
    value.set_sensitive(true);
    Some(value)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyFingerprint([u8; 32]);

impl KeyFingerprint {
    pub(crate) fn from_headers(headers: &HeaderMap) -> Option<Self> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let value = values.next()?.to_str().ok()?;
        let (scheme, token) = value.split_once(' ')?;
        let token = token.trim_start_matches(' ').as_bytes();
        if values.next().is_some() || !scheme.eq_ignore_ascii_case("Bearer") || !valid_token(token)
        {
            return None;
        }
        Some(Self(
            Sha256::new()
                .chain_update(b"celetix/api-key-binding/v1\0")
                .chain_update(token)
                .finalize()
                .into(),
        ))
    }
}

const CAPACITY: usize = 1024;

/// Owned by the CA process, not a connection. No persistence or implicit revoke.
#[derive(Default)]
pub struct CaSessions(Mutex<BTreeMap<[u8; 32], (Session, KeyFingerprint)>>);

impl CaSessions {
    /// Only for an already authenticated orchestrator. Fingerprints are not credentials.
    /// # Errors
    /// Refuses unknown, mismatched or expired sessions, including monotonic expiry.
    pub(crate) fn binding(
        &self,
        request: &crate::binding::Assign,
    ) -> Result<crate::binding::Lease, StatusCode> {
        let entries = self
            .0
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // A caller already passed service authorization. Do not reveal ownership,
        // expiry, or whether the expiry timer has removed this entry yet.
        let (session, root) = entries
            .get(&request.session_id)
            .filter(|(_, fp)| fp.0 == request.api_key_fingerprint)
            .and_then(|(session, _)| session.root_at(now).map(|root| (session, root)))
            .ok_or(StatusCode::UNPROCESSABLE_ENTITY)?;
        let key = root
            .data_key(&request.session_id)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        Ok(crate::binding::Lease::new(
            request.session_id,
            key,
            session.metadata.expires_at,
            session.deadline,
        ))
    }

    pub(crate) fn issue(
        self: &Arc<Self>,
        exporter: &SessionExporter,
        fingerprint: KeyFingerprint,
    ) -> Result<Metadata, StatusCode> {
        let mut entries = self
            .0
            .lock()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        if entries.len() >= CAPACITY {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let meta = Metadata::fresh(now).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let id = meta.id;
        let Entry::Vacant(slot) = entries.entry(id) else {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        };
        let root = exporter
            .derive(&meta)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let session =
            Session::new(meta.clone(), root, now).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let deadline = session.deadline();
        slot.insert((session, fingerprint));
        drop(entries);

        // One deadline per admitted entry. The entry cannot be replaced and its
        // timer holds neither the root nor a strong reference to the registry.
        let owner = Arc::downgrade(self);
        tokio::spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(owner) = owner.upgrade()
                && let Ok(mut entries) = owner.0.lock()
            {
                entries.remove(&id);
            }
        });
        Ok(meta)
    }
}

// Deliberately separate, strict schemas: CA requires session and Node rejects
// it. Do not strip fields via serde_json::Value (that loses duplicate keys).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaEvidence {
    provider: String,
    format: String,
    revision: String,
    #[serde(deserialize_with = "wire::manifest::deserialize")]
    manifest: String,
    #[serde(with = "wire")]
    report: Vec<u8>,
    #[serde(with = "wire")]
    auxiliary: Vec<u8>,
    session: Metadata,
}

/// # Errors
/// Rejects malformed CA responses, including missing session metadata, and
/// applies the same evidence validation used on the Node verification path.
pub fn parse_evidence(bytes: &[u8]) -> Result<(EvidenceBody, Metadata), Error> {
    if bytes.len() > 768 * 1024 {
        return Err("CA evidence exceeds limit".into());
    }
    let value: CaEvidence =
        serde_json::from_slice(bytes).map_err(|_| "invalid CA evidence JSON")?;
    let body = EvidenceBody {
        provider: value.provider,
        format: value.format,
        revision: value.revision,
        manifest: value.manifest,
        report: value.report,
        auxiliary: value.auxiliary,
    };
    body.validate()?;
    Ok((body, value.session))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_binding_is_exact_domain_separated_and_case_sensitive() {
        let header = bearer_header("fixture-key").unwrap();
        assert!(header.is_sensitive());
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, header);
        let fp = KeyFingerprint::from_headers(&headers).unwrap();
        // Independent hashlib vector: hash the token, not "Bearer " or the nonce.
        assert_eq!(
            fp.0,
            [
                0x22, 0x68, 0x2e, 0x1c, 0x23, 0xfa, 0x37, 0xc1, 0x07, 0x8e, 0x65, 0xe2, 0x27, 0x99,
                0xc3, 0x4e, 0xb2, 0x05, 0xf1, 0x21, 0x6e, 0x66, 0xee, 0x2b, 0x00, 0x18, 0x58, 0x3d,
                0xd3, 0x30, 0x69, 0xd0
            ]
        );
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bEaReR  fixture-key"),
        );
        assert!(KeyFingerprint::from_headers(&headers) == Some(fp));
        headers.insert(header::AUTHORIZATION, bearer_header("Fixture-key").unwrap());
        assert!(KeyFingerprint::from_headers(&headers) != Some(fp));
        headers.append(header::AUTHORIZATION, bearer_header("fixture-key").unwrap());
        assert!(KeyFingerprint::from_headers(&headers).is_none());
        headers.clear();
        assert!(KeyFingerprint::from_headers(&headers).is_none());
        for bad in [
            "Basic abc",
            "Bearer",
            "Bearer ",
            "Bearer =",
            "Bearer a=b",
            "Bearer a b",
            "Bearer a,b",
            "Bearer a\tb",
        ] {
            headers.insert(header::AUTHORIZATION, HeaderValue::from_static(bad));
            assert!(KeyFingerprint::from_headers(&headers).is_none());
        }
        assert!(bearer_header(&"a".repeat(1024)).is_some());
        assert!(bearer_header(&"a".repeat(1025)).is_none());
    }

    #[test]
    fn session_data_vector_is_stable_and_separate_from_root() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let root = SessionRoot(Zeroizing::new([1; 32]));
        let data = root.data_key(&[2; 32]).unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(*data),
            "fPgTT0HY2YQ9cc-Bp53YUzWEKrGxnsOgIVIrG9zNOzc"
        );
        assert_ne!(
            Sha256::digest(*root.data_key(&[3; 32]).unwrap()),
            Sha256::digest(*data)
        );
    }

    #[test]
    fn fixed_root_vector_and_metadata_separation() {
        let exporter = SessionExporter(Zeroizing::new(std::array::from_fn(|i| {
            u8::try_from(i).unwrap()
        })));
        let mut meta = Metadata {
            id: std::array::from_fn(|i| u8::try_from(i + 32).unwrap()),
            expires_at: 1_800_000_000,
        };
        let first = exporter.derive(&meta).unwrap();
        assert_eq!(
            first.as_bytes(),
            &[
                231, 87, 129, 152, 198, 231, 170, 187, 44, 83, 125, 205, 18, 209, 209, 112, 109,
                68, 155, 212, 165, 218, 225, 146, 64, 150, 145, 232, 152, 30, 113, 1
            ]
        );
        meta.expires_at += 1;
        assert_ne!(first.as_bytes(), exporter.derive(&meta).unwrap().as_bytes());
        meta.expires_at -= 1;
        meta.id[0] ^= 1;
        assert_ne!(first.as_bytes(), exporter.derive(&meta).unwrap().as_bytes());
    }

    #[tokio::test(start_paused = true)]
    async fn independent_sessions_survive_lost_reply_and_capacity_failure_until_expiry() {
        let sessions = Arc::new(CaSessions::default());
        let exporter = SessionExporter(Zeroizing::new([17; 32]));
        let alice = KeyFingerprint([1; 32]);
        let bob = KeyFingerprint([2; 32]);
        let first = sessions.issue(&exporter, alice).unwrap();
        let second = sessions.issue(&exporter, bob).unwrap();
        assert_ne!(first.id, second.id);
        {
            let entries = sessions.0.lock().unwrap();
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            assert_ne!(
                entries[&first.id].0.root_at(now).unwrap().as_bytes(),
                entries[&second.id].0.root_at(now).unwrap().as_bytes()
            );
            assert!(entries[&first.id].0.root_at(first.expires_at).is_none());
            assert!(entries[&first.id].1 == alice && entries[&second.id].1 == bob);
        }
        for _ in 2..CAPACITY {
            sessions.issue(&exporter, alice).unwrap();
        }
        assert_eq!(
            sessions.issue(&exporter, bob).err(),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(
            sessions.0.lock().unwrap()[&first.id].0.metadata.expires_at,
            first.expires_at
        );
        tokio::task::yield_now().await;
        tokio::time::advance(std::time::Duration::from_secs(3601)).await;
        // Allow all of the expired callbacks to run.
        for _ in 0..CAPACITY {
            if sessions.0.lock().unwrap().is_empty() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(sessions.0.lock().unwrap().is_empty());
        assert!(sessions.issue(&exporter, alice).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn assign_rejects_unusable_sessions_identically_before_and_after_cleanup() {
        let sessions = Arc::new(CaSessions::default());
        let exporter = SessionExporter(Zeroizing::new([17; 32]));
        let fingerprint = KeyFingerprint([1; 32]);
        let meta = sessions.issue(&exporter, fingerprint).unwrap();
        let request = crate::binding::Assign {
            session_id: meta.id,
            api_key_fingerprint: fingerprint.0,
            node_id: "abcdef2345".into(),
        };
        assert!(sessions.binding(&request).is_ok());
        let rejected = || {
            assert_eq!(
                sessions.binding(&request).err(),
                Some(StatusCode::UNPROCESSABLE_ENTITY)
            );
        };
        {
            let mut rows = sessions.0.lock().unwrap();
            rows.get_mut(&meta.id).unwrap().0.metadata.expires_at =
                time::OffsetDateTime::now_utc().unix_timestamp();
        }
        rejected(); // UTC expiry while the entry still exists.
        {
            let mut rows = sessions.0.lock().unwrap();
            let session = &mut rows.get_mut(&meta.id).unwrap().0;
            session.metadata.expires_at = meta.expires_at;
            session.deadline = tokio::time::Instant::now();
        }
        rejected(); // Monotonic expiry independent of UTC.
        sessions.0.lock().unwrap().remove(&meta.id);
        rejected();
    }

    #[test]
    fn ca_and_node_responses_are_not_interchangeable() {
        let evidence = r#"{"provider":"gcp","format":"intel-tdx-v4","revision":"00000000","manifest":"Zml4dHVyZQ","report":"BAACAIEAAAA","auxiliary":""}"#;
        let prefix = evidence.strip_suffix('}').unwrap();
        let meta = serde_json::to_string(&Metadata::fresh(100).unwrap()).unwrap();
        let ca = format!(r#"{prefix},"session":{meta}}}"#);
        let (body, _) = parse_evidence(ca.as_bytes()).unwrap();
        assert_eq!(body.manifest, "fixture");
        assert!(body.is_gcp_tdx_v4());
        assert!(EvidenceBody::parse(ca.as_bytes()).is_err());
        for invalid in [
            evidence.to_owned(),
            ca.replace("Zml4dHVyZQ", "schema = 3"),
            ca.replace("intel-tdx-v4", "intel-tdx-v5"),
            ca.replace(r#""format":"intel-tdx-v4","#, ""),
            format!(r#"{prefix},"session":{meta},"session":{meta}}}"#),
            format!(r#"{prefix},"session":{{"id":"AQ","expiresAt":5}}}}"#),
            format!(r#"{prefix},"session":{meta},"extra":true}}"#),
        ] {
            assert!(parse_evidence(invalid.as_bytes()).is_err());
        }
    }
}

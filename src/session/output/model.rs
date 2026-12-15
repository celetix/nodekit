//! Model-bound output v2. Open the one response header before processing
//! any body records. The header is per request, not a model-cache entry.
use super::{
    Error, GenerateResult, LIMIT, ResponseContext, open_json, open_result, seal_json, stream,
};
use crate::model::Identity;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::header::{HeaderMap, HeaderValue};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

pub const HEADER: &str = "nodekit-model";
const MAX_HEADER: usize = 1024;
const MODEL: u8 = 0x31;
const LABEL: &[u8] = b"nodekit/generate-output/model/v1";
pub const UNARY: u8 = 0x12;
const UNARY_LABEL: &[u8] = b"nodekit/generate-output/unary/v2";
const CONTEXT: &[u8] = b"nodekit/generate-output/context/v2\0";

/// Exactly one bounded opaque header. This check is available to keyless
/// relays and does not authenticate its contents.
///
/// # Errors
/// Rejects missing, duplicate, malformed or unsupported header values.
pub fn opaque(headers: &HeaderMap) -> Result<(&HeaderValue, [u8; 32]), Error> {
    let (value, bytes) = parse_header(headers)?;
    Ok((value, Sha256::digest(bytes).into()))
}

fn parse_header(headers: &HeaderMap) -> Result<(&HeaderValue, Vec<u8>), Error> {
    let mut values = headers.get_all(HEADER).iter();
    let value = values.next().ok_or("missing model record")?;
    if values.next().is_some() {
        return Err("duplicate model record".into());
    }
    Ok((value, decode(value)?))
}

fn decode(value: &HeaderValue) -> Result<Vec<u8>, Error> {
    if value.as_bytes().len() > MAX_HEADER {
        return Err("oversized model record".into());
    }
    let raw = URL_SAFE_NO_PAD.decode(value.as_bytes())?;
    if raw.len() <= 49 || raw[0] != MODEL {
        return Err("invalid model record".into());
    }
    Ok(raw)
}

/// Only constructible by sealing a measured identity or opening a record
/// for this exact input. The context and wire hash cannot be mixed separately.
pub struct Record {
    header: HeaderValue,
    identity: Identity,
    hash: [u8; 32],
    context: [u8; 32],
}

impl Record {
    /// Seal the identity pinned by the admitted engine generation, never
    /// a name returned in the engine's completion or from the control plane.
    ///
    /// # Errors
    /// Rejects entropy, serialization or AEAD failures.
    pub fn seal(
        key: &[u8; 32],
        input: ResponseContext,
        identity: &Identity,
    ) -> Result<Self, Error> {
        let wire = seal_json(key, &input.0, LABEL, MODEL, MAX_HEADER, identity)?;
        let header = HeaderValue::from_str(&wire)?;
        let hash = Sha256::digest(decode(&header)?).into();
        Ok(Self::bind(header, identity.clone(), input, hash))
    }

    /// Authenticate the response header before exposing any metadata.
    ///
    /// # Errors
    /// Rejects malformed/duplicate headers, invalid tags or noncanonical identities.
    pub fn open(
        key: &[u8; 32],
        input: ResponseContext,
        headers: &HeaderMap,
    ) -> Result<Self, Error> {
        let (header, bytes) = parse_header(headers)?;
        let mut raw = Zeroizing::new(bytes);
        // Hash the complete binary record BEFORE the in-place AEAD open.
        let hash = Sha256::digest(&raw[..]).into();
        let data = open_json(key, &input.0, LABEL, MODEL, &mut raw)?;
        let identity = Identity::from_authenticated(data)?;
        Ok(Self::bind(header.clone(), identity, input, hash))
    }

    fn bind(
        header: HeaderValue,
        identity: Identity,
        input: ResponseContext,
        hash: [u8; 32],
    ) -> Self {
        let context = Sha256::new()
            .chain_update(CONTEXT)
            .chain_update(input.0)
            .chain_update(hash)
            .finalize()
            .into();
        Self {
            header,
            identity,
            hash,
            context,
        }
    }

    #[must_use]
    pub fn header(&self) -> &HeaderValue {
        &self.header
    }

    /// SHA-256 of the binary encrypted header, not a model content digest.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        self.hash
    }

    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// # Errors
    /// Refuses invalid results and oversized or unauthenticatable records.
    pub fn encrypt_result(&self, key: &[u8; 32], result: &GenerateResult) -> Result<String, Error> {
        result.validate()?;
        seal_json(key, &self.context, UNARY_LABEL, UNARY, LIMIT, result)
    }

    /// # Errors
    /// Rejects other model records, requests, keys and output versions.
    pub fn decrypt_result(&self, key: &[u8; 32], wire: &str) -> Result<GenerateResult, Error> {
        open_result(key, &self.context, UNARY_LABEL, UNARY, wire)
    }

    #[must_use]
    pub fn encoder(&self, key: &[u8; 32], created: i64) -> stream::Encoder {
        stream::Encoder::bound(key, self.context, self.hash, created)
    }

    #[must_use]
    pub fn decoder(&self, key: &[u8; 32]) -> stream::Decoder {
        stream::Decoder::bound(key, self.context, self.hash)
    }
}

#[cfg(test)]
#[path = "../../../tests/support/model_records.rs"]
mod tests;

//! Authenticated streaming text. The entire previous record and implicit index bind the order.
//! A decoder error poisons the stream. Finish consumes the state (including for empty output).
use super::{Completion, Error, ResponseContext};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf,
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

const CHUNK: u8 = 0x21;
const FINISH: u8 = 0x22;
const HEADER: usize = 50;
pub const BOUND_CHUNK: u8 = 0x23;
pub const BOUND_FINISH: u8 = 0x24;
pub const BOUND_HEADER: usize = HEADER + 32;
const BOUND_SALT: &[u8] = b"nodekit/generate-output/stream/v2";
const LIMIT: usize = 128 * 1024;
const SALT: &[u8] = b"nodekit/generate-output/stream/v1";

struct Chain {
    key: Zeroizing<[u8; 32]>,
    context: ResponseContext,
    // Chosen by the local constructor, never inferred from peer bytes.
    model_hash: Option<[u8; 32]>,
    previous: [u8; 32],
    index: u32,
    failed: bool,
}

impl Chain {
    fn new(key: &[u8; 32], context: ResponseContext) -> Self {
        Self {
            key: Zeroizing::new(*key),
            context,
            model_hash: None,
            previous: [0; 32],
            index: 0,
            failed: false,
        }
    }

    fn bound(key: &[u8; 32], context: [u8; 32], hash: [u8; 32]) -> Self {
        Self {
            model_hash: Some(hash),
            ..Self::new(key, ResponseContext(context))
        }
    }

    fn header_len(&self) -> usize {
        if self.model_hash.is_some() {
            BOUND_HEADER
        } else {
            HEADER
        }
    }

    fn marker(&self, kind: u8) -> u8 {
        match (self.model_hash.is_some(), kind) {
            (true, CHUNK) => BOUND_CHUNK,
            (true, FINISH) => BOUND_FINISH,
            _ => kind,
        }
    }

    fn cipher<'a>(
        &self,
        header: &[u8],
        buffer: &'a mut [u8; 68 + BOUND_HEADER],
    ) -> Result<(LessSafeKey, Nonce, Aad<&'a [u8]>), Error> {
        if self.failed
            || self.index > 16384
            || (header[0] == self.marker(CHUNK) && self.index == 16384)
        {
            return Err("stream exhausted".into());
        }
        let salt = if self.model_hash.is_some() {
            BOUND_SALT
        } else {
            SALT
        };
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(&self.key[..]);
        let mut k = Zeroizing::new([0; 32]);
        prk.expand(&[&header[..21]], hkdf::HKDF_SHA256)
            .and_then(|v| v.fill(&mut k[..]))
            .map_err(|_| "stream KDF failed")?;
        let aad = &mut buffer[..68 + header.len()];
        aad[..32].copy_from_slice(&self.context.0);
        aad[32..64].copy_from_slice(&self.previous);
        aad[64..68].copy_from_slice(&self.index.to_be_bytes());
        aad[68..].copy_from_slice(header);
        Ok((
            LessSafeKey::new(
                UnboundKey::new(&AES_256_GCM, &k[..]).map_err(|_| "stream key failed")?,
            ),
            Nonce::try_assume_unique_for_key(&header[21..33]).map_err(|_| "stream IV failed")?,
            Aad::from(&aad[..]),
        ))
    }

    fn advance(&mut self, raw: &[u8]) {
        self.previous = Sha256::digest(raw).into();
        self.index += 1;
    }

    fn encode(
        &mut self,
        kind: u8,
        created: i64,
        input: Option<u64>,
        text: &[u8],
    ) -> Result<String, Error> {
        let header = self.header_len();
        if created < 0 || text.len() > LIMIT || ((header + text.len() + 16) * 4).div_ceil(3) > LIMIT
        {
            return Err("stream record exceeds bound".into());
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(header + text.len() + 16));
        raw.push(self.marker(kind));
        raw.extend(crate::certificate::entropy::<32>()?);
        raw.extend(created.to_be_bytes());
        raw.push(u8::from(input.is_some()));
        raw.extend(input.unwrap_or(0).to_be_bytes());
        if let Some(hash) = self.model_hash {
            raw.extend(hash);
        }
        let mut buffer = [0; 68 + BOUND_HEADER];
        let (cipher, iv, aad) = self.cipher(&raw, &mut buffer)?;
        raw.extend(text);
        let tag = cipher
            .seal_in_place_separate_tag(iv, aad, &mut raw[header..])
            .map_err(|_| "stream encryption failed")?;
        raw.extend(tag.as_ref());
        self.advance(&raw);
        Ok(URL_SAFE_NO_PAD.encode(&raw[..]))
    }

    fn decode(&mut self, kind: u8, record: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        if record.len() > LIMIT {
            return Err("stream record too large".into());
        }
        let mut raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(record)?);
        let header = self.header_len();
        if raw.len() < header + 16
            || raw[0] != self.marker(kind)
            || self
                .model_hash
                .is_some_and(|hash| raw[HEADER..header] != hash)
            || raw[33] & 128 != 0
            || raw[41] > 1
            || (raw[41] == 0 && raw[42..50] != [0; 8])
        {
            return Err("bad stream record".into());
        }
        let mut buffer = [0; 68 + BOUND_HEADER];
        let (cipher, iv, aad) = self.cipher(&raw[..header], &mut buffer)?;
        self.failed = true;
        let next = Sha256::digest(&raw[..]);
        let value = cipher
            .open_in_place(iv, aad, &mut raw[header..])
            .map_err(|_| "stream authentication failed")?;
        let result = Zeroizing::new(value.to_vec());
        self.previous = next.into();
        self.index += 1;
        self.failed = false;
        Ok(result)
    }
}

pub struct Encoder {
    chain: Chain,
    created: i64,
}

impl Encoder {
    pub(super) fn bound(key: &[u8; 32], context: [u8; 32], hash: [u8; 32], created: i64) -> Self {
        Self {
            chain: Chain::bound(key, context, hash),
            created,
        }
    }

    #[must_use]
    pub fn new(key: &[u8; 32], context: ResponseContext, created: i64) -> Self {
        Self {
            chain: Chain::new(key, context),
            created,
        }
    }

    /// # Errors
    /// Rejects excessive records or text. The optional real input count is authenticated metadata.
    pub fn encrypt_chunk(
        &mut self,
        text: &str,
        input_tokens: Option<u64>,
    ) -> Result<String, Error> {
        self.chain
            .encode(CHUNK, self.created, input_tokens, text.as_bytes())
    }

    /// # Errors
    /// Produces an authenticated terminal only for a valid completion.
    pub fn finish(mut self, completion: Completion) -> Result<String, Error> {
        if let Some(u) = completion.usage {
            u.chat()?;
        }
        self.chain.encode(
            FINISH,
            self.created,
            completion.usage.map(|u| u.input),
            &serde_json::to_vec(&completion)?,
        )
    }
}

pub struct Decoder {
    chain: Chain,
}

impl Decoder {
    pub(super) fn bound(key: &[u8; 32], context: [u8; 32], hash: [u8; 32]) -> Self {
        Self {
            chain: Chain::bound(key, context, hash),
        }
    }

    #[must_use]
    pub fn new(key: &[u8; 32], context: ResponseContext) -> Self {
        Self {
            chain: Chain::new(key, context),
        }
    }

    /// # Errors
    /// Fails closed on invalid order, text, context or tag. No partial plaintext on error.
    pub fn decrypt_chunk(&mut self, record: &str) -> Result<String, Error> {
        let result = self
            .chain
            .decode(CHUNK, record)
            .and_then(|b| Ok(std::str::from_utf8(&b)?.to_owned()));
        if result.is_err() {
            self.chain.failed = true;
        }
        result
    }

    /// # Errors
    /// A bare provider stop signal or an incomplete transcript cannot finish the decoder.
    pub fn finish(mut self, record: &str) -> Result<Completion, Error> {
        let c: Completion = serde_json::from_slice(&self.chain.decode(FINISH, record)?)?;
        if let Some(u) = c.usage {
            u.chat()?;
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::output::FinishReason;
    #[test]
    fn independent_python_aesgcm_vector_binds_sequence_header_and_previous_bytes() {
        let chunk = "IQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fAAAAAAAAACoAAAAAAAAAAADHUrwGAEsH3ruAwN7porp8gmHIgT2b";
        let end = "IiAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4_AAAAAAAAACoAAAAAAAAAAABqLOcj8jqnuCUaYhLub1LUBrcG0e96fzCuHvfFGPPOemiS_2J1OnoR5ma6flJBz92IzLHncg";
        let decoder = || Decoder::new(&[1; 32], ResponseContext([2; 32]));
        let mut read = decoder();
        assert_eq!(read.decrypt_chunk(chunk).unwrap(), "서울");
        assert_eq!(read.finish(end).unwrap().reason(), "length");
        for index in [0, 1, 33, 41, 49, 50, 68] {
            let mut corrupt = URL_SAFE_NO_PAD.decode(chunk).unwrap();
            corrupt[index] ^= 1;
            assert!(
                decoder()
                    .decrypt_chunk(&URL_SAFE_NO_PAD.encode(corrupt))
                    .is_err()
            );
        }
        let mut read = decoder();
        read.decrypt_chunk(chunk).unwrap();
        assert!(read.finish(chunk).is_err());
    }

    #[test]
    fn ordered_chunks_and_authenticated_empty_or_nonempty_finish() {
        let make = || Encoder::new(&[1; 32], ResponseContext([2; 32]), 7);
        let read = || Decoder::new(&[1; 32], ResponseContext([2; 32]));
        let end = Completion {
            finish: FinishReason::Stop,
            usage: None,
        };
        let mut w = make();
        let first = w.encrypt_chunk("서울", None).unwrap();
        let second = w.encrypt_chunk("!", None).unwrap();
        let last = w.finish(end).unwrap();
        let mut r = read();
        assert_eq!(r.decrypt_chunk(&first).unwrap(), "서울");
        assert_eq!(r.decrypt_chunk(&second).unwrap(), "!");
        assert_eq!(r.finish(&last).unwrap().reason(), "stop");
        assert!(read().finish(&last).is_err());
        assert!(read().finish(&make().finish(end).unwrap()).is_ok());
        let mut r = read();
        assert!(r.decrypt_chunk(&second).is_err());
        assert!(r.decrypt_chunk(&first).is_err());
        let mut r = read();
        r.decrypt_chunk(&first).unwrap();
        assert!(r.decrypt_chunk(&first).is_err());
        assert!(
            Decoder::new(&[1; 32], ResponseContext([3; 32]))
                .decrypt_chunk(&first)
                .is_err()
        );
        let mut r = read();
        r.decrypt_chunk(&first).unwrap();
        assert!(r.finish(&make().finish(end).unwrap()).is_err());
    }
}

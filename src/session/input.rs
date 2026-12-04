//! V1 generate text input only; no output, stream or KV protocol is implied.
use crate::https::Error;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf,
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub struct Position {
    pub role: u8,
    pub message: u32,
    pub block: u32,
    pub array: bool,
}

/// In-memory digest of the entire input layout and its fresh per-slot nonces.
#[derive(Clone, Copy)]
pub struct ResponseContext(pub(super) [u8; 32]);

pub struct DecryptedInput {
    pub texts: Vec<Zeroizing<Vec<u8>>>,
    pub context: ResponseContext,
}

pub struct Encoder {
    nonces: Vec<[u8; 32]>,
    context: [u8; 32],
    next: usize,
}

fn context(
    session: &[u8; 32],
    model: &str,
    max: u32,
    stream: bool,
    usage: bool,
    positions: &[Position],
    nonces: &[[u8; 32]],
) -> Result<[u8; 32], Error> {
    if positions.len() != nonces.len()
        || !(1..=4096).contains(&positions.len())
        || model.is_empty()
        || !(1..=32768).contains(&max)
        || (usage && !stream)
    {
        return Err("invalid input layout".into());
    }
    let mut hash = Sha256::new()
        .chain_update(b"nodekit/generate-input/v1\0")
        .chain_update(session)
        .chain_update(u32::try_from(model.len())?.to_be_bytes())
        .chain_update(model.as_bytes())
        .chain_update(max.to_be_bytes())
        .chain_update([u8::from(stream), u8::from(usage)])
        .chain_update(u32::try_from(positions.len())?.to_be_bytes());
    let mut seen = std::collections::HashSet::new();
    for (p, n) in positions.iter().zip(nonces) {
        if p.role > 2 || !seen.insert(*n) {
            return Err("invalid position or duplicate nonce".into());
        }
        hash.update([p.role]);
        hash.update(p.message.to_be_bytes());
        hash.update(p.block.to_be_bytes());
        hash.update([u8::from(p.array)]);
        hash.update(n);
    }
    Ok(hash.finalize().into())
}

fn cipher(key: &[u8; 32], nonce: &[u8; 32]) -> Result<(LessSafeKey, Nonce), Error> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"nodekit/generate-input-key/v1").extract(key);
    let mut subkey = Zeroizing::new([0; 32]);
    prk.expand(&[&nonce[..20]], hkdf::HKDF_SHA256)
        .and_then(|v| v.fill(&mut subkey[..]))
        .map_err(|_| "input key derivation failed")?;
    Ok((
        LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &subkey[..]).map_err(|_| "input key failed")?,
        ),
        Nonce::try_assume_unique_for_key(&nonce[20..]).map_err(|_| "input IV failed")?,
    ))
}

/// Authenticate the complete layout and return the context for this reply only.
/// # Errors
/// Rejects malformed or unauthenticated inputs before releasing any text or context.
pub fn decrypt_input(
    key: &[u8; 32],
    session: &[u8; 32],
    model: &str,
    max: u32,
    flags: (bool, bool),
    slots: &[(Position, &str)],
) -> Result<DecryptedInput, Error> {
    if !(1..=4096).contains(&slots.len()) {
        return Err("invalid slot count".into());
    }
    let mut bytes = 0usize;
    let mut nonces = Vec::with_capacity(slots.len());
    let mut positions = Vec::new();
    let mut records = Vec::new();
    for (pos, wire) in slots {
        bytes = bytes.checked_add(wire.len()).ok_or("size overflow")?;
        if bytes > 1024 * 1024 {
            return Err("input exceeds limit".into());
        }
        let raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(wire)?);
        if raw.len() < 49 || raw[0] != 1 {
            return Err("invalid input record".into());
        }
        nonces.push(raw[1..33].try_into()?);
        positions.push(*pos);
        records.push(raw);
    }
    let ctx = context(session, model, max, flags.0, flags.1, &positions, &nonces)?;
    let texts = records
        .into_iter()
        .zip(nonces)
        .enumerate()
        .map(|(index, (mut raw, n))| {
            let (cipher, iv) = cipher(key, &n)?;
            let plain = cipher
                .open_in_place(iv, Aad::from(aad(&ctx, index)?), &mut raw[33..])
                .map_err(|_| "invalid input record")?;
            std::str::from_utf8(plain)?;
            Ok(Zeroizing::new(plain.to_vec()))
        })
        .collect::<Result<_, Error>>()?;
    Ok(DecryptedInput {
        texts,
        context: ResponseContext(ctx),
    })
}

fn aad(ctx: &[u8; 32], index: usize) -> Result<[u8; 36], Error> {
    let mut data = [0; 36];
    data[..32].copy_from_slice(ctx);
    data[32..].copy_from_slice(&u32::try_from(index)?.to_be_bytes());
    Ok(data)
}

impl Encoder {
    /// Allocate a fresh random nonce per input. Never clone/reuse a plan or reset its cursor.
    /// # Errors
    /// Rejects invalid bounds, entropy failure and nonce collision.
    pub fn new(
        session: &[u8; 32],
        model: &str,
        max: u32,
        stream: bool,
        usage: bool,
        positions: &[Position],
    ) -> Result<Self, Error> {
        if !(1..=4096).contains(&positions.len()) {
            return Err("invalid input count".into());
        }
        let nonces = (0..positions.len())
            .map(|_| crate::certificate::entropy())
            .collect::<Result<Vec<_>, _>>()?;
        let context = context(session, model, max, stream, usage, positions, &nonces)?;
        Ok(Self {
            nonces,
            context,
            next: 0,
        })
    }

    /// Seal the next slot in canonical request order.
    /// # Errors
    /// Refuses a spent plan or oversize field.
    pub fn encrypt_next(&mut self, key: &[u8; 32], text: &[u8]) -> Result<String, Error> {
        if text.len() > 1024 * 1024 {
            return Err("field too large".into());
        }
        let index = self.next;
        let nonce = self.nonces.get(index).ok_or("input plan exhausted")?;
        self.next += 1;
        let (cipher, iv) = cipher(key, nonce)?;
        let mut bytes = Vec::with_capacity(49 + text.len());
        bytes.push(1);
        bytes.extend(nonce);
        bytes.extend(text);
        let tag = cipher
            .seal_in_place_separate_tag(iv, Aad::from(aad(&self.context, index)?), &mut bytes[33..])
            .map_err(|_| "input seal failed")?;
        bytes.extend(tag.as_ref());
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// # Errors
    /// An incomplete plan cannot accept an output.
    pub fn finish(self) -> Result<ResponseContext, Error> {
        if !self.complete() {
            return Err("incomplete input plan".into());
        }
        Ok(ResponseContext(self.context))
    }

    #[must_use]
    pub fn complete(&self) -> bool {
        self.next == self.nonces.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const POS: Position = Position {
        role: 1,
        message: 0,
        block: 0,
        array: false,
    };
    const GOLD: &str = "AQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f5QBcWdjhRtCjV00iLM2nzsH7r8Qo1A";
    #[test]
    fn python_aesgcm_vector_and_context_binding() {
        let n = std::array::from_fn(|i| u8::try_from(i).unwrap());
        let ctx = context(&[1; 32], "m", 1024, false, false, &[POS], &[n]).unwrap();
        let mut plan = Encoder {
            context: ctx,
            next: 0,
            nonces: vec![n],
        };
        assert_eq!(
            plan.encrypt_next(&[2; 32], "안녕".as_bytes()).unwrap(),
            GOLD
        );
        assert!(plan.encrypt_next(&[2; 32], b"").is_err());
        assert_eq!(
            decrypt_input(
                &[2; 32],
                &[1; 32],
                "m",
                1024,
                (false, false),
                &[(POS, GOLD)]
            )
            .unwrap()
            .texts
            .first()
            .unwrap()
            .as_slice(),
            "안녕".as_bytes()
        );
        assert!(
            decrypt_input(
                &[3; 32],
                &[1; 32],
                "m",
                1024,
                (false, false),
                &[(POS, GOLD)]
            )
            .is_err()
        );
        assert!(
            decrypt_input(
                &[2; 32],
                &[3; 32],
                "m",
                1024,
                (false, false),
                &[(POS, GOLD)]
            )
            .is_err()
        );
        let mut raw = URL_SAFE_NO_PAD.decode(GOLD).unwrap();
        *raw.last_mut().unwrap() ^= 1;
        for invalid in [URL_SAFE_NO_PAD.encode(raw), format!("{GOLD}="), "AQ".into()] {
            assert!(
                decrypt_input(
                    &[2; 32],
                    &[1; 32],
                    "m",
                    1024,
                    (false, false),
                    &[(POS, &invalid)]
                )
                .is_err()
            );
        }
        for (model, max, flags, p) in [
            ("other", 1024, (false, false), POS),
            ("m", 1, (false, false), POS),
            ("m", 1024, (true, true), POS),
            ("m", 1024, (false, false), Position { array: true, ..POS }),
        ] {
            assert!(decrypt_input(&[2; 32], &[1; 32], model, max, flags, &[(p, GOLD)]).is_err());
        }
    }
    #[test]
    fn deletion_reordering_and_cross_request_splicing_fail() {
        let second = Position {
            block: 1,
            array: true,
            ..POS
        };
        let first = Position { array: true, ..POS };
        let make = || {
            let mut plan = Encoder::new(&[1; 32], "m", 8, true, false, &[first, second]).unwrap();
            [
                plan.encrypt_next(&[2; 32], b"first").unwrap(),
                plan.encrypt_next(&[2; 32], b"").unwrap(),
            ]
        };
        let [left, right] = make();
        let [_, foreign] = make();
        let read = |slots: &[(Position, &str)]| {
            decrypt_input(&[2; 32], &[1; 32], "m", 8, (true, false), slots)
        };
        assert!(read(&[(first, &left), (second, &right)]).is_ok());
        assert!(read(&[(first, &left)]).is_err());
        assert!(read(&[(first, &right), (second, &left)]).is_err());
        assert!(read(&[(first, &left), (second, &foreign)]).is_err());
        assert!(read(&[(first, &left), (second, &left)]).is_err());
    }
}

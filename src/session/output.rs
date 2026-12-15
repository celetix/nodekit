//! Authenticated unary generate result, not a streaming format. No engine bytes pass through.
pub mod model;
pub mod stream;

use crate::{https::Error, session::input::ResponseContext};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

pub const LIMIT: usize = 8 * 1024 * 1024;
const LABEL: &[u8] = b"nodekit/generate-output/unary/v1";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishReason {
    Stop,
    TokenLimit,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum OutputPart {
    Text { text: String },
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
    pub cached: Option<u64>,
    pub cache_write: Option<u64>,
    pub reasoning: Option<u64>,
}

fn number(v: &Value) -> Result<u64, Error> {
    v.as_u64().ok_or_else(|| "invalid usage".into())
}
fn detail(v: &Value, group: &str, name: &str) -> Result<Option<u64>, Error> {
    let g = &v[group];
    if !g.is_null() && !g.is_object() {
        return Err("invalid usage details".into());
    }
    g.get(name).filter(|s| !s.is_null()).map(number).transpose()
}

impl Usage {
    pub(crate) fn parse(v: &Value) -> Result<Self, Error> {
        let input = number(&v["prompt_tokens"])?;
        let output = number(&v["completion_tokens"])?;
        if input.checked_add(output) != Some(number(&v["total_tokens"])?) {
            return Err("invalid usage sum".into());
        }
        Ok(Self {
            input,
            output,
            cached: detail(v, "prompt_tokens_details", "cached_tokens")?,
            cache_write: detail(v, "prompt_tokens_details", "cache_write_tokens")?,
            reasoning: detail(v, "completion_tokens_details", "reasoning_tokens")?,
        })
    }
    /// # Errors
    /// Refuses overflowing token totals.
    pub fn chat(&self) -> Result<Value, Error> {
        let total = self
            .input
            .checked_add(self.output)
            .ok_or("usage overflow")?;
        let mut v = json!({"prompt_tokens":self.input,"completion_tokens":self.output,"total_tokens":total});
        for (group, name, n) in [
            ("prompt_tokens_details", "cached_tokens", self.cached),
            (
                "prompt_tokens_details",
                "cache_write_tokens",
                self.cache_write,
            ),
            (
                "completion_tokens_details",
                "reasoning_tokens",
                self.reasoning,
            ),
        ] {
            if let Some(n) = n {
                v[group][name] = n.into();
            }
        }
        Ok(v)
    }
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Completion {
    pub finish: FinishReason,
    pub usage: Option<Usage>,
}

impl Completion {
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self.finish {
            FinishReason::Stop => "stop",
            FinishReason::TokenLimit => "length",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerateResult {
    parts: Vec<OutputPart>,
    #[serde(flatten)]
    completion: Completion,
    created: i64,
}

impl GenerateResult {
    #[must_use]
    pub fn completion(&self) -> Completion {
        self.completion
    }

    /// Construct a result without a provider carrier.
    /// # Errors
    /// Unary v1 supports one text part, nonnegative time and representable usage totals.
    pub fn new(
        parts: Vec<OutputPart>,
        finish: FinishReason,
        usage: Option<Usage>,
        created: i64,
    ) -> Result<Self, Error> {
        let value = Self {
            parts,
            completion: Completion { finish, usage },
            created,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> Result<(), Error> {
        self.text()?;
        if self.created < 0
            || self
                .completion
                .usage
                .as_ref()
                .is_some_and(|u| u.input.checked_add(u.output).is_none())
        {
            return Err("invalid output metadata".into());
        }
        Ok(())
    }

    /// Project only supported engine facts. Never copy an arbitrary upstream field into a carrier.
    /// # Errors
    /// Refuses unsupported outputs, missing text or inconsistent usage.
    pub fn from_engine(v: &Value, model: &str, now: i64) -> Result<Self, Error> {
        let Some([c]) = v["choices"].as_array().map(Vec::as_slice) else {
            return Err("expected one choice".into());
        };
        let m = &c["message"];
        if v["object"] != "chat.completion"
            || v["model"] != model
            || v["id"].as_str().is_none_or(str::is_empty)
            || c["index"] != 0
            || m["role"] != "assistant"
            || [
                "tool_calls",
                "function_call",
                "refusal",
                "reasoning_content",
                "reasoning",
            ]
            .iter()
            .any(|k| !m[*k].is_null())
        {
            return Err("unsupported engine completion".into());
        }
        let text = m["content"].as_str().ok_or("missing text")?.to_owned();
        let finish = match c["finish_reason"].as_str() {
            Some("stop") => FinishReason::Stop,
            Some("length") => FinishReason::TokenLimit,
            _ => return Err("unsupported finish".into()),
        };
        let usage = v
            .get("usage")
            .filter(|v| !v.is_null())
            .map(Usage::parse)
            .transpose()?;
        Self::new(vec![OutputPart::Text { text }], finish, usage, now)
    }

    /// # Errors
    /// V1 supports exactly one text part.
    pub fn text(&self) -> Result<&str, Error> {
        match self.parts.as_slice() {
            [OutputPart::Text { text }] => Ok(text),
            _ => Err("unsupported output parts".into()),
        }
    }

    /// Canonical Chat-shaped transport; public ID is derived from random output nonce, not engine text or task ID.
    /// # Errors
    /// Rejects invalid results or record bounds.
    pub fn carrier(&self, model: &str, record: &str) -> Result<Value, Error> {
        self.text()?;
        if self.created < 0 || record.len() > LIMIT {
            return Err("invalid output".into());
        }
        let suffix = record.get(..44).ok_or("invalid record")?;
        let mut v = json!({"id":format!("chatcmpl-{suffix}"),"object":"chat.completion","model":model,"created":self.created,"choices":[{"index":0,"message":{"role":"assistant","content":record},"finish_reason":self.completion().reason()}]});
        if let Some(u) = &self.completion.usage {
            v["usage"] = u.chat()?;
        }
        Ok(v)
    }
}

fn cipher(key: &[u8; 32], n: &[u8; 32], label: &[u8]) -> Result<(LessSafeKey, Nonce), Error> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, label).extract(key);
    let mut sub = Zeroizing::new([0; 32]);
    prk.expand(&[&n[..20]], hkdf::HKDF_SHA256)
        .and_then(|k| k.fill(&mut sub[..]))
        .map_err(|_| "output key failed")?;
    Ok((
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &sub[..]).map_err(|_| "output key failed")?),
        Nonce::try_assume_unique_for_key(&n[20..]).map_err(|_| "output nonce failed")?,
    ))
}

/// # Errors
/// Fails on invalid size, entropy or encryption error. Independent nonce even for replayed input.
pub fn encrypt_result(
    key: &[u8; 32],
    ctx: ResponseContext,
    result: &GenerateResult,
) -> Result<String, Error> {
    result.validate()?;
    seal_json(key, &ctx.0, LABEL, 0x11, LIMIT, result)
}

fn seal_json(
    key: &[u8; 32],
    aad: &[u8; 32],
    label: &[u8],
    marker: u8,
    limit: usize,
    value: &impl Serialize,
) -> Result<String, Error> {
    let n = crate::certificate::entropy::<32>()?;
    let (sealer, iv) = cipher(key, &n, label)?;
    let mut bytes = Zeroizing::new(vec![marker]);
    bytes.extend(n);
    serde_json::to_writer(&mut *bytes, value)?;
    if ((bytes.len() + 16) * 4).div_ceil(3) > limit {
        return Err("output too large".into());
    }
    let tag = sealer
        .seal_in_place_separate_tag(iv, Aad::from(aad), &mut bytes[33..])
        .map_err(|_| "seal failed")?;
    bytes.extend(tag.as_ref());
    Ok(URL_SAFE_NO_PAD.encode(&bytes[..]))
}

/// # Errors
/// Refuses another request/session's result, invalid version, size, UTF-8, tag, or result shape.
pub fn decrypt_result(
    key: &[u8; 32],
    ctx: ResponseContext,
    record: &str,
) -> Result<GenerateResult, Error> {
    open_result(key, &ctx.0, LABEL, 0x11, record)
}

fn open_json<'a>(
    key: &[u8; 32],
    aad: &[u8; 32],
    label: &[u8],
    marker: u8,
    raw: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    if raw.len() < 49 || raw[0] != marker {
        return Err("invalid output record".into());
    }
    let (opener, iv) = cipher(key, raw[1..33].try_into()?, label)?;
    let plain = opener
        .open_in_place(iv, Aad::from(aad), &mut raw[33..])
        .map_err(|_| "unauthenticated output")?;
    Ok(plain)
}

fn open_result(
    key: &[u8; 32],
    aad: &[u8; 32],
    label: &[u8],
    marker: u8,
    record: &str,
) -> Result<GenerateResult, Error> {
    if record.len() > LIMIT {
        return Err("output too large".into());
    }
    let mut raw = Zeroizing::new(URL_SAFE_NO_PAD.decode(record)?);
    let r: GenerateResult = serde_json::from_slice(open_json(key, aad, label, marker, &mut raw)?)?;
    r.validate()?;
    Ok(r)
}

#[cfg(test)]
mod tests {
    use super::*;
    // Independent Python cryptography HKDF/AESGCM: data key 02*32, input digest 03*32,
    // nonce 00..1f, empty text, token_limit, null usage, created=7.
    const GOLD: &str = "EQABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4fvQ46-8OA8VVU2GDJB9vDFihF9yBA_mhO_IOLs5Qrt2lHwt7xKfokG6hdGvTYZIJt5NSil_qCJGCmb_MuQG4qBaDBtcqW0kok_0ufd3ZcBAmJ3j1R6YwSr0EIWwBGJHEaRSHC2FI";
    #[test]
    fn independent_vector_requires_this_input_key_and_unary_domain() {
        let ctx = ResponseContext([3; 32]);
        let decoded = decrypt_result(&[2; 32], ctx, GOLD).unwrap();
        assert_eq!(decoded.text().unwrap(), "");
        let carrier = decoded.carrier("m", GOLD).unwrap();
        assert!(carrier.get("usage").is_none());
        assert_eq!(carrier["choices"][0]["finish_reason"], "length");
        assert!(decrypt_result(&[2; 32], ResponseContext([1; 32]), GOLD).is_err());
        assert!(decrypt_result(&[1; 32], ctx, GOLD).is_err());
        let mut bytes = URL_SAFE_NO_PAD.decode(GOLD).unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        assert!(decrypt_result(&[2; 32], ctx, &URL_SAFE_NO_PAD.encode(&bytes)).is_err());
        bytes[0] = 1;
        assert!(decrypt_result(&[2; 32], ctx, &URL_SAFE_NO_PAD.encode(bytes)).is_err());
    }
}

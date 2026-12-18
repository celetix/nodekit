//! Strict binary JSON encoding for the HTTP boundary, not native evidence.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    let value = String::deserialize(deserializer)?;
    // URL_SAFE_NO_PAD rejects padding, non-URL alphabet, whitespace and nonzero
    // trailing bits. String deserialization deliberately rejects byte arrays.
    URL_SAFE_NO_PAD.decode(value).map_err(D::Error::custom)
}

/// Keep the exact UTF-8 document in memory. Only the HTTP boundary encodes it.
pub mod manifest {
    use super::{Deserializer, Serializer};
    use serde::de::Error as _;

    pub fn serialize<S: Serializer>(text: &str, serializer: S) -> Result<S::Ok, S::Error> {
        super::serialize(text.as_bytes(), serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
        String::from_utf8(super::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}

pub fn deserialize_array<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    deserialize(deserializer)?
        .try_into()
        .map_err(|_: Vec<u8>| D::Error::custom(format!("expected {N} decoded bytes")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    #[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
    struct Bytes {
        #[serde(with = "super")]
        value: Vec<u8>,
    }

    #[derive(Deserialize)]
    struct Nonce {
        #[serde(deserialize_with = "super::deserialize_array")]
        value: [u8; 32],
    }

    #[test]
    fn binary_round_trip_uses_only_canonical_unpadded_url_strings() {
        for bytes in [vec![], vec![0], vec![251, 255], (0..=255).collect()] {
            let body = Bytes { value: bytes };
            let json = serde_json::to_value(&body).unwrap();
            let encoded = json["value"].as_str().unwrap();
            assert_eq!(encoded, URL_SAFE_NO_PAD.encode(&body.value));
            assert!(!encoded.contains(['+', '/', '=']));
            assert_eq!(serde_json::from_value::<Bytes>(json).unwrap(), body);
        }
        assert_eq!(
            serde_json::to_string(&Bytes { value: vec![] }).unwrap(),
            r#"{"value":""}"#
        );
    }

    #[test]
    fn arrays_and_noncanonical_strings_are_never_a_fallback() {
        for value in [
            serde_json::json!([]),
            serde_json::json!([0, 255]),
            serde_json::Value::Null,
            serde_json::json!(42),
            serde_json::json!(true),
        ] {
            assert!(serde_json::from_value::<Bytes>(serde_json::json!({"value":value})).is_err());
        }
        for encoded in [
            "AA=", "AA==", "+w", "/w", " AA", "AA\n", "A", "AB", "_x", "é",
        ] {
            assert!(
                serde_json::from_value::<Bytes>(serde_json::json!({"value":encoded})).is_err(),
                "{encoded:?}"
            );
        }
    }

    #[test]
    fn fixed_size_is_checked_after_decoding() {
        let value = URL_SAFE_NO_PAD.encode([255; 32]);
        let parsed: Nonce = serde_json::from_value(serde_json::json!({"value":value})).unwrap();
        assert_eq!(parsed.value, [255; 32]);
        for size in [0, 1, 31, 33, 64] {
            let value = URL_SAFE_NO_PAD.encode(vec![0; size]);
            assert!(serde_json::from_value::<Nonce>(serde_json::json!({"value":value})).is_err());
        }
        assert!(serde_json::from_value::<Nonce>(serde_json::json!({"value":vec![0; 32]})).is_err());
    }
}

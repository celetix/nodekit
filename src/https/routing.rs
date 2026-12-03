//! CA selection is an advisory TLS SNI, never certificate identity or approval.
use super::Error;
use crate::certificate::BOOTSTRAP_NAME;

/// Preserve the full SHA256 key ID without exceeding DNS's 63-byte label limit.
/// # Errors
/// Rejects noncanonical key IDs.
pub fn ca_name(hint: Option<&str>) -> Result<String, Error> {
    match hint {
        None => Ok(BOOTSTRAP_NAME.to_owned()),
        Some(id) if key_id(id) => Ok(format!("{}.{}.ca.nodekit", &id[..32], &id[32..])),
        Some(_) => Err("invalid CA routing hint".into()),
    }
}

/// Decode ONLY the bootstrap name or the exact CA routing namespace.
/// A valid hint may intentionally reach a different CA. It never pins its key.
/// # Errors
/// Rejects unknown names and malformed/noncanonical hints.
pub fn ca_hint(name: &str) -> Result<Option<String>, Error> {
    if name == BOOTSTRAP_NAME {
        return Ok(None);
    }
    let prefix = name
        .strip_suffix(".ca.nodekit")
        .ok_or("invalid CA routing name")?;
    let (first, last) = prefix.split_once('.').ok_or("invalid CA routing name")?;
    if first.len() != 32 || last.len() != 32 {
        return Err("invalid CA routing name".into());
    }
    let id = format!("{first}{last}");
    if !key_id(&id) {
        return Err("invalid CA routing name".into());
    }
    Ok(Some(id))
}

#[must_use]
pub fn key_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_full_key_round_trip_and_dns_label_bounds() {
        let key = "0123456789abcdef".repeat(4);
        let name = ca_name(Some(&key)).unwrap();
        assert_eq!(ca_hint(&name).unwrap().as_deref(), Some(key.as_str()));
        assert!(name.split('.').all(|label| label.len() <= 63));
        assert_eq!(ca_name(None).unwrap(), BOOTSTRAP_NAME);
        assert_eq!(ca_hint(BOOTSTRAP_NAME).unwrap(), None);
    }

    #[test]
    fn unknown_malformed_issued_and_noncanonical_names_are_not_ca_routes() {
        let key = "a".repeat(64);
        let valid = ca_name(Some(&key)).unwrap();
        for name in [
            String::new(),
            "other".into(),
            format!("{key}.ca.nodekit"),
            format!("{valid}."),
            valid.to_uppercase(),
            format!("extra.{valid}"),
            valid.replace(".ca.", ".issued."),
            valid.replace('a', "g"),
            format!("{key}.nodekit"),
        ] {
            assert!(ca_hint(&name).is_err(), "{name}");
        }
        for id in [
            String::new(),
            "a".repeat(63),
            "A".repeat(64),
            "z".repeat(64),
        ] {
            assert!(ca_name(Some(&id)).is_err());
        }
    }
}

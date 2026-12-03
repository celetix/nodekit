mod mrtd;
mod rtmr;

pub use mrtd::Mrtd;
pub use rtmr::Rtmr;

use std::{path::Path, sync::Arc};

use dcap_qvl::{QuoteClaims, QuoteCollateralV3, QuotePolicy, TcbStatus, verify::QuoteVerifier};

use super::{Evidence, SLOT, Tsm, VERIFICATION, blocking, check_configuration, now, permit};

/// Complete independently derived expected TDX measurements, not quote claims.
/// No default, optional fields or partial-match mode: all five values are required.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Measurements {
    pub mrtd: [u8; 48],
    pub rtmr: [[u8; 48]; 4],
}

/// Generates TDX DCAP quotes through the pre-provisioned Linux TSM slot.
pub struct Attester {
    tsm: Tsm,
}

impl crate::Attester for Attester {
    /// Opens the existing slot; never creates configfs objects or changes privileges.
    ///
    /// # Errors
    /// Returns an error if the slot is missing, inaccessible, or not `tdx_guest`.
    fn open() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self {
            tsm: Tsm::open(Path::new(SLOT), "tdx_guest")?,
        })
    }

    /// Issues a quote bound to the supplied 64 bytes.
    ///
    /// # Errors
    /// Fails on busy capacity, TSM errors, malformed output or a binding mismatch.
    async fn attest(
        &self,
        data: [u8; 64],
    ) -> Result<Evidence, Box<dyn std::error::Error + Send + Sync>> {
        let mut evidence = self.tsm.attest(data).await?;
        evidence.report = normalize_report(evidence.report, data)?;
        Ok(evidence)
    }
}

/// Offline TDX verification. Successful verification is not image approval.
///
/// Uses caller-provisioned root DER and DCAP collateral JSON. Neither the root
/// nor the verification clock may be chosen by the evidence sender. No HTTP
/// client, default PCCS, automatic trust discovery or collateral fetching runs.
pub struct Verifier {
    root: Arc<[u8]>,
    collateral: Arc<QuoteCollateralV3>,
}

/// Cryptographically authenticated quote, NOT measured-boot or image approval.
/// Only the verifier can construct this value. Platform policy must still check
/// MRTD, every RTMR, executable inputs, attributes, TCB status and identity.
///
/// ```compile_fail
/// use attestation::tdx::AuthenticatedQuote;
/// fn forge(claims: dcap_qvl::QuoteClaims) -> AuthenticatedQuote {
///     AuthenticatedQuote { claims }
/// }
/// ```
pub struct AuthenticatedQuote {
    claims: QuoteClaims,
}

impl AuthenticatedQuote {
    #[must_use]
    pub fn claims(&self) -> &QuoteClaims {
        &self.claims
    }
}

impl Verifier {
    /// Bound the native parser and check REPORTDATA before collateral lookup.
    /// This is framing/binding validation, NOT cryptographic authentication.
    ///
    /// # Errors
    /// Rejects malformed native framing, auxiliary data and binding mismatches.
    pub fn check_evidence(
        evidence: &Evidence,
        expected: [u8; 64],
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        evidence.check_bounds()?;
        let (end, data) = quote_layout(&evidence.report)?;
        if end != evidence.report.len() || !evidence.auxiliary.is_empty() {
            return Err("TDX evidence must contain exactly one quote and no auxiliary data".into());
        }
        if data != expected {
            return Err("TDX REPORTDATA mismatch".into());
        }
        Ok(())
    }

    /// Authenticate a quote and REPORTDATA using the current verifier clock.
    /// This is the explicit cryptographic boundary for provider-owned log policy;
    /// it does not replace the all-measurement `Verifier::verify` contract.
    ///
    /// # Errors
    /// Rejects invalid framing, auxiliary data, binding, signatures, collateral,
    /// revoked TCB and unavailable workers. It performs NO measurement approval.
    pub async fn authenticate(
        &self,
        evidence: &Evidence,
        expected: [u8; 64],
    ) -> Result<AuthenticatedQuote, Box<dyn std::error::Error + Send + Sync>> {
        self.authenticate_with_time(evidence, expected, None).await
    }

    /// Authenticate with an explicitly trusted evaluation time (Unix seconds).
    /// The evidence sender must never select this clock. Historical evaluation
    /// is not proof of present freshness or permission to issue a certificate.
    ///
    /// # Errors
    /// Same authentication failures as `authenticate`, evaluated at `time`.
    pub async fn authenticate_at(
        &self,
        evidence: &Evidence,
        expected: [u8; 64],
        time: u64,
    ) -> Result<AuthenticatedQuote, Box<dyn std::error::Error + Send + Sync>> {
        self.authenticate_with_time(evidence, expected, Some(time))
            .await
    }

    async fn authenticate_with_time(
        &self,
        evidence: &Evidence,
        expected: [u8; 64],
        time: Option<u64>,
    ) -> Result<AuthenticatedQuote, Box<dyn std::error::Error + Send + Sync>> {
        Self::check_evidence(evidence, expected)?;
        let permit = permit(&VERIFICATION)?;
        let root = Arc::clone(&self.root);
        let collateral = Arc::clone(&self.collateral);
        let quote = evidence.report.clone();
        blocking(permit, move || {
            authenticate_at(
                &root,
                &collateral,
                &quote,
                expected,
                time.map_or_else(now, Ok)?,
            )
        })
        .await
    }
}

impl crate::Verifier for Verifier {
    type Measurements = Measurements;
    type Claims = QuoteClaims;

    /// Loads trust-root DER and serialized `dcap_qvl::QuoteCollateralV3` JSON.
    ///
    /// # Errors
    /// Fails on empty/oversized configuration or malformed collateral JSON.
    /// Root and collateral authenticity/validity are checked on every verify.
    fn new(
        trust: &[u8],
        collateral: &[u8],
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        check_configuration(trust, collateral)?;
        Ok(Self {
            root: trust.into(),
            collateral: Arc::new(serde_json::from_slice(collateral)?),
        })
    }

    /// Verifies the quote, collateral, time validity, expected REPORTDATA and
    /// every expected measurement. Expectations must be independently approved,
    /// never copied from the received evidence.
    ///
    /// Debug/service-TD attributes and non-revoked TCB status remain visible in
    /// the claims. The service must approve those and identity.
    ///
    /// # Errors
    /// Rejects malformed/non-TDX evidence, bad signatures, revoked/expired
    /// collateral, revoked TCB, mismatched binding, clock or worker errors.
    async fn verify<'a>(
        &'a self,
        evidence: &'a Evidence,
        expected: [u8; 64],
        expected_measurements: &'a Self::Measurements,
    ) -> Result<Self::Claims, Box<dyn std::error::Error + Send + Sync>> {
        evidence.check_bounds()?;
        let (end, data) = quote_layout(&evidence.report)?;
        if end != evidence.report.len() || !evidence.auxiliary.is_empty() {
            return Err("TDX evidence must contain exactly one quote and no auxiliary data".into());
        }
        if data != expected {
            return Err("TDX REPORTDATA mismatch".into());
        }

        let permit = permit(&VERIFICATION)?;
        let root = Arc::clone(&self.root);
        let collateral = Arc::clone(&self.collateral);
        let quote = evidence.report.clone();
        let measurements = expected_measurements.clone();
        blocking(permit, move || {
            verify_at(&root, &collateral, &quote, expected, &measurements, now()?)
        })
        .await
    }
}

fn verify_at(
    root: &[u8],
    collateral: &QuoteCollateralV3,
    quote: &[u8],
    expected: [u8; 64],
    expected_measurements: &Measurements,
    time: u64,
) -> Result<QuoteClaims, Box<dyn std::error::Error + Send + Sync>> {
    let authenticated = authenticate_at(root, collateral, quote, expected, time)?;
    let claims = authenticated.claims;
    let report = claims.report.as_td10().ok_or("expected TDX report")?;
    if report.mr_td != expected_measurements.mrtd {
        return Err("TDX MRTD mismatch".into());
    }
    if let Some(index) = [report.rt_mr0, report.rt_mr1, report.rt_mr2, report.rt_mr3]
        .iter()
        .zip(&expected_measurements.rtmr)
        .position(|(actual, expected)| actual != expected)
    {
        return Err(format!("TDX RTMR{index} mismatch").into());
    }
    Ok(claims)
}

fn authenticate_at(
    root: &[u8],
    collateral: &QuoteCollateralV3,
    quote: &[u8],
    expected: [u8; 64],
    time: u64,
) -> Result<AuthenticatedQuote, Box<dyn std::error::Error + Send + Sync>> {
    let (end, data) = quote_layout(quote)?;
    if end != quote.len() || data != expected {
        return Err("TDX framing or REPORTDATA mismatch".into());
    }
    let claims = QuoteVerifier::new(root.to_vec())
        .allow_debug(true)
        .allow_service_td(true)
        .verify_with_policy(quote, collateral, time, &QuotePolicy::claims_only(time))?;
    let report = claims.report.as_td10().ok_or("expected TDX report")?;
    if report.report_data != expected {
        return Err("verified TDX REPORTDATA mismatch".into());
    }
    if claims.tcb.status == TcbStatus::Revoked {
        return Err("TDX TCB revoked".into());
    }
    if time < claims.latest_issue_date || time >= claims.earliest_expiration_date {
        return Err("TDX collateral is not currently valid".into());
    }
    Ok(AuthenticatedQuote { claims })
}

fn normalize_report(
    mut bytes: Vec<u8>,
    expected: [u8; 64],
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let (end, data) = quote_layout(&bytes)?;
    // Trim only the zero-filled TSM transport allocation AFTER parsing the
    // declared native quote length, never by searching for trailing zeroes.
    if bytes[end..].iter().any(|&byte| byte != 0) || data != expected {
        return Err("invalid TDX transport padding or REPORTDATA".into());
    }
    bytes.truncate(end);
    Ok(bytes)
}

// Native Intel quote framing only; this is NOT cryptographic verification.
// V4 has a fixed 584-byte body. V5 explicitly carries body type and size.
fn quote_layout(
    bytes: &[u8],
) -> Result<(usize, [u8; 64]), Box<dyn std::error::Error + Send + Sync>> {
    if bytes.len() < 48 {
        return Err("truncated TDX quote header".into());
    }
    if u16::from_le_bytes(bytes[2..4].try_into()?) != 2
        || u32::from_le_bytes(bytes[4..8].try_into()?) != 0x81
    {
        return Err("unsupported TDX quote key or TEE type".into());
    }
    let (body_start, body_length) = match u16::from_le_bytes(bytes[..2].try_into()?) {
        4 => (48, 584),
        5 if bytes.len() >= 54 => {
            let kind = u16::from_le_bytes(bytes[48..50].try_into()?);
            let length = u32::from_le_bytes(bytes[50..54].try_into()?);
            match (kind, length) {
                (2, 584) => (54, 584),
                (3, 648) => (54, 648),
                _ => return Err("unsupported TDX quote v5 body".into()),
            }
        }
        _ => return Err("unsupported or truncated TDX quote version".into()),
    };
    let signature_offset = body_start + body_length;
    let signature_size = bytes
        .get(signature_offset..signature_offset + 4)
        .ok_or("truncated TDX signature length")?;
    let signature_length = usize::try_from(u32::from_le_bytes(signature_size.try_into()?))?;
    let end = (signature_offset + 4)
        .checked_add(signature_length)
        .filter(|&end| end <= bytes.len())
        .ok_or("truncated TDX signature data")?;
    if signature_length == 0 {
        return Err("empty TDX signature data".into());
    }
    check_auth_data(&bytes[signature_offset + 4..end])?;
    Ok((end, bytes[body_start + 520..body_start + 584].try_into()?))
}

fn check_auth_data(bytes: &[u8]) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // V4/V5: signature[64], attestation key[64], QE certification type/size,
    // then QE report[384], signature[64], auth-data size/data and PCK cert data.
    // Check every nested extent before handing lengths to an allocating decoder.
    let outer = bytes
        .get(128..134)
        .ok_or("truncated TDX certification header")?;
    if u16::from_le_bytes(outer[..2].try_into()?) != 6
        || usize::try_from(u32::from_le_bytes(outer[2..].try_into()?))? != bytes.len() - 134
    {
        return Err("invalid TDX QE certification extent".into());
    }
    let qe = &bytes[134..];
    let auth_size = qe
        .get(448..450)
        .ok_or("truncated TDX QE authentication size")?;
    let cert_start = 450 + usize::from(u16::from_le_bytes(auth_size.try_into()?));
    let cert_size = qe
        .get(cert_start + 2..cert_start + 6)
        .ok_or("truncated TDX PCK certification header")?;
    let cert_size = usize::try_from(u32::from_le_bytes(cert_size.try_into()?))?;
    if (cert_start + 6).checked_add(cert_size) != Some(qe.len()) {
        return Err("invalid TDX PCK certification extent".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Verifier as _;

    const QUOTE: &[u8] = include_bytes!("../../tests/fixtures/attestation/tdx-quote.bin");
    const ROOT: &[u8] = include_bytes!("../../tests/fixtures/attestation/intel-root.der");
    const COLLATERAL: &[u8] =
        include_bytes!("../../tests/fixtures/attestation/tdx-collateral.json");
    // Historical vendor fixture evaluation, not a current freshness claim.
    const TIME: u64 = 1_750_377_600;

    // Expectations for the fixed vendor fixture only, never the evidence under
    // test. Production callers must reconstruct their own approved expectations.
    fn fixture_measurements() -> Measurements {
        Measurements {
            mrtd: QUOTE[184..232].try_into().unwrap(),
            rtmr: std::array::from_fn(|i| QUOTE[376 + i * 48..424 + i * 48].try_into().unwrap()),
        }
    }

    #[test]
    fn authentic_quote_rejects_each_incorrect_expected_measurement() {
        let collateral = serde_json::from_slice(COLLATERAL).unwrap();
        let (_, data) = quote_layout(QUOTE).unwrap();
        for field in 0..5 {
            for byte in [0, 47] {
                let mut expected = fixture_measurements();
                let label = if field == 0 {
                    expected.mrtd[byte] ^= 1;
                    "TDX MRTD mismatch".to_owned()
                } else {
                    expected.rtmr[field - 1][byte] ^= 1;
                    format!("TDX RTMR{} mismatch", field - 1)
                };
                let error = verify_at(ROOT, &collateral, QUOTE, data, &expected, TIME).unwrap_err();
                assert_eq!(error.to_string(), label);
            }
        }
    }

    #[test]
    fn authentic_vendor_fixture_returns_claims_not_image_approval() {
        let collateral = serde_json::from_slice(COLLATERAL).unwrap();
        let (_, expected) = quote_layout(QUOTE).unwrap();
        let claims = verify_at(
            ROOT,
            &collateral,
            QUOTE,
            expected,
            &fixture_measurements(),
            TIME,
        )
        .unwrap();
        assert_eq!(claims.tee_type, 0x81);
        assert_eq!(claims.report.as_td10().unwrap().report_data, expected);
    }

    #[test]
    fn matching_forged_measurement_does_not_bypass_quote_authentication() {
        let collateral = serde_json::from_slice(COLLATERAL).unwrap();
        let (_, data) = quote_layout(QUOTE).unwrap();
        let mut quote = QUOTE.to_vec();
        let mut expected = fixture_measurements();
        quote[184] ^= 1;
        expected.mrtd[0] ^= 1;
        let error = verify_at(ROOT, &collateral, &quote, data, &expected, TIME).unwrap_err();
        assert_ne!(error.to_string(), "TDX MRTD mismatch");
    }

    #[test]
    fn v5_fixture_without_a_matching_tcb_level_is_rejected() {
        let quote = include_bytes!("../../tests/fixtures/attestation/tdx-v5-quote.bin");
        let collateral = serde_json::from_slice(include_bytes!(
            "../../tests/fixtures/attestation/tdx-v5-collateral.json"
        ))
        .unwrap();
        let (end, expected) = quote_layout(quote).unwrap();
        assert_eq!(end, quote.len());
        let error = verify_at(
            ROOT,
            &collateral,
            quote,
            expected,
            &fixture_measurements(),
            1_771_459_200,
        )
        .unwrap_err();
        assert!(error.to_string().contains("No matching TCB level"));
    }

    #[test]
    fn native_framing_checks_versions_sizes_types_and_truncation() {
        let (end, _) = quote_layout(QUOTE).unwrap();
        assert_eq!(end, QUOTE.len());
        for length in [0, 47, 48, 631, 635, QUOTE.len() - 1] {
            assert!(quote_layout(&QUOTE[..length]).is_err());
        }
        for offset in [0, 2, 4] {
            let mut changed = QUOTE.to_vec();
            changed[offset] ^= 0x80;
            assert!(quote_layout(&changed).is_err());
        }
        let mut changed = QUOTE.to_vec();
        changed[632..636].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(quote_layout(&changed).is_err());
        changed[632..636].copy_from_slice(&0_u32.to_le_bytes());
        assert!(quote_layout(&changed).is_err());
    }

    #[test]
    fn nested_authentication_lengths_cannot_hide_trailing_bytes_or_large_allocations() {
        let mut bytes = QUOTE.to_vec();
        bytes.push(0);
        let length = u32::from_le_bytes(bytes[632..636].try_into().unwrap()) + 1;
        bytes[632..636].copy_from_slice(&length.to_le_bytes());
        assert!(quote_layout(&bytes).is_err());
        let outer_size = 636 + 130;
        let length = u32::from_le_bytes(bytes[outer_size..outer_size + 4].try_into().unwrap()) + 1;
        bytes[outer_size..outer_size + 4].copy_from_slice(&length.to_le_bytes());
        assert!(quote_layout(&bytes).is_err());
        for offset in [outer_size, 636 + 134 + 448] {
            let mut bytes = QUOTE.to_vec();
            bytes[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(quote_layout(&bytes).is_err());
        }
    }

    #[test]
    fn tsm_padding_is_removed_only_at_the_declared_quote_boundary() {
        let buffer = include_bytes!("../../tests/fixtures/attestation/tdx-buffer.bin");
        let (_, expected) = quote_layout(buffer).unwrap();
        assert_eq!(normalize_report(buffer.to_vec(), expected).unwrap(), QUOTE);
        let mut changed = buffer.to_vec();
        *changed.last_mut().unwrap() = 1;
        assert!(normalize_report(changed, expected).is_err());
        let mut wrong = expected;
        wrong[0] ^= 1;
        assert!(normalize_report(buffer.to_vec(), wrong).is_err());
    }

    #[test]
    fn v5_framing_uses_declared_body_type_and_length() {
        for (kind, length) in [(2_u16, 584_u32), (3, 648)] {
            let mut bytes = QUOTE[..48].to_vec();
            bytes[..2].copy_from_slice(&5_u16.to_le_bytes());
            bytes.extend(kind.to_le_bytes());
            bytes.extend(length.to_le_bytes());
            bytes.extend(&QUOTE[48..632]);
            bytes.resize(54 + usize::try_from(length).unwrap(), 0);
            bytes.extend(&QUOTE[632..]);
            assert_eq!(quote_layout(&bytes).unwrap().0, bytes.len());
            bytes[50] ^= 1;
            assert!(quote_layout(&bytes).is_err());
        }
    }

    #[test]
    fn signatures_roots_bindings_and_collateral_time_are_checked() {
        let collateral: QuoteCollateralV3 = serde_json::from_slice(COLLATERAL).unwrap();
        let (_, expected) = quote_layout(QUOTE).unwrap();
        let mut wrong = expected;
        wrong[0] ^= 1;
        assert!(
            verify_at(
                ROOT,
                &collateral,
                QUOTE,
                wrong,
                &fixture_measurements(),
                TIME
            )
            .is_err()
        );
        for offset in [80, 568, 636] {
            let mut quote = QUOTE.to_vec();
            quote[offset] ^= 1;
            let (_, data) = quote_layout(&quote).unwrap();
            assert!(
                verify_at(
                    ROOT,
                    &collateral,
                    &quote,
                    data,
                    &fixture_measurements(),
                    TIME
                )
                .is_err()
            );
        }
        let root = include_bytes!("../../tests/fixtures/attestation/snp-milan-root.der");
        assert!(
            verify_at(
                root,
                &collateral,
                QUOTE,
                expected,
                &fixture_measurements(),
                TIME
            )
            .is_err()
        );
        let measurements = fixture_measurements();
        let mut bad = collateral.clone();
        bad.tcb_info_signature[0] ^= 1;
        assert!(verify_at(ROOT, &bad, QUOTE, expected, &measurements, TIME).is_err());
        let mut bad = collateral.clone();
        bad.pck_crl[30] ^= 1;
        assert!(verify_at(ROOT, &bad, QUOTE, expected, &measurements, TIME).is_err());
        assert!(verify_at(ROOT, &collateral, QUOTE, expected, &measurements, 0).is_err());
        assert!(
            verify_at(
                ROOT,
                &collateral,
                QUOTE,
                expected,
                &measurements,
                TIME + 366 * 86400
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn public_api_rejects_binding_mismatch_trailing_data_and_oversized_inputs() {
        let verifier = Verifier::new(ROOT, COLLATERAL).unwrap();
        let (_, mut expected) = quote_layout(QUOTE).unwrap();
        expected[0] ^= 1;
        let mut evidence = Evidence {
            report: QUOTE.to_vec(),
            auxiliary: Vec::new(),
        };
        let measurements = fixture_measurements();
        assert!(
            verifier
                .verify(&evidence, expected, &measurements)
                .await
                .is_err()
        );
        expected[0] ^= 1;
        evidence.report.push(0);
        assert!(
            verifier
                .verify(&evidence, expected, &measurements)
                .await
                .is_err()
        );
        evidence.report.pop();
        evidence.auxiliary.push(0);
        assert!(
            verifier
                .verify(&evidence, expected, &measurements)
                .await
                .is_err()
        );
        evidence.report.resize(super::super::MAX_REPORT + 1, 0);
        assert!(
            verifier
                .verify(&evidence, expected, &measurements)
                .await
                .is_err()
        );
        assert!(Verifier::new(&[], COLLATERAL).is_err());
        assert!(Verifier::new(ROOT, b"{}").is_err());
        assert!(Verifier::new(ROOT, &vec![0; super::super::MAX_COLLATERAL + 1]).is_err());
    }
}

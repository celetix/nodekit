use std::{cmp::Ordering, path::Path, sync::Arc};

use openssl::{
    asn1::Asn1Time,
    x509::{CrlStatus, X509, X509Crl},
};
use serde::Deserialize;
use tee_attestation_verification_lib::{
    AttestationReport,
    snp::{
        report::TryFromBytes,
        verify::{ChainVerification, sync::verify_attestation},
    },
};
use x509_parser::{parse_x509_crl, signature_algorithm::SignatureAlgorithm};

use super::{Evidence, SLOT, Tsm, VERIFICATION, blocking, check_configuration, now, permit};

/// Generates signed SNP reports through an existing Linux TSM slot.
pub struct Attester {
    tsm: Tsm,
}

impl crate::Attester for Attester {
    /// Opens the existing `sev_guest` slot, including its read-only VMPL setting.
    ///
    /// # Errors
    /// Fails if the provider, attributes or privilege level are unavailable.
    fn open() -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self {
            tsm: Tsm::open(Path::new(SLOT), "sev_guest")?,
        })
    }

    /// Issues a native SNP report. Auxiliary certificates remain untrusted.
    ///
    /// # Errors
    /// Fails on busy capacity, TSM errors, unsupported output or binding mismatch.
    async fn attest(
        &self,
        data: [u8; 64],
    ) -> Result<Evidence, Box<dyn std::error::Error + Send + Sync>> {
        let evidence = self.tsm.attest(data).await?;
        let report = parse_report(&evidence.report)?;
        if report.report_data != data || Some(report.vmpl.get()) != self.tsm.privlevel {
            return Err("TSM SNP REPORTDATA or VMPL mismatch".into());
        }
        Ok(evidence)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collateral {
    ask: String,
    vcek: String,
    // DER bytes as a JSON integer array. This is the AMD ARK-issued CRL,
    // used to check the ASK. Never treat an unsigned freshness timestamp as CRL.
    ark_crl: Vec<u8>,
}

struct Certificates {
    root: X509,
    ask: X509,
    vcek: X509,
    crl: X509Crl,
}

/// Independently derived expected SNP launch measurement, not report claims.
/// No default or optional/partial-match mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Measurements {
    pub measurement: [u8; 48],
}

/// Offline SNP verification using pinned AMD roots and explicit collateral.
///
/// The initial profile supports VCEK-signed report versions 3, 4 and 5. VLEK,
/// masked chip IDs and legacy reports without CPU-generation identity fail
/// closed. Minimum TCB, guest policy, VMPL and image approval belong to callers.
pub struct Verifier {
    certificates: Arc<Certificates>,
}

impl crate::Verifier for Verifier {
    type Measurements = Measurements;
    type Claims = AttestationReport;

    /// Loads trusted ARK DER and JSON `{ask, vcek, ark_crl}` collateral.
    ///
    /// `ask` and `vcek` are PEM certificates; `ark_crl` is a DER byte array.
    /// The ARK must come from trusted configuration, never the peer's auxblob.
    ///
    /// # Errors
    /// Fails on malformed/oversized inputs, a non-self-signed root, or an
    /// invalid, scoped, delta or unsupported critical-extension CRL.
    fn new(
        trust: &[u8],
        collateral: &[u8],
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        check_configuration(trust, collateral)?;
        let collateral: Collateral = serde_json::from_slice(collateral)?;
        let root = X509::from_der(trust)?;
        let key = root.public_key()?;
        if root.to_der()? != trust
            || root.issuer_name().to_der()? != root.subject_name().to_der()?
            || !root.verify(&key)?
        {
            return Err("invalid SNP trust root".into());
        }
        let ask = single_certificate(collateral.ask.as_bytes())?;
        let vcek = single_certificate(collateral.vcek.as_bytes())?;
        let (remaining, parsed) =
            parse_x509_crl(&collateral.ark_crl).map_err(|_| "malformed SNP ARK CRL")?;
        if !remaining.is_empty()
            || parsed.extensions().iter().any(|extension| {
                extension.critical
                    || matches!(
                        extension.oid.to_id_string().as_str(),
                        "2.5.29.27" | "2.5.29.28"
                    )
            })
            || parsed.iter_revoked_certificates().any(|entry| {
                entry.extensions().iter().any(|extension| {
                    extension.critical || extension.oid.to_id_string() == "2.5.29.29"
                })
            })
        {
            return Err("unsupported SNP ARK CRL format or scope".into());
        }
        let algorithm = &parsed.signature_algorithm;
        let strong_signature = match algorithm.algorithm.to_id_string().as_str() {
            "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => true, // SHA-384 RSA/ECDSA
            "1.2.840.113549.1.1.10" => {
                let SignatureAlgorithm::RSASSA_PSS(parameters) =
                    SignatureAlgorithm::try_from(algorithm)?
                else {
                    return Err("invalid SNP ARK CRL signature parameters".into());
                };
                let mask = parameters.mask_gen_algorithm()?;
                parameters.hash_algorithm_oid().to_id_string() == "2.16.840.1.101.3.4.2.2"
                    && mask.mgf.to_id_string() == "1.2.840.113549.1.1.8"
                    && mask.hash.to_id_string() == "2.16.840.1.101.3.4.2.2"
                    && parameters.salt_length() == 48
                    && parameters.trailer_field() == 1
            }
            _ => false,
        };
        if !strong_signature || algorithm != &parsed.tbs_cert_list.signature {
            return Err("unsupported SNP ARK CRL signature algorithm".into());
        }
        let crl = X509Crl::from_der(&collateral.ark_crl)?;
        if crl.issuer_name().to_der()? != root.subject_name().to_der()? || !crl.verify(&key)? {
            return Err("SNP ARK CRL issuer/signature mismatch".into());
        }
        Ok(Self {
            certificates: Arc::new(Certificates {
                root,
                ask,
                vcek,
                crl,
            }),
        })
    }

    /// Authenticates the report and its expected REPORTDATA with current collateral,
    /// then requires the independently approved expected launch measurement.
    /// Never derive that expectation from the received evidence.
    ///
    /// The vendor engine checks AMD root pinning, certificate validity/chain,
    /// report signature, VCEK hardware ID and reported-TCB extensions. This module
    /// additionally checks the ARK CRL's validity and ASK revocation. VCEK TCB
    /// retirement is not represented by that CRL: callers must appraise TCB.
    ///
    /// # Errors
    /// Fails on unsupported/malformed evidence, mismatched binding, invalid
    /// certificates, report signature, expired CRL, revocation or worker errors.
    async fn verify<'a>(
        &'a self,
        evidence: &'a Evidence,
        expected: [u8; 64],
        expected_measurements: &'a Self::Measurements,
    ) -> Result<Self::Claims, Box<dyn std::error::Error + Send + Sync>> {
        self.verify_with_crl_time(evidence, expected, expected_measurements, None)
            .await
    }
}

impl Verifier {
    // Only the CRL time is injectable here for historical offline fixtures.
    // The vendor certificate engine independently checks the real local clock.
    async fn verify_with_crl_time(
        &self,
        evidence: &Evidence,
        expected: [u8; 64],
        expected_measurements: &Measurements,
        crl_time: Option<u64>,
    ) -> Result<AttestationReport, Box<dyn std::error::Error + Send + Sync>> {
        evidence.check_bounds()?;
        let report = parse_report(&evidence.report)?;
        if report.report_data != expected {
            return Err("SNP REPORTDATA mismatch".into());
        }
        let permit = permit(&VERIFICATION)?;
        let certificates = Arc::clone(&self.certificates);
        let measurements = expected_measurements.clone();
        blocking(permit, move || {
            certificates.check_revocation(crl_time.map_or_else(now, Ok)?)?;
            verify_attestation(
                &report,
                &certificates.vcek,
                &ChainVerification::WithProvidedArk {
                    ask: &certificates.ask,
                    ark: &certificates.root,
                },
            )?;
            if report.measurement != measurements.measurement {
                return Err("SNP MEASUREMENT mismatch".into());
            }
            Ok(report)
        })
        .await
    }
}

impl Certificates {
    fn check_revocation(&self, time: u64) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let time = Asn1Time::from_unix(i64::try_from(time)?)?;
        let next = self
            .crl
            .next_update()
            .ok_or("SNP ARK CRL lacks nextUpdate")?;
        if self.crl.last_update().compare(&time)? == Ordering::Greater
            || next.compare(&time)? != Ordering::Greater
        {
            return Err("SNP ARK CRL is not currently valid".into());
        }
        if !matches!(self.crl.get_by_cert(&self.ask), CrlStatus::NotRevoked)
            || !matches!(self.crl.get_by_cert(&self.root), CrlStatus::NotRevoked)
        {
            return Err("SNP CA certificate revoked".into());
        }
        Ok(())
    }
}

fn single_certificate(bytes: &[u8]) -> Result<X509, Box<dyn std::error::Error + Send + Sync>> {
    let mut certificates = X509::stack_from_pem(bytes)?;
    if certificates.len() != 1 {
        return Err("expected exactly one SNP collateral certificate".into());
    }
    certificates
        .pop()
        .ok_or_else(|| "missing SNP certificate".into())
}

fn parse_report(
    bytes: &[u8],
) -> Result<AttestationReport, Box<dyn std::error::Error + Send + Sync>> {
    let report = AttestationReport::try_read_from_bytes(bytes)
        .map_err(|_| "SNP report must be exactly 1184 bytes")?;
    if !matches!(report.version.get(), 3..=5)
        || report.signature_algo.get() != 1
        || report.vmpl.get() > 3
        || report.flags.get() & !1 != 0
    {
        return Err("unsupported SNP report version, signature, VMPL or signing key".into());
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use openssl::{
        asn1::{Asn1Object, Asn1OctetString},
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        x509::{X509CrlBuilder, X509Extension, X509NameBuilder, X509RevokedBuilder},
    };

    use super::*;
    use crate::Verifier as _;

    // CRL evaluation at fixture collection time, not a live freshness claim.
    const CRL_TIME: u64 = 1_794_506_400;
    const ROOT: &[u8] = include_bytes!("../tests/fixtures/attestation/snp-milan-root.der");
    const COLLATERAL: &[u8] =
        include_bytes!("../tests/fixtures/attestation/snp-milan-collateral.json");
    const REPORT: &[u8] =
        include_bytes!("../tests/fixtures/attestation/snp-milan-attestation_report.bin");

    #[tokio::test]
    async fn authentic_milan_genoa_and_turin_reports_verify_without_authorizing_an_image() {
        for (root, collateral, raw) in [
            (ROOT, COLLATERAL, REPORT),
            (
                include_bytes!("../tests/fixtures/attestation/snp-genoa-root.der").as_slice(),
                include_bytes!("../tests/fixtures/attestation/snp-genoa-collateral.json")
                    .as_slice(),
                include_bytes!("../tests/fixtures/attestation/snp-genoa-attestation_report.bin")
                    .as_slice(),
            ),
            (
                include_bytes!("../tests/fixtures/attestation/snp-turin-root.der").as_slice(),
                include_bytes!("../tests/fixtures/attestation/snp-turin-collateral.json")
                    .as_slice(),
                include_bytes!("../tests/fixtures/attestation/snp-turin-attestation_report.bin")
                    .as_slice(),
            ),
        ] {
            let verifier = Verifier::new(root, collateral).unwrap();
            let evidence = Evidence {
                report: raw.to_vec(),
                auxiliary: Vec::new(),
            };
            // Fixed vendor fixture expectations, not a production derivation.
            let fixed = parse_report(raw).unwrap();
            let expected = fixed.report_data;
            let measurements = Measurements {
                measurement: fixed.measurement,
            };
            let claims = verifier
                .verify_with_crl_time(&evidence, expected, &measurements, Some(CRL_TIME))
                .await
                .unwrap();
            assert_eq!(claims.report_data, expected);
            assert_eq!(claims.measurement, parse_report(raw).unwrap().measurement);
        }
    }

    #[tokio::test]
    async fn authentic_report_rejects_incorrect_expected_measurement() {
        let verifier = Verifier::new(ROOT, COLLATERAL).unwrap();
        let fixed = parse_report(REPORT).unwrap();
        let evidence = Evidence {
            report: REPORT.to_vec(),
            auxiliary: Vec::new(),
        };
        for byte in [0, 47] {
            let mut expected = Measurements {
                measurement: fixed.measurement,
            };
            expected.measurement[byte] ^= 1;
            let error = verifier
                .verify_with_crl_time(&evidence, fixed.report_data, &expected, Some(CRL_TIME))
                .await
                .unwrap_err();
            assert_eq!(error.to_string(), "SNP MEASUREMENT mismatch");
        }
    }

    #[tokio::test]
    async fn matching_forged_measurement_does_not_bypass_report_authentication() {
        let verifier = Verifier::new(ROOT, COLLATERAL).unwrap();
        let fixed = parse_report(REPORT).unwrap();
        let mut evidence = Evidence {
            report: REPORT.to_vec(),
            auxiliary: Vec::new(),
        };
        let mut expected = Measurements {
            measurement: fixed.measurement,
        };
        evidence.report[0x90] ^= 1;
        expected.measurement[0] ^= 1;
        let error = verifier
            .verify_with_crl_time(&evidence, fixed.report_data, &expected, Some(CRL_TIME))
            .await
            .unwrap_err();
        assert_ne!(error.to_string(), "SNP MEASUREMENT mismatch");
    }

    #[test]
    fn openssl_constructors_and_shared_crl_reads_are_thread_safe() {
        let verifier = Verifier::new(ROOT, COLLATERAL).unwrap();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    start.wait();
                    for _ in 0..16 {
                        let local = Verifier::new(ROOT, COLLATERAL).unwrap();
                        local.certificates.check_revocation(CRL_TIME).unwrap();
                        verifier.certificates.check_revocation(CRL_TIME).unwrap();
                    }
                });
            }
        });
    }

    #[test]
    fn unsupported_signers_versions_and_framing_fail_closed() {
        assert!(parse_report(&REPORT[..1183]).is_err());
        let mut extra = REPORT.to_vec();
        extra.push(0);
        assert!(parse_report(&extra).is_err());
        for (offset, value) in [
            (0, 2_u32),
            (0, 6),
            (0x30, 4),
            (0x34, 2),
            (0x48, 2),
            (0x48, 4),
            (0x48, 28),
            (0x48, 32),
        ] {
            let mut changed = REPORT.to_vec();
            changed[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            assert!(parse_report(&changed).is_err());
        }
    }

    #[tokio::test]
    async fn modified_measurements_signatures_chip_ids_tcbs_and_binding_are_rejected() {
        let verifier = Verifier::new(ROOT, COLLATERAL).unwrap();
        let mut evidence = Evidence {
            report: REPORT.to_vec(),
            auxiliary: Vec::new(),
        };
        let fixed = parse_report(REPORT).unwrap();
        let measurements = Measurements {
            measurement: fixed.measurement,
        };
        let mut expected = fixed.report_data;
        expected[0] ^= 1;
        assert!(
            verifier
                .verify(&evidence, expected, &measurements)
                .await
                .is_err()
        );
        expected[0] ^= 1;
        for offset in [0x50, 0x90, 0x180, 0x1a0, 0x2a0] {
            evidence.report[offset] ^= 1;
            let data = parse_report(&evidence.report).unwrap().report_data;
            assert!(
                verifier
                    .verify_with_crl_time(&evidence, data, &measurements, Some(CRL_TIME))
                    .await
                    .is_err()
            );
            evidence.report[offset] ^= 1;
        }
        // Auxiliary certificates are not consulted as roots or replacement collateral.
        evidence.auxiliary = b"attacker supplied root".to_vec();
        assert!(
            verifier
                .verify_with_crl_time(&evidence, expected, &measurements, Some(CRL_TIME))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn bad_root_crl_and_unrelated_vcek_are_rejected() {
        let mut root = ROOT.to_vec();
        let last = root.len() - 1;
        root[last] ^= 1;
        assert!(Verifier::new(&root, COLLATERAL).is_err());
        let mut collateral: serde_json::Value = serde_json::from_slice(COLLATERAL).unwrap();
        let crl = collateral["ark_crl"].as_array_mut().unwrap();
        let last = crl.len() - 1;
        crl[last] = serde_json::json!(crl[last].as_u64().unwrap() ^ 1);
        assert!(Verifier::new(ROOT, &serde_json::to_vec(&collateral).unwrap()).is_err());
        let mut collateral: serde_json::Value = serde_json::from_slice(COLLATERAL).unwrap();
        collateral["vcek"] = serde_json::Value::String(
            include_str!("../tests/fixtures/attestation/snp-genoa-vcek.pem").into(),
        );
        let verifier = Verifier::new(ROOT, &serde_json::to_vec(&collateral).unwrap()).unwrap();
        let evidence = Evidence {
            report: REPORT.to_vec(),
            auxiliary: Vec::new(),
        };
        assert!(
            verifier
                .verify(
                    &evidence,
                    parse_report(REPORT).unwrap().report_data,
                    &Measurements {
                        measurement: parse_report(REPORT).unwrap().measurement
                    }
                )
                .await
                .is_err()
        );
        assert!(Verifier::new(ROOT, b"{}").is_err());
        assert!(Verifier::new(&[], COLLATERAL).is_err());
    }

    fn test_certificates() -> (PKey<openssl::pkey::Private>, X509, X509) {
        let key = PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
        )
        .unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "nodekit test CA").unwrap();
        let name = name.build();
        let cert = |serial: u32| {
            let mut builder = X509::builder().unwrap();
            builder.set_version(2).unwrap();
            builder
                .set_serial_number(&BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap())
                .unwrap();
            builder.set_subject_name(&name).unwrap();
            builder.set_issuer_name(&name).unwrap();
            builder.set_pubkey(&key).unwrap();
            builder
                .set_not_before(&Asn1Time::from_unix(0).unwrap())
                .unwrap();
            builder
                .set_not_after(&Asn1Time::from_unix(2000).unwrap())
                .unwrap();
            builder.sign(&key, MessageDigest::sha384()).unwrap();
            builder.build()
        };
        let root = cert(1);
        let ask = cert(2);
        (key, root, ask)
    }

    #[test]
    fn ark_crl_validity_and_revocation_are_enforced() {
        let (key, root, ask) = test_certificates();
        for mode in [
            "valid",
            "revoked",
            "sha256",
            "delta",
            "critical",
            "entry-critical",
            "entry-issuer",
        ] {
            let mut crl = X509CrlBuilder::new().unwrap();
            crl.set_issuer_name(root.subject_name()).unwrap();
            crl.set_last_update(&Asn1Time::from_unix(100).unwrap())
                .unwrap();
            crl.set_next_update(&Asn1Time::from_unix(200).unwrap())
                .unwrap();
            for (oid, der) in [
                ("2.5.29.35", vec![0x30, 0x03, 0x80, 0x01, 1]),
                ("2.5.29.20", vec![0x02, 0x01, 1]),
            ] {
                crl.append_extension(
                    X509Extension::new_from_der(
                        &Asn1Object::from_str(oid).unwrap(),
                        false,
                        &Asn1OctetString::new_from_bytes(&der).unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap();
            }
            if mode == "revoked" {
                let mut entry = X509RevokedBuilder::new().unwrap();
                entry.set_serial_number(ask.serial_number()).unwrap();
                entry
                    .set_revocation_date(&Asn1Time::from_unix(100).unwrap())
                    .unwrap();
                crl.add_revoked(entry.build()).unwrap();
            }
            if matches!(mode, "entry-critical" | "entry-issuer") {
                // Serial 3 is unrelated to this ASK. Unsupported entry semantics
                // still invalidate the CRL rather than being silently ignored.
                let (oid, critical) = if mode == "entry-critical" {
                    ([0x2a, 3, 4], 0xff)
                } else {
                    ([0x55, 0x1d, 0x1d], 0)
                };
                let mut entry = vec![0x30, 0x25, 0x02, 0x01, 3, 0x17, 0x0d];
                entry.extend_from_slice(b"700101000140Z");
                entry.extend_from_slice(&[0x30, 0x11, 0x30, 0x0f, 0x06, 3]);
                entry.extend_from_slice(&oid);
                entry.extend_from_slice(&[0x01, 1, critical, 0x04, 5, 0x30, 3, 0x82, 1, b'a']);
                crl.add_revoked(openssl::x509::X509Revoked::from_der(&entry).unwrap())
                    .unwrap();
            }
            if matches!(mode, "delta" | "critical") {
                let oid = if mode == "delta" {
                    "2.5.29.27"
                } else {
                    "1.2.3.4"
                };
                crl.append_extension(
                    X509Extension::new_from_der(
                        &Asn1Object::from_str(oid).unwrap(),
                        mode == "critical",
                        &Asn1OctetString::new_from_bytes(&[0x02, 0x01, 1]).unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap();
            }
            let digest = if mode == "sha256" {
                MessageDigest::sha256()
            } else {
                MessageDigest::sha384()
            };
            crl.sign(&key, digest).unwrap();
            let crl = crl.build().unwrap();
            assert!(parse_x509_crl(&crl.to_der().unwrap()).is_ok());
            let collateral = serde_json::to_vec(&serde_json::json!({
                "ask": String::from_utf8(ask.to_pem().unwrap()).unwrap(),
                "vcek": String::from_utf8(ask.to_pem().unwrap()).unwrap(),
                "ark_crl": crl.to_der().unwrap(),
            }))
            .unwrap();
            let verifier = Verifier::new(&root.to_der().unwrap(), &collateral);
            if matches!(
                mode,
                "sha256" | "delta" | "critical" | "entry-critical" | "entry-issuer"
            ) {
                assert!(verifier.is_err());
                continue;
            }
            let verifier = verifier.unwrap();
            assert_eq!(
                verifier.certificates.check_revocation(150).is_ok(),
                mode == "valid"
            );
            assert!(verifier.certificates.check_revocation(99).is_err());
            assert!(verifier.certificates.check_revocation(200).is_err());
        }
    }
}

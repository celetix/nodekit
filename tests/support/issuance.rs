//! Policy/lifecycle fixtures, NOT evidence authentication positives.
use super::*;

fn signer() -> Signer {
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let certificate = Certificate::create_self_signed(&key, true).unwrap();
    let certificates = Arc::new(https::Certificates::new(&key, certificate).unwrap());
    Signer { key, certificates }
}

fn fixture(spki: Vec<u8>) -> Candidate {
    let mut candidate = Candidate {
        received_at: std::time::SystemTime::now(),
        nonce: [7; 32],
        spki,
        expected_report_data: Vec::new(),
        response: EvidenceBody {
            provider: "gcp".into(),
            format: "intel-tdx-v4".into(),
            revision: "a".repeat(40),
            manifest: "fixture".into(),
            report: vec![4, 0, 2, 0, 0x81, 0, 0, 0],
            auxiliary: Vec::new(),
        },
        binding: None,
    };
    candidate.expected_report_data =
        nodekit::attestation::report_data(&candidate.nonce, &candidate.spki).to_vec();
    candidate.binding = Some(LocalBinding {
        kind: "local-image-binding-v1".into(),
        key: "b".repeat(64),
        provider: candidate.response.provider.clone(),
        revision: candidate.response.revision.clone(),
        manifest_sha256: format!(
            "{:x}",
            Sha256::digest(candidate.response.manifest.as_bytes())
        ),
        report_sha256: format!("{:x}", Sha256::digest(&candidate.response.report)),
        report_data: candidate.expected_report_data.clone(),
        service_authorized: false,
        certificate_policy: Some(CertificatePolicy {
            kind: "gcp-certificate-policy-v1".into(),
            not_after: u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp() + 3600)
                .unwrap(),
        }),
    });
    candidate
}

#[test]
fn issuance_requires_current_scope_fresh_binding_and_explicit_certificate_policy() {
    let signer = signer();
    let peer = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let candidate = fixture(peer.subject_public_key_info());
    let slot = Mutex::new(Some(candidate.clone()));
    let active = Mutex::new(true);
    let leaf = signer.issue(&slot, candidate.clone(), &active).unwrap();
    assert_eq!(leaf.leaf.spki(), peer.subject_public_key_info());
    for change in 0..8 {
        let mut changed = candidate.clone();
        match change {
            0 => changed.binding = None,
            1 => changed.binding.as_mut().unwrap().certificate_policy = None,
            2 => {
                changed
                    .binding
                    .as_mut()
                    .unwrap()
                    .certificate_policy
                    .as_mut()
                    .unwrap()
                    .kind = "unapproved".into();
            }
            3 => changed.response.revision = "00000000".into(),
            4 => changed.received_at -= Duration::from_secs(121),
            5 => changed.nonce[0] ^= 1,
            6 => changed.response.report[0] ^= 1,
            7 => changed.response.format = "intel-tdx-v5".into(),
            _ => unreachable!(),
        }
        assert!(signer.issue(&slot, changed, &active).is_err());
    }
    *active.lock().unwrap() = false;
    assert!(signer.issue(&slot, candidate.clone(), &active).is_err());
    *active.lock().unwrap() = true;
    *slot.lock().unwrap() = None;
    assert!(signer.issue(&slot, candidate, &active).is_err());
}

#[test]
fn removal_fences_signing_even_if_a_cancelled_task_refills_its_private_slot() {
    let signer = signer();
    let peer = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let candidate = fixture(peer.subject_public_key_info());
    let node = Node::new("127.0.0.1:443".parse().unwrap());
    let slot = Arc::clone(&node.candidate);
    let active = Arc::clone(&node.active);
    drop(node);
    // Model a task already in its synchronous poll while abort was requested.
    *slot.lock().unwrap() = Some(candidate.clone());
    assert!(signer.issue(&slot, candidate, &active).is_err());
}

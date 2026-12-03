use nodekit::{
    certificate::{self, Certificate},
    https::Certificates,
};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use time::OffsetDateTime;

fn key() -> KeyPair {
    KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

#[test]
fn ca_uses_one_key_for_self_signed_tls_profile_and_leaf_signing() {
    let ca = key();
    let issuer = Certificate::create_self_signed(&ca, true).unwrap();
    assert!(issuer.is_ca());
    assert_eq!(issuer.spki(), ca.subject_public_key_info());
    let node = key();
    let leaf = issuer
        .issue(&ca, &node.subject_public_key_info(), now() + 3600)
        .unwrap();
    assert!(!leaf.is_ca());
    assert_eq!(leaf.spki(), node.subject_public_key_info());
    assert_eq!(leaf.name(), certificate::issuer_sni(issuer.spki()));
    assert!(leaf.not_after() <= now() + certificate::LEAF_SECONDS);
    assert!(
        Certificate::verify_issued(leaf.der(), &issuer, &node.subject_public_key_info(), now())
            .is_ok()
    );
    assert!(Certificate::verify_self_signed(issuer.der(), false, now()).is_err());
    assert!(Certificate::verify_self_signed(leaf.der(), false, now()).is_err());
}

#[test]
fn leaf_lifetime_is_one_day_bounded_by_issuer_and_evidence() {
    assert_eq!(certificate::LEAF_SECONDS, 24 * 60 * 60);
    let ca = key();
    let issuer = Certificate::create_self_signed(&ca, true).unwrap();
    let node = key();
    let spki = node.subject_public_key_info();
    let started = now();

    let leaf = issuer.issue(&ca, &spki, started + 2 * 86400).unwrap();
    assert_eq!(leaf.not_after(), issuer.not_after());
    assert!(leaf.not_after() > started + 23 * 3600);
    assert!(leaf.not_after() <= now() + certificate::LEAF_SECONDS);
    assert!(Certificate::verify_issued(leaf.der(), &issuer, &spki, now()).is_ok());

    let evidence_expiry = started + 12 * 3600;
    let shorter = issuer.issue(&ca, &spki, evidence_expiry).unwrap();
    assert_eq!(shorter.not_after(), evidence_expiry);
    assert!(Certificate::verify_issued(shorter.der(), &issuer, &spki, evidence_expiry).is_err());
    assert!(
        issuer
            .issue(&ca, &spki, started + certificate::RENEW_SECONDS)
            .is_err()
    );
}

#[test]
fn issuer_names_and_authority_ids_are_explicit_without_common_names() {
    use rcgen::{
        BasicConstraints, CertificateParams, DistinguishedName, ExtendedKeyUsagePurpose, IsCa,
        KeyUsagePurpose,
    };
    use x509_parser::{extensions::ParsedExtension, parse_x509_certificate};
    let ca = key();
    let issuer = Certificate::create_self_signed(&ca, true).unwrap();
    let node = key();
    let leaf = issuer
        .issue(&ca, &node.subject_public_key_info(), now() + 3600)
        .unwrap();
    let (_, root) = parse_x509_certificate(issuer.der()).unwrap();
    let (_, parsed) = parse_x509_certificate(leaf.der()).unwrap();
    assert!(root.subject().iter_rdn().next().is_some());
    assert!(root.subject().iter_common_name().next().is_none());
    assert_eq!(parsed.issuer(), root.subject());
    assert!(parsed.subject().iter_rdn().next().is_none());
    assert!(parsed.extensions().iter().any(|extension| matches!(extension.parsed_extension(), ParsedExtension::AuthorityKeyIdentifier(id) if id.key_identifier.is_some())));

    let mut empty = CertificateParams::new(vec!["nodekit".into()]).unwrap();
    empty.distinguished_name = DistinguishedName::new();
    empty.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    empty.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyCertSign,
    ];
    empty.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    empty.not_before = OffsetDateTime::now_utc() - time::Duration::seconds(30);
    empty.not_after = OffsetDateTime::now_utc() + time::Duration::hours(1);
    assert_eq!(
        Certificate::verify_self_signed(empty.self_signed(&ca).unwrap().der(), true, now())
            .unwrap_err()
            .to_string(),
        "invalid issuer constraints"
    );
}

#[test]
#[ignore = "requires the independent OpenSSL command-line verifier"]
fn openssl_strict_chain_and_hostname_interoperate_for_independent_issuers() {
    use std::{fs, process::Command};
    let directory = tempfile::tempdir().unwrap();
    let node = key();
    for index in 0..2 {
        let ca = key();
        let root = Certificate::create_self_signed(&ca, true).unwrap();
        let leaf = root
            .issue(&ca, &node.subject_public_key_info(), now() + 3600)
            .unwrap();
        for (name, der) in [("issuer", root.der()), ("leaf", leaf.der())] {
            let input = directory.path().join(format!("{name}-{index}.der"));
            let output = directory.path().join(format!("{name}-{index}.pem"));
            fs::write(&input, der).unwrap();
            let converted = Command::new("openssl")
                .args(["x509", "-inform", "DER", "-in"])
                .arg(input)
                .arg("-out")
                .arg(output)
                .output()
                .unwrap();
            assert!(
                converted.status.success(),
                "{}",
                String::from_utf8_lossy(&converted.stderr)
            );
        }
        let checked = Command::new("openssl")
            .args([
                "verify",
                "-x509_strict",
                "-check_ss_sig",
                "-no-CApath",
                "-no-CAstore",
                "-trusted",
            ])
            .arg(directory.path().join(format!("issuer-{index}.pem")))
            .args(["-purpose", "sslserver", "-verify_hostname", leaf.name()])
            .arg(directory.path().join(format!("leaf-{index}.pem")))
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "{}",
            String::from_utf8_lossy(&checked.stderr)
        );
    }
    let wrong = Command::new("openssl")
        .args([
            "verify",
            "-x509_strict",
            "-no-CApath",
            "-no-CAstore",
            "-trusted",
        ])
        .arg(directory.path().join("issuer-0.pem"))
        .arg(directory.path().join("leaf-1.pem"))
        .output()
        .unwrap();
    assert!(!wrong.status.success());
}

#[test]
fn names_are_deterministic_dns_safe_and_key_scoped_not_subject_scoped() {
    let a = key();
    let b = key();
    let name = certificate::issuer_sni(&a.subject_public_key_info());
    assert_eq!(name, certificate::issuer_sni(&a.subject_public_key_info()));
    assert_ne!(name, certificate::issuer_sni(&b.subject_public_key_info()));
    assert!(
        name.split('.')
            .all(|label| !label.is_empty() && label.len() <= 63)
    );
    assert_ne!(name, certificate::BOOTSTRAP_NAME);
}

#[test]
fn wrong_private_key_foreign_node_issuer_and_tampering_are_rejected() {
    let ca = key();
    let foreign = key();
    let node = key();
    let issuer = Certificate::create_self_signed(&ca, true).unwrap();
    let other = Certificate::create_self_signed(&foreign, true).unwrap();
    let leaf = issuer
        .issue(&ca, &node.subject_public_key_info(), now() + 3600)
        .unwrap();
    assert!(
        issuer
            .issue(&foreign, &node.subject_public_key_info(), now() + 3600)
            .is_err()
    );
    assert!(
        issuer
            .issue(&ca, &node.subject_public_key_info(), now() + 60)
            .is_err()
    );
    assert!(
        Certificate::verify_issued(
            leaf.der(),
            &issuer,
            &foreign.subject_public_key_info(),
            now()
        )
        .is_err()
    );
    assert!(
        Certificate::verify_issued(leaf.der(), &other, &node.subject_public_key_info(), now())
            .is_err()
    );
    let mut corrupt = leaf.der().to_vec();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(
        Certificate::verify_issued(&corrupt, &issuer, &node.subject_public_key_info(), now())
            .is_err()
    );
    corrupt = issuer.der().to_vec();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(Certificate::verify_self_signed(&corrupt, true, now()).is_err());
}

#[test]
fn expiry_future_trailing_bytes_and_der_limits_fail_closed() {
    let ca = key();
    let issuer = Certificate::create_self_signed(&ca, true).unwrap();
    assert!(Certificate::verify_self_signed(issuer.der(), true, issuer.not_after()).is_err());
    assert!(Certificate::verify_self_signed(issuer.der(), true, issuer.not_before() - 1).is_err());
    let mut trailing = issuer.der().to_vec();
    trailing.push(0);
    assert!(Certificate::verify_self_signed(&trailing, true, now()).is_err());
    assert!(
        Certificate::verify_self_signed(&vec![0; certificate::DER_LIMIT + 1], true, now()).is_err()
    );
    assert!(Certificate::verify_self_signed(&[], true, now()).is_err());
}

#[test]
fn client_profile_is_bounded_self_signed_and_distinct_from_node_server_profile() {
    let ca = key();
    let issuer = Certificate::create_self_signed(&ca, true).unwrap();
    assert_eq!(
        Certificate::verify_client(issuer.der(), now())
            .unwrap()
            .spki(),
        issuer.spki()
    );
    let node = Certificate::create_self_signed(&ca, false).unwrap();
    assert!(Certificate::verify_client(node.der(), now()).is_err());
    assert!(Certificate::verify_client(issuer.der(), issuer.not_after()).is_err());
    assert!(Certificate::verify_client(issuer.der(), issuer.not_before() - 1).is_err());
    let mut bad = issuer.der().to_vec();
    *bad.last_mut().unwrap() ^= 1;
    assert!(Certificate::verify_client(&bad, now()).is_err());
    assert!(Certificate::verify_client(&vec![0; certificate::DER_LIMIT + 1], now()).is_err());
    assert!(Certificate::verify_client(&[], now()).is_err());
    let mut trailing = issuer.der().to_vec();
    trailing.push(0);
    assert!(Certificate::verify_client(&trailing, now()).is_err());
}

#[test]
fn store_is_idempotent_bounded_and_rejects_same_time_replacement() {
    let node = key();
    let store = Certificates::new(
        &node,
        Certificate::create_self_signed(&node, false).unwrap(),
    )
    .unwrap();
    let mut first = None;
    for _ in 0..32 {
        let ca = key();
        let issuer = Certificate::create_self_signed(&ca, true).unwrap();
        let leaf = issuer
            .issue(&ca, &node.subject_public_key_info(), now() + 3600)
            .unwrap();
        store.install(&issuer, leaf.der()).unwrap();
        store.install(&issuer, leaf.der()).unwrap();
        if first.is_none() {
            first = Some((ca, issuer, leaf));
        }
    }
    let ca = key();
    let issuer = Certificate::create_self_signed(&ca, true).unwrap();
    let leaf = issuer
        .issue(&ca, &node.subject_public_key_info(), now() + 3600)
        .unwrap();
    assert!(store.install(&issuer, leaf.der()).is_err());
    let (ca, issuer, leaf) = first.unwrap();
    store.install(&issuer, leaf.der()).unwrap();
    let shorter = issuer
        .issue(&ca, &node.subject_public_key_info(), now() + 900)
        .unwrap();
    assert!(store.install(&issuer, shorter.der()).is_err());
}

#[test]
fn install_admission_is_bounded_without_background_work() {
    let node = key();
    let store = Certificates::new(
        &node,
        Certificate::create_self_signed(&node, false).unwrap(),
    )
    .unwrap();
    for _ in 0..8 {
        assert!(store.admit());
    }
    assert!(!store.admit());
}

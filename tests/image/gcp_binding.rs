use super::*;
use attestation::Verifier as _;

const QUOTE: &[u8] = include_bytes!("fixtures/gcp-binding/quote.bin");
const CCEL: &[u8] = include_bytes!("fixtures/gcp-binding/ccel.bin");
const ROOT: &[u8] = include_bytes!("fixtures/gcp-binding/intel-root.der");
const COLLATERAL: &[u8] = include_bytes!("fixtures/gcp-binding/collateral.json");
// Historical evaluation only: neither this time nor nonce is a fresh request.
const TIME: u64 = 1_794_073_654;

fn expected() -> [u8; 64] {
    let text = "617b2f3a51351b957f1f960638678293b5b4685e06bcdc340aa80cc858e57e9972476ed8bce5c1ea8e710cc8fbb2fb72cd066a2354548633b02644ec88abfb4b";
    std::array::from_fn(|i| u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).unwrap())
}

fn evidence() -> Evidence {
    // This historical issuer returned the complete zero-padded TSM allocation.
    // Current issuance already trims at the declared native quote boundary.
    let end =
        636 + usize::try_from(u32::from_le_bytes(QUOTE[632..636].try_into().unwrap())).unwrap();
    assert!(QUOTE[end..].iter().all(|byte| *byte == 0));
    Evidence {
        report: QUOTE[..end].to_vec(),
        auxiliary: Vec::new(),
    }
}

async fn authenticated() -> AuthenticatedQuote {
    Verifier::new(ROOT, COLLATERAL)
        .unwrap()
        .authenticate_at(&evidence(), expected(), TIME)
        .await
        .unwrap()
}

fn acpi() -> super::super::Acpi {
    super::super::Acpi {
        loader: include_bytes!("fixtures/gcp-acpi/loader.bin").to_vec(),
        blobs: std::collections::BTreeMap::from([
            (
                "etc/vanadium/acpi/rsdp".into(),
                include_bytes!("fixtures/gcp-acpi/rsdp.bin").to_vec(),
            ),
            (
                "etc/vanadium/acpi/tables".into(),
                include_bytes!("fixtures/gcp-acpi/tables.bin").to_vec(),
            ),
        ]),
    }
}

#[test]
fn google_tcb_policy_requires_independent_rtmr1_2_and_unused_3_without_rtmr0_comparison() {
    let expected = [[1; 48], [2; 48]];
    for rtmr0 in [[0; 48], [1; 48], [255; 48]] {
        let actual = [rtmr0, expected[0], expected[1], [0; 48]];
        check_image_registers(&expected, &actual).unwrap();
        for index in 1..4 {
            let mut bad = actual;
            bad[index][0] ^= 1;
            assert!(check_image_registers(&expected, &bad).is_err());
        }
    }
}

#[test]
fn google_tcb_policy_retains_explicit_quote_version_selection() {
    let evidence = evidence();
    Gcp::new(Format::IntelTdxV4)
        .unwrap()
        .check_quote_version(&evidence)
        .unwrap();
    assert!(
        Gcp::new(Format::IntelTdxV5)
            .unwrap()
            .check_quote_version(&evidence)
            .is_err()
    );
    let missing = Evidence {
        report: Vec::new(),
        auxiliary: Vec::new(),
    };
    assert!(
        Gcp::new(Format::IntelTdxV4)
            .unwrap()
            .check_quote_version(&missing)
            .is_err()
    );
}

#[tokio::test]
#[ignore = "authenticated historical disk/firmware only, not current-nodekit boot or issuance"]
async fn google_tcb_binding_needs_no_log_or_acpi_and_rejects_wrong_image() {
    let firmware = std::fs::read(
        std::env::var_os("NODEKIT_TEST_GCP_FIRMWARE_FILE").expect("firmware fixture"),
    )
    .unwrap();
    let disk = std::path::PathBuf::from(
        std::env::var_os("NODEKIT_TEST_BOOT_REFERENCE").expect("historical disk"),
    )
    .join("disk.raw");
    let mut inputs = Inputs {
        firmware,
        firmware_sha384: super::super::acpi::VENDOR_FIRMWARE,
        tcg2_present: false,
        load_options: Vec::new(),
        acpi: None,
    };
    let independent = boot::reconstruct(&disk, &[]).unwrap();
    let bound = bind_image_authenticated(&inputs, authenticated().await, independent).unwrap();
    assert!(!bound.rtmr0_checked());
    assert_eq!(
        bound.quote().claims().report.as_td10().unwrap().report_data,
        expected()
    );
    for index in 0..2 {
        let mut wrong = independent;
        wrong[index][0] ^= 1;
        assert!(bind_image_authenticated(&inputs, authenticated().await, wrong).is_err());
    }
    inputs.tcg2_present = true;
    assert!(bind_image_authenticated(&inputs, authenticated().await, independent).is_err());
    inputs.tcg2_present = false;
    inputs.firmware_sha384[0] ^= 1;
    assert!(bind_image_authenticated(&inputs, authenticated().await, independent).is_err());
    inputs.firmware_sha384[0] ^= 1;
    // Google platform/ACPI provisioning is trusted by this policy; supplied
    // diagnostic originals do not change its image-verification requirements.
    inputs.acpi = Some(Acpi {
        loader: vec![0],
        blobs: std::collections::BTreeMap::new(),
    });
    assert!(
        !bind_image_authenticated(&inputs, authenticated().await, independent)
            .unwrap()
            .rtmr0_checked()
    );
}

#[tokio::test]
async fn real_gcp_quote_authenticates_the_complete_ccel_replay() {
    let quote = authenticated().await;
    let log = authenticated_log(&quote, CCEL).unwrap();
    let original = acpi()
        .inspect(&super::super::acpi::VENDOR_FIRMWARE)
        .unwrap();
    let cfv = "98f78a03fdbd6f31e54b65dd0518b9a043b05c700339efb71ffae8335d6d1e60395dc5b0c719d5c1ccb41af64fd88849";
    let cfv = std::array::from_fn(|i| u8::from_str_radix(&cfv[i * 2..i * 2 + 2], 16).unwrap());
    log.check_profile(cfv, &original.digests, &[]).unwrap();
    assert_eq!(original.methods, 121);
}

#[tokio::test]
async fn tampered_quote_fresh_challenge_and_expired_collateral_fail() {
    let verifier = Verifier::new(ROOT, COLLATERAL).unwrap();
    for offset in [184, 376, 424, 472, 520, 636] {
        let mut changed = evidence();
        changed.report[offset] ^= 1;
        assert!(
            verifier
                .authenticate_at(&changed, expected(), TIME)
                .await
                .is_err()
        );
    }
    let mut wrong = expected();
    wrong[0] ^= 1;
    assert!(
        verifier
            .authenticate_at(&evidence(), wrong, TIME)
            .await
            .is_err()
    );
    assert!(
        verifier
            .authenticate_at(&evidence(), expected(), 0)
            .await
            .is_err()
    );
    assert!(
        verifier
            .authenticate_at(&evidence(), expected(), TIME + 366 * 86400)
            .await
            .is_err()
    );
    let mut auxiliary = evidence();
    auxiliary.auxiliary.push(0);
    assert!(
        verifier
            .authenticate_at(&auxiliary, expected(), TIME)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn every_changed_logged_register_digest_breaks_the_quote_binding() {
    let quote = authenticated().await;
    for register in [1u32, 2, 3] {
        let pattern = register.to_le_bytes();
        let mut at =
            32 + usize::try_from(u32::from_le_bytes(CCEL[28..32].try_into().unwrap())).unwrap();
        loop {
            let count = usize::try_from(u32::from_le_bytes(
                CCEL[at + 8..at + 12].try_into().unwrap(),
            ))
            .unwrap();
            assert_eq!(count, 1);
            if CCEL[at..at + 4] == pattern {
                let mut changed = CCEL.to_vec();
                changed[at + 14] ^= 1;
                assert!(authenticated_log(&quote, &changed).is_err());
                break;
            }
            let size = usize::try_from(u32::from_le_bytes(
                CCEL[at + 62..at + 66].try_into().unwrap(),
            ))
            .unwrap();
            at += 66 + size;
        }
    }
    // A fabricated extension into the previously unused RTMR3 cannot disappear.
    let log = Log::parse(CCEL).unwrap();
    // Obtain the exact used length independently from the last known record label.
    let label = b"Exit Boot Services Returned with Success";
    let used = CCEL
        .windows(label.len())
        .position(|data| data == label)
        .unwrap()
        + label.len();
    let mut extra = CCEL[..used].to_vec();
    extra.extend(4u32.to_le_bytes());
    extra.extend(10u32.to_le_bytes());
    extra.extend(1u32.to_le_bytes());
    extra.extend(12u16.to_le_bytes());
    extra.extend([7; 48]);
    extra.extend(0u32.to_le_bytes());
    assert_eq!(log.replay[3], [0; 48]);
    assert!(authenticated_log(&quote, &extra).is_err());
}

#[tokio::test]
async fn real_quote_and_originals_round_trip_through_auxiliary_not_native_verifier() {
    let original = acpi();
    let boot = BootEvidence {
        quote: evidence(),
        log: CCEL.to_vec(),
    };
    let wire = boot.encode(&original).unwrap();
    assert!(wire.auxiliary.len() < 64 * 1024);
    assert_eq!(
        wire.auxiliary,
        include_bytes!("fixtures/gcp-binding/auxiliary-v1.bin").as_slice()
    );
    assert_eq!(wire.report, boot.quote.report);
    let verifier = Verifier::new(ROOT, COLLATERAL).unwrap();
    assert!(
        verifier
            .authenticate_at(&wire, expected(), TIME)
            .await
            .is_err()
    );
    let (decoded, acpi) = decode_evidence(&wire).unwrap();
    assert_eq!(decoded.quote.auxiliary, [] as [u8; 0]);
    assert_eq!(acpi.loader, original.loader);
    assert_eq!(acpi.blobs, original.blobs);
    assert_eq!(
        decoded.log,
        super::super::auxiliary::parse_log(CCEL).unwrap().compact
    );
    let quote = verifier
        .authenticate_at(&decoded.quote, expected(), TIME)
        .await
        .unwrap();
    let log = authenticated_log(&quote, &decoded.log).unwrap();
    assert_eq!(log.replay, Log::parse(CCEL).unwrap().replay);
    assert_eq!(decoded.encode(&acpi).unwrap(), wire);
}

#[test]
fn wire_errors_never_select_a_fallback_or_discard_unknown_originals() {
    let mut boot = BootEvidence {
        quote: evidence(),
        log: CCEL.to_vec(),
    };
    let mut originals = acpi();
    let wire = boot.encode(&originals).unwrap();
    for len in [0, 8, 27, wire.auxiliary.len() - 1] {
        let bad = Evidence {
            report: wire.report.clone(),
            auxiliary: wire.auxiliary[..len].to_vec(),
        };
        assert!(decode_evidence(&bad).is_err());
    }
    let mut bad = wire.clone();
    bad.auxiliary.push(0);
    assert!(decode_evidence(&bad).is_err());
    let mut bad = wire;
    bad.report = vec![0; 16 * 1024 + 1];
    assert!(decode_evidence(&bad).is_err());
    boot.quote.auxiliary.push(0);
    assert!(boot.encode(&originals).is_err());
    boot.quote.auxiliary.clear();
    originals.blobs.insert("other".into(), vec![0]);
    assert!(boot.encode(&originals).is_err());
    originals.blobs.remove("other");
    originals.loader.resize(64 * 1024, 0);
    assert!(boot.encode(&originals).is_err());
    originals = acpi();
    *boot.log.last_mut().unwrap() = 1;
    assert!(boot.encode(&originals).is_err());
}

#[tokio::test]
#[ignore = "authenticated historical disk and approved firmware fixture; no new guest boot"]
async fn independent_historical_image_and_inspected_acpi_bind_to_the_real_quote() {
    let firmware = std::fs::read(
        std::env::var_os("NODEKIT_TEST_GCP_FIRMWARE_FILE").expect("firmware fixture"),
    )
    .unwrap();
    let disk = std::path::PathBuf::from(
        std::env::var_os("NODEKIT_TEST_BOOT_REFERENCE").expect("historical disk"),
    )
    .join("disk.raw");
    let inputs = Inputs {
        firmware,
        firmware_sha384: super::super::acpi::VENDOR_FIRMWARE,
        tcg2_present: false,
        load_options: Vec::new(),
        acpi: Some(acpi()),
    };
    let independent = boot::reconstruct(&disk, &[]).unwrap();
    let wire = BootEvidence {
        quote: evidence(),
        log: CCEL.to_vec(),
    }
    .encode(&acpi())
    .unwrap();
    let (boot, originals) = decode_evidence(&wire).unwrap();
    let quote = Verifier::new(ROOT, COLLATERAL)
        .unwrap()
        .authenticate_at(&boot.quote, expected(), TIME)
        .await
        .unwrap();
    let binding =
        bind_authenticated(&inputs, quote, &boot.log, independent, Some(&originals)).unwrap();
    assert_eq!(binding.acpi().regions, 11);
    assert_eq!(
        binding
            .quote()
            .claims()
            .report
            .as_td10()
            .unwrap()
            .report_data,
        expected()
    );
    for index in 0..2 {
        let mut wrong = independent;
        wrong[index][0] ^= 1;
        assert!(
            bind_authenticated(
                &inputs,
                authenticated().await,
                CCEL,
                wrong,
                inputs.acpi.as_ref()
            )
            .is_err()
        );
    }
    let mut bad_inputs = inputs;
    bad_inputs
        .acpi
        .as_mut()
        .unwrap()
        .blobs
        .get_mut("etc/vanadium/acpi/tables")
        .unwrap()[10698] ^= 1;
    assert!(
        bind_authenticated(
            &bad_inputs,
            authenticated().await,
            CCEL,
            independent,
            bad_inputs.acpi.as_ref()
        )
        .is_err()
    );
}

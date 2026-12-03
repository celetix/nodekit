use attestation::{Attester, Evidence, ReportData, Verifier, snp, tdx};

// Deliberately unpolled: these check concrete APIs and native return types, not
// hardware readiness or approval of the placeholder configuration/measurements.
async fn tdx_usage(
    measurements: tdx::Measurements,
) -> Result<dcap_qvl::QuoteClaims, Box<dyn std::error::Error + Send + Sync>> {
    let data = ReportData::new("nodekit/key-attestation/v1")
        .with(&[1; 32])
        .with(&[2; 32])
        .build();
    let attester = tdx::Attester::open()?;
    let evidence: Evidence = attester.attest(data).await?;
    let verifier = tdx::Verifier::new(b"provisioned root DER", b"collateral JSON")?;
    verifier.verify(&evidence, data, &measurements).await
}

async fn snp_usage(
    measurements: snp::Measurements,
) -> Result<
    tee_attestation_verification_lib::AttestationReport,
    Box<dyn std::error::Error + Send + Sync>,
> {
    let data = ReportData::new("nodekit/key-attestation/v1")
        .with(&[1; 32])
        .with(&[2; 32])
        .build();
    let attester = snp::Attester::open()?;
    let evidence: Evidence = attester.attest(data).await?;
    let verifier = snp::Verifier::new(b"provisioned root DER", b"collateral JSON")?;
    verifier.verify(&evidence, data, &measurements).await
}

#[test]
fn both_concrete_apis_have_send_futures_in_one_build() {
    fn require_send(_: impl Send) {}

    require_send(tdx_usage(tdx::Measurements {
        mrtd: [0; 48],
        rtmr: [[0; 48]; 4],
    }));
    require_send(snp_usage(snp::Measurements {
        measurement: [0; 48],
    }));
}

#[test]
fn common_traits_guarantee_the_same_contract_and_send_futures() {
    // Compile-time contract witness only, not a production dispatch wrapper.
    async fn contract<A: Attester, V: Verifier>(
        measurements: V::Measurements,
    ) -> Result<V::Claims, Box<dyn std::error::Error + Send + Sync>> {
        let attester = A::open()?;
        let evidence = attester.attest([1; 64]).await?;
        let verifier = V::new(b"root DER", b"collateral JSON")?;
        verifier.verify(&evidence, [1; 64], &measurements).await
    }

    fn require_send(_: impl Send) {}

    require_send(contract::<tdx::Attester, tdx::Verifier>(
        tdx::Measurements {
            mrtd: [0; 48],
            rtmr: [[0; 48]; 4],
        },
    ));
    require_send(contract::<snp::Attester, snp::Verifier>(
        snp::Measurements {
            measurement: [0; 48],
        },
    ));
}

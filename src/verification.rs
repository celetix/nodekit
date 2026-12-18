//! Shared evidence parsing, bounded collateral acquisition and measurement checks.
//! Callers own challenge freshness, approved image selection and authorization.
//! No assignment, build workspace, persistent cache or CA-session state lives here.
use std::{collections::BTreeMap, time::Duration};

pub use ::attestation::{Evidence, Verifier, tdx};
use dcap_qvl::{
    collateral::{CollateralClient, INTEL_PCS_URL},
    configs::DefaultConfig,
    http::{HttpClient, HttpResponse},
};
use serde::{Deserialize, Serialize};

use crate::{https::Error, providers::gcp::expected::Expected};

// Independently pinned Intel root; never adopted from a peer or fetched chain.
// SHA-256: 44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3
pub const INTEL_ROOT: &[u8] = include_bytes!("roots/intel-sgx.der");

// Native header labels only, never evidence authentication. TDX uses a u16
// version, ECDSA P-256 key type and TDX tee type. SNP uses a u32 version.
pub(crate) fn evidence_format(report: &[u8]) -> Option<&'static str> {
    match report {
        [4, 0, 2, 0, 0x81, 0, 0, 0, ..] => Some("intel-tdx-v4"),
        [5, 0, 2, 0, 0x81, 0, 0, 0, ..] => Some("intel-tdx-v5"),
        [3, 0, 0, 0, ..] if report.len() == 1184 => Some("amd-sev-snp-v3"),
        [4, 0, 0, 0, ..] if report.len() == 1184 => Some("amd-sev-snp-v4"),
        [5, 0, 0, 0, ..] if report.len() == 1184 => Some("amd-sev-snp-v5"),
        _ => None,
    }
}

/// Untrusted build metadata and native evidence, not an approval.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBody {
    pub provider: String,
    pub format: String,
    pub revision: String,
    #[serde(with = "crate::wire::manifest")]
    pub manifest: String,
    #[serde(with = "crate::wire")]
    pub report: Vec<u8>,
    #[serde(with = "crate::wire")]
    pub auxiliary: Vec<u8>,
}

impl EvidenceBody {
    /// Parse the direct attestation response and check its bounds.
    /// # Errors
    /// Rejects malformed/duplicate/unknown fields and invalid lengths or revision.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > 768 * 1024 {
            return Err("evidence JSON exceeds limit".into());
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| "invalid evidence JSON")?;
        value.validate()?;
        Ok(value)
    }

    /// The automated image appraisal profile, narrower than the wire vocabulary.
    #[must_use]
    pub fn is_gcp_tdx_v4(&self) -> bool {
        self.provider == "gcp" && self.format == "intel-tdx-v4"
    }

    /// Initial and fresh evidence may differ, but the build must not.
    #[must_use]
    pub fn same_build(&self, other: &Self) -> bool {
        self.provider == other.provider
            && self.format == other.format
            && self.revision == other.revision
            && self.manifest == other.manifest
    }

    /// Check the common fields of either strict response schema.
    /// Syntax checks never approve a revision or authorize code execution.
    /// # Errors
    /// Rejects invalid metadata/evidence bounds or revision syntax.
    pub fn validate(&self) -> Result<(), Error> {
        if evidence_format(&self.report) != Some(self.format.as_str()) {
            return Err("evidence format does not match native report".into());
        }
        if self.provider.is_empty()
            || self.provider.len() > 64
            || self.manifest.is_empty()
            || self.manifest.len() > 64 * 1024
            || self.report.is_empty()
            || self.report.len() > 16 * 1024
            || self.auxiliary.len() > 64 * 1024
            || !(self.revision == "00000000"
                || (self.revision.len() == 40
                    && self
                        .revision
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))))
        {
            return Err("invalid evidence envelope bounds or revision".into());
        }
        Ok(())
    }
}

// Never turn a Quote/certificate-supplied URL into unrestricted egress.
fn intel_url(url: &str) -> anyhow::Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(url)?;
    let allowed = parsed.scheme() == "https"
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.port().is_none()
        && parsed.fragment().is_none()
        && match parsed.host_str() {
            Some("api.trustedservices.intel.com") => matches!(
                parsed.path(),
                "/sgx/certification/v4/pckcrl"
                    | "/tdx/certification/v4/tcb"
                    | "/tdx/certification/v4/qe/identity"
            ),
            Some("certificates.trustedservices.intel.com") => {
                parsed.path() == "/IntelSGXRootCA.der" && parsed.query().is_none()
            }
            _ => false,
        };
    anyhow::ensure!(allowed, "unapproved Intel collateral endpoint");
    Ok(parsed)
}

struct IntelHttp(reqwest::Client);

impl HttpClient for IntelHttp {
    async fn get(&self, url: &str) -> anyhow::Result<HttpResponse> {
        let mut response = self.0.get(intel_url(url)?).send().await?;
        anyhow::ensure!(
            response.status().is_success(),
            "Intel collateral HTTP failure: {}",
            response.status()
        );
        anyhow::ensure!(
            !response.headers().contains_key("content-encoding"),
            "encoded Intel response"
        );
        let mut headers = BTreeMap::new();
        let mut size = 0usize;
        for (name, value) in response.headers() {
            size += name.as_str().len() + value.as_bytes().len();
            anyhow::ensure!(size <= 32 * 1024, "Intel headers exceed limit");
            anyhow::ensure!(
                headers
                    .insert(name.to_string(), value.to_str()?.to_owned())
                    .is_none(),
                "duplicate Intel header"
            );
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            anyhow::ensure!(
                chunk.len() <= 1024 * 1024 - body.len(),
                "Intel body exceeds limit"
            );
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status: response.status().as_u16(),
            headers,
            body,
        })
    }
}

/// Fetch bounded official Intel collateral after checking native evidence binding.
/// The returned bytes are NOT authenticated: the caller must construct a verifier
/// with the pinned root and authenticate the Quote before publishing any cache.
/// # Errors
/// Rejects invalid evidence, missing embedded PCK chains, download failures/limits.
pub async fn fetch_intel_collateral(
    evidence: &Evidence,
    expected_report_data: [u8; 64],
) -> Result<Vec<u8>, Error> {
    tdx::Verifier::check_evidence(evidence, expected_report_data)?;
    let parsed = dcap_qvl::quote::Quote::parse(&evidence.report)?;
    parsed.raw_cert_chain()?;
    let http = IntelHttp(
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .pool_max_idle_per_host(0)
            .build()?,
    );
    let client = CollateralClient::<DefaultConfig, IntelHttp>::new(http, INTEL_PCS_URL);
    let collateral =
        tokio::time::timeout(Duration::from_secs(60), client.fetch(&evidence.report)).await??;
    let bytes = serde_json::to_vec(&collateral)?;
    if bytes.len() > 2 * 1024 * 1024 {
        return Err("Intel collateral exceeds limit".into());
    }
    Ok(bytes)
}

/// Compare authenticated image measurements with caller-approved expectations.
/// RTMR0 remains covered by the explicit Google-platform-in-TCB policy.
/// This does not select/approve an image, authorize issuance, or appraise TCB.
/// # Errors
/// Rejects unsupported expectations and mismatched measurements.
pub fn check_gcp_measurements(
    quote: &tdx::AuthenticatedQuote,
    expected: &Expected,
) -> Result<(), Error> {
    let [mrtd, rtmr1, rtmr2, rtmr3] = expected.measurements()?;
    let report = quote
        .claims()
        .report
        .as_td10()
        .ok_or("expected authenticated TDX report")?;
    if report.mr_td != mrtd {
        return Err("TDX MRTD mismatch".into());
    }
    if report.rt_mr1 != rtmr1 {
        return Err("independent RTMR1 image mismatch".into());
    }
    if report.rt_mr2 != rtmr2 {
        return Err("independent RTMR2 payload mismatch".into());
    }
    if report.rt_mr3 != rtmr3 {
        return Err("RTMR3 extensions are outside this boot profile".into());
    }
    Ok(())
}

/// The existing GCP UpToDate/TD-attribute appraisal, without an authorization verdict.
#[must_use]
pub fn gcp_tcb_allowed(quote: &tdx::AuthenticatedQuote) -> bool {
    let claims = quote.claims();
    let Some(report) = claims.report.as_td10() else {
        return false;
    };
    let attributes = u64::from_le_bytes(report.td_attributes);
    claims.tcb.status == dcap_qvl::TcbStatus::UpToDate
        && attributes & (0xff | (1 << 17) | (1 << 29)) == 0
        && claims
            .report
            .as_td15()
            .is_none_or(|r| r.mr_service_td == [0; 48])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collateral_origins_are_not_peer_selected() {
        for url in [
            "https://api.trustedservices.intel.com/sgx/certification/v4/pckcrl?ca=processor&encoding=der",
            "https://api.trustedservices.intel.com/tdx/certification/v4/tcb?fmspc=00806f050000&update=standard",
            "https://api.trustedservices.intel.com/tdx/certification/v4/qe/identity?update=standard",
            "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der",
        ] {
            assert!(intel_url(url).is_ok(), "{url}");
        }
        for url in [
            "http://api.trustedservices.intel.com/tdx/certification/v4/tcb",
            "https://pccs.phala.network/tdx/certification/v4/tcb",
            "https://api.trustedservices.intel.com.evil.invalid/tdx/certification/v4/tcb",
            "https://user@api.trustedservices.intel.com/tdx/certification/v4/tcb",
            "https://api.trustedservices.intel.com:444/tdx/certification/v4/tcb",
            "https://api.trustedservices.intel.com/anything",
            "https://api.trustedservices.intel.com/sgx/certification/v4/pckcert",
            "https://certificates.trustedservices.intel.com/other.der",
            "http://127.0.0.1/",
            "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der?x=1",
        ] {
            assert!(intel_url(url).is_err(), "{url}");
        }
    }

    #[test]
    fn direct_and_nested_evidence_keep_the_same_bounds() {
        let value = fixture();
        assert!(EvidenceBody::parse(&serde_json::to_vec(&value).unwrap()).is_ok());
        for field in ["provider", "revision", "manifest"] {
            let mut bad = value.clone();
            bad[field] = serde_json::json!("");
            let nested: EvidenceBody = serde_json::from_value(bad).unwrap();
            assert!(nested.validate().is_err());
        }
        assert!(EvidenceBody::parse(br#"{"provider":"gcp","provider":"gcp","format":"intel-tdx-v4","revision":"00000000","manifest":"Zml4dHVyZQ","report":"BAACAIEAAAA","auxiliary":""}"#).is_err());
        let mut bad = value;
        bad["extra"] = serde_json::json!(true);
        assert!(EvidenceBody::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
    }

    fn fixture() -> serde_json::Value {
        serde_json::json!({"provider":"gcp","format":"intel-tdx-v4","revision":"00000000",
            "manifest":"Zml4dHVyZQ","report":"BAACAIEAAAA","auxiliary":""})
    }

    #[test]
    fn format_is_required_and_must_match_the_report() {
        let mut value = fixture();
        value.as_object_mut().unwrap().remove("format");
        assert!(EvidenceBody::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        for wrong in ["", "tdx", "intel-tdx-v5", "amd-sev-snp-v4"] {
            value["format"] = wrong.into();
            assert!(EvidenceBody::parse(&serde_json::to_vec(&value).unwrap()).is_err());
        }
        let first = EvidenceBody::parse(&serde_json::to_vec(&fixture()).unwrap()).unwrap();
        let mut fresh = first.clone();
        fresh.report[0] = 5;
        fresh.format = "intel-tdx-v5".into();
        fresh.validate().unwrap();
        assert!(!first.same_build(&fresh));
        assert!(!fresh.is_gcp_tdx_v4());
    }

    #[test]
    fn evidence_rejects_arrays_and_noncanonical_base64_before_use() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

        let valid = fixture();
        for field in ["manifest", "report", "auxiliary"] {
            for value in [
                serde_json::json!([]),
                serde_json::json!([1]),
                serde_json::Value::Null,
                serde_json::json!("AQ=="),
                serde_json::json!("AR"),
                serde_json::json!("+w"),
                serde_json::json!("/w"),
                serde_json::json!("AQ\n"),
            ] {
                let mut bad = valid.clone();
                bad[field] = value;
                assert!(EvidenceBody::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
            }
        }
        for text in ["schema = 3\n", "_w"] {
            let mut bad = valid.clone();
            bad["manifest"] = text.into();
            assert!(EvidenceBody::parse(&serde_json::to_vec(&bad).unwrap()).is_err());
        }
        for (field, limit) in [
            ("manifest", 64 * 1024),
            ("report", 16 * 1024),
            ("auxiliary", 64 * 1024),
        ] {
            let mut boundary = valid.clone();
            let mut bytes = vec![b'x'; limit];
            if field == "report" {
                bytes[..8].copy_from_slice(&[4, 0, 2, 0, 0x81, 0, 0, 0]);
            }
            boundary[field] = serde_json::json!(URL_SAFE_NO_PAD.encode(&bytes));
            assert!(EvidenceBody::parse(&serde_json::to_vec(&boundary).unwrap()).is_ok());
            bytes.push(b'x');
            boundary[field] = serde_json::json!(URL_SAFE_NO_PAD.encode(&bytes));
            assert!(EvidenceBody::parse(&serde_json::to_vec(&boundary).unwrap()).is_err());
        }
        let mut empty_report = valid;
        empty_report["report"] = serde_json::json!("");
        assert!(EvidenceBody::parse(&serde_json::to_vec(&empty_report).unwrap()).is_err());
    }

    #[tokio::test]
    async fn malformed_evidence_fails_before_any_collateral_networking() {
        let evidence = Evidence {
            report: vec![],
            auxiliary: vec![],
        };
        assert!(fetch_intel_collateral(&evidence, [0; 64]).await.is_err());
    }
}

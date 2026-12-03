//! Evidence generation, measurement calculation and authenticated expectation
//! matching, not deployment authorization.
//!
//! Both `tdx` and `snp` are available together. Their concrete implementations
//! implement the common `Attester` and `Verifier` contracts; callers choose an
//! explicit module, not Cargo features or a default platform.
//! Callers must supply fresh challenges, trusted root configuration, current
//! collateral and independently approved expected measurements. TCB, attributes,
//! identity and final deployment authorization remain caller policy.

use std::{
    fs::{self, File, OpenOptions},
    future::Future,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use sha2::{Digest, Sha512};
use tokio::sync::{Semaphore, SemaphorePermit};

pub mod snp;
pub mod tdx;

pub use tdx::{Mrtd, Rtmr};

/// Common contract for concrete evidence issuers, not a runtime dispatcher.
/// Opening an issuer must validate the existing TSM slot for its platform.
pub trait Attester: Sized + Send + Sync {
    /// Opens an existing platform-compatible slot without creating or changing it.
    ///
    /// # Errors
    /// Rejects missing, inaccessible or incompatible TSM attributes.
    fn open() -> Result<Self, Box<dyn std::error::Error + Send + Sync>>;

    /// Issues native evidence bound to the supplied REPORTDATA.
    ///
    /// # Errors
    /// Rejects busy capacity, TSM failures, malformed evidence or binding errors.
    fn attest(
        &self,
        data: [u8; 64],
    ) -> impl Future<Output = Result<Evidence, Box<dyn std::error::Error + Send + Sync>>> + Send;
}

/// Common contract for concrete offline verifiers, with platform-specific data.
/// Successful verification authenticates evidence and matches all expectations;
/// debug/TCB/identity and deployment authorization remain caller policy.
///
/// Concrete verifiers cannot accept the other platform's measurements:
///
/// ```compile_fail
/// use attestation::{Evidence, Verifier, snp, tdx};
/// async fn wrong(verifier: &tdx::Verifier, evidence: &Evidence, expected: &snp::Measurements) {
///     let _ = verifier.verify(evidence, [0; 64], expected).await;
/// }
/// ```
///
/// ```compile_fail
/// use attestation::{Evidence, Verifier, snp, tdx};
/// async fn wrong(verifier: &snp::Verifier, evidence: &Evidence, expected: &tdx::Measurements) {
///     let _ = verifier.verify(evidence, [0; 64], expected).await;
/// }
pub trait Verifier: Sized + Send + Sync {
    /// Complete independently approved expectations, never copied from evidence.
    type Measurements: Send + Sync;
    /// Authenticated native report/claims, not a deployment approval.
    type Claims: Send;

    /// Loads bounded, caller-provisioned trust roots and collateral.
    ///
    /// # Errors
    /// Rejects invalid configuration according to the platform's trust contract.
    fn new(
        trust: &[u8],
        collateral: &[u8],
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>>;

    /// Authenticates evidence and requires REPORTDATA and every measurement to match.
    ///
    /// # Errors
    /// Rejects malformed evidence, authentication/binding/measurement failures,
    /// invalid or revoked collateral, and unavailable verification capacity.
    fn verify<'a>(
        &'a self,
        evidence: &'a Evidence,
        expected: [u8; 64],
        expected_measurements: &'a Self::Measurements,
    ) -> impl Future<Output = Result<Self::Claims, Box<dyn std::error::Error + Send + Sync>>> + Send + 'a;
}

const SLOT: &str = "/attestation";
const MAX_REPORT: usize = 16 * 1024;
const MAX_AUXILIARY: usize = 64 * 1024;
const MAX_COLLATERAL: usize = 2 * 1024 * 1024;
const MAX_ROOT: usize = 16 * 1024;

// Shared across independently opened handles, not just clones of one Attester.
// Permits move into the blocking task: cancelling its await cannot release them.
static ISSUANCE: Semaphore = Semaphore::const_new(1);
static VERIFICATION: Semaphore = Semaphore::const_new(4);

/// Incremental, unambiguously framed SHA-512 input for a 64-byte REPORTDATA.
///
/// The domain and each ordered input are encoded as `u64be(byte_length) || bytes`.
/// This is a protocol encoding: changing it changes the resulting binding.
#[must_use]
pub struct ReportData {
    hash: Sha512,
}

impl ReportData {
    /// Starts a binding with a protocol-purpose/version domain, not a secret.
    pub fn new(domain: &str) -> Self {
        Self {
            hash: Sha512::new(),
        }
        .with(domain.as_bytes())
    }

    /// Adds one field. Empty fields, field boundaries and field order matter.
    pub fn with(mut self, bytes: &[u8]) -> Self {
        self.hash.update((bytes.len() as u64).to_be_bytes());
        self.hash.update(bytes);
        self
    }

    /// Finishes the binding. Inputs need not themselves fit in 64 bytes.
    #[must_use]
    pub fn build(self) -> [u8; 64] {
        self.hash.finalize().into()
    }
}

/// Untrusted evidence. Authentication and measurement/authorization policy are
/// explicit verifier operations, never properties of this transport container.
///
/// `report` is the native quote/report, not a custom envelope. SNP's optional
/// certificate table is retained in `auxiliary`; it is never a trust anchor.
/// Provider-owned transport envelopes may also use auxiliary, but require
/// explicit provider decoding and complete binding to authenticated evidence.
/// Native TDX verification still rejects nonempty auxiliary; it does not parse
/// GCP data or authorize discarding it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Evidence {
    pub report: Vec<u8>,
    pub auxiliary: Vec<u8>,
}

impl Evidence {
    fn check_bounds(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if self.report.is_empty()
            || self.report.len() > MAX_REPORT
            || self.auxiliary.len() > MAX_AUXILIARY
        {
            return Err("attestation evidence exceeds bounds or is empty".into());
        }
        Ok(())
    }
}

struct Tsm {
    path: PathBuf,
    provider: &'static str,
    privlevel: Option<u32>,
}

impl Tsm {
    fn open(
        path: &Path,
        provider: &'static str,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        if !fs::symlink_metadata(path)?.is_dir() {
            return Err("TSM slot must be a real directory".into());
        }
        let privlevel = if provider == "sev_guest" {
            let value = u32::try_from(read_number(&path.join("privlevel"))?)?;
            if value > 3 {
                return Err("invalid SNP TSM privilege level".into());
            }
            Some(value)
        } else {
            None
        };
        let slot = Self {
            path: path.to_owned(),
            provider,
            privlevel,
        };
        slot.check_provider()?;
        read_number(&slot.path.join("generation"))?;
        Ok(slot)
    }

    fn check_provider(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let provider = read_bounded(&self.path.join("provider"), 64)?;
        if provider != format!("{}\n", self.provider).as_bytes() {
            return Err("unexpected TSM provider".into());
        }
        if let Some(privlevel) = self.privlevel
            && read_number(&self.path.join("privlevel"))? != u64::from(privlevel)
        {
            return Err("TSM privilege level changed".into());
        }
        Ok(())
    }

    async fn attest(
        &self,
        data: [u8; 64],
    ) -> Result<Evidence, Box<dyn std::error::Error + Send + Sync>> {
        let permit = permit(&ISSUANCE)?;
        let slot = Self {
            path: self.path.clone(),
            provider: self.provider,
            privlevel: self.privlevel,
        };
        blocking(permit, move || slot.issue(data)).await
    }

    fn issue(&self, data: [u8; 64]) -> Result<Evidence, Box<dyn std::error::Error + Send + Sync>> {
        self.check_provider()?;
        let expected = read_number(&self.path.join("generation"))?
            .checked_add(1)
            .ok_or("TSM generation exhausted")?;

        let input = self.path.join("inblob");
        if !fs::symlink_metadata(&input)?.is_file() {
            return Err("TSM input must be a regular attribute".into());
        }
        // The temporary file closes at this statement's end, committing inblob
        // before collect(). Do not create/truncate an attribute or write RTMRs.
        OpenOptions::new()
            .write(true)
            .open(input)?
            .write_all(&data)?;
        self.collect(expected)
    }

    fn collect(&self, expected: u64) -> Result<Evidence, Box<dyn std::error::Error + Send + Sync>> {
        if read_number(&self.path.join("generation"))? != expected {
            return Err("TSM input commit or generation mismatch".into());
        }

        let report = read_bounded(&self.path.join("outblob"), MAX_REPORT)?;
        let auxiliary = if self.privlevel.is_some() {
            match read_bounded(&self.path.join("auxblob"), MAX_AUXILIARY) {
                Ok(bytes) => bytes,
                Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
                Err(error) => return Err(error.into()),
            }
        } else {
            Vec::new()
        };
        self.check_provider()?;
        if read_number(&self.path.join("generation"))? != expected {
            return Err("TSM generation changed while reading evidence".into());
        }
        let evidence = Evidence { report, auxiliary };
        evidence.check_bounds()?;
        Ok(evidence)
    }
}

fn permit(
    semaphore: &'static Semaphore,
) -> Result<SemaphorePermit<'static>, Box<dyn std::error::Error + Send + Sync>> {
    semaphore.try_acquire().map_err(|_| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "attestation worker capacity exhausted",
        )
        .into()
    })
}

async fn blocking<T: Send + 'static>(
    permit: SemaphorePermit<'static>,
    operation: impl FnOnce() -> Result<T, Box<dyn std::error::Error + Send + Sync>> + Send + 'static,
) -> Result<T, Box<dyn std::error::Error + Send + Sync>> {
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await?
}

fn read_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular attribute",
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "attribute exceeds size limit",
        ));
    }
    Ok(bytes)
}

fn read_number(path: &Path) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
    let bytes = read_bounded(path, 32)?;
    let text = std::str::from_utf8(&bytes)?;
    let digits = text.strip_suffix('\n').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("malformed TSM number".into());
    }
    Ok(digits.parse()?)
}

fn now() -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn check_configuration(
    trust: &[u8],
    collateral: &[u8],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if trust.is_empty()
        || trust.len() > MAX_ROOT
        || collateral.is_empty()
        || collateral.len() > MAX_COLLATERAL
    {
        return Err("attestation trust/collateral exceeds bounds or is empty".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fmt::Write as _, sync::mpsc, time::Duration};

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut output, byte| {
            write!(output, "{byte:02x}").unwrap();
            output
        })
    }

    #[test]
    fn evidence_json_preserves_native_bytes_and_has_a_bounded_expansion() {
        assert_eq!(
            serde_json::to_string(&Evidence {
                report: vec![0, 1, 255],
                auxiliary: vec![],
            })
            .unwrap(),
            r#"{"report":[0,1,255],"auxiliary":[]}"#,
        );
        let evidence = Evidence {
            report: vec![255; MAX_REPORT],
            auxiliary: vec![255; MAX_AUXILIARY],
        };
        evidence.check_bounds().unwrap();
        let encoded = serde_json::to_vec(&evidence).unwrap();
        assert!(encoded.len() <= 328_000);
        let value: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(value["report"].as_array().unwrap().len(), MAX_REPORT);
        assert_eq!(value["auxiliary"].as_array().unwrap().len(), MAX_AUXILIARY);
    }

    #[test]
    fn report_data_matches_independent_sha512_vectors() {
        assert_eq!(
            hex(&ReportData::new("").build()),
            "1b7409ccf0d5a34d3a77eaabfa9fe27427655be9297127ee9522aa1bf4046d4f945983678169cb1a7348edcac47ef0d9e2c924130e5bcc5f0d94937852c42f1b"
        );
        assert_eq!(
            hex(&ReportData::new("nodekit/key-attestation/v1")
                .with(&(0..32).collect::<Vec<u8>>())
                .with(&(32..64).collect::<Vec<u8>>())
                .build()),
            "dd2b57b8b4c61e6262cfe74bc37007a576d44a5026bfe14ba360bc6b32b68e63dd5e6950d855987f2db4bb4b988b47fce89f2f02173692fff4a1cd69629b5857"
        );
        assert_eq!(
            hex(&ReportData::new("é")
                .with(b"abc")
                .with(b"")
                .with(&(0..100).collect::<Vec<u8>>())
                .build()),
            "fa51d07a7ec4873a2309f500f78ccb17466ee8bc61e2842f6f04d55eb574c7cfa63bf0dd9cf3a8b8ea9f523e42512522da2677a257261b39c6530cf3c5dfd49e"
        );
    }

    #[test]
    fn report_data_frames_domain_order_boundaries_and_empty_fields() {
        let a = ReportData::new("domain").with(b"ab").with(b"c").build();
        assert_ne!(a, ReportData::new("domain").with(b"a").with(b"bc").build());
        assert_ne!(a, ReportData::new("domain").with(b"c").with(b"ab").build());
        assert_ne!(a, ReportData::new("domain2").with(b"ab").with(b"c").build());
        assert_ne!(
            ReportData::new("ab").with(b"c").build(),
            ReportData::new("a").with(b"bc").build()
        );
        assert_ne!(
            ReportData::new("domain").build(),
            ReportData::new("domain").with(b"").build()
        );
        assert_ne!(
            a,
            ReportData::new("domain")
                .with(b"ab")
                .with(b"c")
                .with(b"")
                .build()
        );
    }

    fn slot(provider: &str) -> tempfile::TempDir {
        let directory = tempfile::tempdir().unwrap();
        for (name, data) in [
            ("provider", format!("{provider}\n")),
            ("generation", "0\n".into()),
            ("privlevel", "0\n".into()),
        ] {
            fs::write(directory.path().join(name), data).unwrap();
        }
        fs::write(directory.path().join("inblob"), [0; 64]).unwrap();
        fs::write(
            directory.path().join("outblob"),
            b"unverified fixture bytes",
        )
        .unwrap();
        directory
    }

    #[test]
    fn tsm_rejects_missing_wrong_or_changed_provider_and_vmpl() {
        let directory = slot("tdx_guest");
        assert!(Tsm::open(directory.path(), "sev_guest").is_err());
        let tsm = Tsm::open(directory.path(), "tdx_guest").unwrap();
        fs::write(directory.path().join("provider"), "sev_guest\n").unwrap();
        assert!(tsm.collect(0).is_err());
        let tsm = Tsm::open(directory.path(), "sev_guest").unwrap();
        fs::write(directory.path().join("privlevel"), "1\n").unwrap();
        assert!(tsm.collect(0).is_err());
        fs::write(directory.path().join("privlevel"), "4\n").unwrap();
        assert!(Tsm::open(directory.path(), "sev_guest").is_err());
        fs::remove_file(directory.path().join("provider")).unwrap();
        assert!(Tsm::open(directory.path(), "tdx_guest").is_err());
    }

    #[tokio::test]
    async fn ordinary_files_cannot_fake_a_committed_tsm_request() {
        let directory = slot("tdx_guest");
        let tsm = Tsm::open(directory.path(), "tdx_guest").unwrap();
        let other = Tsm::open(directory.path(), "tdx_guest").unwrap();
        let held = permit(&ISSUANCE).unwrap();
        for handle in [&tsm, &other] {
            let error = handle.attest([9; 64]).await.unwrap_err();
            assert_eq!(
                error.downcast_ref::<io::Error>().unwrap().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        assert_eq!(fs::read(directory.path().join("inblob")).unwrap(), [0; 64]);
        drop(held);
        let error = tsm.attest([7; 64]).await.unwrap_err();
        assert!(error.to_string().contains("commit or generation mismatch"));
        assert_eq!(fs::read(directory.path().join("inblob")).unwrap(), [7; 64]);
        fs::write(
            directory.path().join("generation"),
            format!("{}\n", u64::MAX),
        )
        .unwrap();
        assert!(tsm.issue([8; 64]).is_err());
        assert_eq!(fs::read(directory.path().join("inblob")).unwrap(), [7; 64]);
    }

    #[test]
    fn tsm_collection_is_bounded_and_preserves_optional_auxiliary_bytes() {
        let directory = slot("sev_guest");
        let tsm = Tsm::open(directory.path(), "sev_guest").unwrap();
        assert!(tsm.collect(1).is_err());
        assert_eq!(tsm.collect(0).unwrap().auxiliary, [] as [u8; 0]);
        fs::write(directory.path().join("auxblob"), b"untrusted certificates").unwrap();
        assert_eq!(tsm.collect(0).unwrap().auxiliary, b"untrusted certificates");
        fs::write(directory.path().join("auxblob"), vec![0; MAX_AUXILIARY + 1]).unwrap();
        assert!(tsm.collect(0).is_err());
        fs::remove_file(directory.path().join("auxblob")).unwrap();
        fs::write(directory.path().join("outblob"), vec![0; MAX_REPORT + 1]).unwrap();
        assert!(tsm.collect(0).is_err());
        fs::write(directory.path().join("outblob"), []).unwrap();
        assert!(tsm.collect(0).is_err());
    }

    #[test]
    fn malformed_generations_and_symlink_attributes_fail_closed() {
        let directory = slot("tdx_guest");
        for data in ["", "-1", "+1", " 1", "1\n2", "18446744073709551616"] {
            fs::write(directory.path().join("generation"), data).unwrap();
            assert!(Tsm::open(directory.path(), "tdx_guest").is_err());
        }
        fs::remove_file(directory.path().join("generation")).unwrap();
        std::os::unix::fs::symlink(
            directory.path().join("privlevel"),
            directory.path().join("generation"),
        )
        .unwrap();
        assert!(Tsm::open(directory.path(), "tdx_guest").is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_a_waiter_does_not_release_the_running_worker_permit() {
        static CAPACITY: Semaphore = Semaphore::const_new(1);
        let (started, ready) = tokio::sync::oneshot::channel();
        let (finish, blocked) = mpsc::channel();
        let worker = tokio::spawn(blocking(permit(&CAPACITY).unwrap(), move || {
            started.send(()).unwrap();
            blocked.recv_timeout(Duration::from_secs(10))?;
            Ok(())
        }));
        ready.await.unwrap();
        worker.abort();
        assert!(worker.await.unwrap_err().is_cancelled());
        assert!(permit(&CAPACITY).is_err());
        finish.send(()).unwrap();
        let released = tokio::time::timeout(Duration::from_secs(10), CAPACITY.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(released);
        assert!(permit(&CAPACITY).is_ok());
    }
}

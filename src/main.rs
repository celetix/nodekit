use std::process::ExitCode;

use attestation::{Attester as _, tdx::Attester};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};

fn main() -> ExitCode {
    // Retain compile-time metadata until the protocol consumes it. The image
    // producer also checks the final linked binary, not just this reference.
    std::hint::black_box((nodekit::MANIFEST, nodekit::PROVIDER, nodekit::REVISION));

    match (|| -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Own one process key before constructing any runtime or connection.
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let attester = Attester::open()?;

        nodekit::run(key, attester)
    })() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nodekit: {error}");
            ExitCode::FAILURE
        }
    }
}

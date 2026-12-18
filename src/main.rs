//! The Node binary owns the engine, state application and model disk. Neither
//! the CA binary nor library consumers compile those modules into their roles.
#[cfg(not(target_os = "linux"))]
compile_error!("the Node runtime requires Linux");

use std::process::ExitCode;

use attestation::{Attester as _, tdx::Attester};
use nodekit::{certificate, endpoint, https, serve_node, valid_id};
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256};

pub mod engine;
pub mod model {
    use nodekit::https::Error;
    pub use nodekit::model::{
        FILE_LIMIT, FileMeasurement, Identity, ModelFile, hex, inventory_digest, valid_path,
        validate_source,
    };
    pub mod hub;
    pub mod store;
}
pub mod state;

const BUILD: nodekit::Build = nodekit::Build {
    provider: env!("NODEKIT_PROVIDER"),
    revision: env!("NODEKIT_REVISION"),
};

#[cfg(test)]
#[path = "../tests/support/build_inputs.rs"]
mod build_inputs;

fn main() -> ExitCode {
    std::hint::black_box((nodekit::MANIFEST, &BUILD));

    match (|| -> Result<(), https::Error> {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let attester = Attester::open()?;
        engine::run(key, attester, engine::Engine::new())
    })() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nodekit: {error}");
            ExitCode::FAILURE
        }
    }
}

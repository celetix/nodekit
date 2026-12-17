//! Every Node owns one engine. Both current packages speak the vLLM protocol.
mod backend;
mod model;
mod mount;
mod process;

pub use crate::endpoint::State;
use crate::endpoint::{Endpoint, SOCKET, Serving};
pub use model::Model;
pub(crate) use model::validate_name as valid_model_name;
pub use process::Engine;

pub(crate) fn run(
    key: rcgen::KeyPair,
    attester: ::attestation::tdx::Attester,
    control: Engine,
) -> Result<(), crate::https::Error> {
    let (serving, driver) = control.attach()?;
    let manager = crate::state::runtime::Management::new(control);
    crate::serve_node(
        key,
        attester,
        &crate::BUILD,
        serving,
        driver,
        move |request, certificates| {
            let manager = std::sync::Arc::clone(&manager);
            async move { manager.handle(request, &certificates).await }
        },
    )
}

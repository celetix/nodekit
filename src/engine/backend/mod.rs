//! Engine control protocol, independent of the package selected by Nix.
mod vllm;

use super::{Endpoint, Model};
pub(super) use vllm::Vllm;

pub(super) trait Backend: Send + Sync + 'static {
    fn command(&self, model: &Model) -> std::process::Command;
    fn ready(&self, endpoint: &Endpoint) -> impl Future<Output = bool> + Send;
    fn drain(&self, endpoint: &Endpoint) -> impl Future<Output = bool> + Send;
}

#[cfg(not(feature = "fs-verity"))]
compile_error!("the vLLM Node requires the fs-verity feature");

use super::{Backend, Endpoint, Model};
use crate::engine::process;
use std::process::Command;

pub(in crate::engine) struct Vllm;

impl Backend for Vllm {
    fn command(&self, model: &Model) -> Command {
        // Both packaged entry points accept one served model name. The real
        // vLLM wrapper owns all additional flags, offline and cache settings.
        let mut command = process::isolated_command();
        command.arg(&model.name);
        command
    }

    async fn drain(&self, endpoint: &Endpoint) -> bool {
        endpoint
            .client
            .post("http://localhost/pause")
            .send()
            .await
            .is_ok_and(|reply| reply.status() == hyper::StatusCode::NO_CONTENT)
    }

    async fn ready(&self, endpoint: &Endpoint) -> bool {
        let client = &endpoint.client;
        let Ok(health) = client.get("http://localhost/health").send().await else {
            return false;
        };
        if health.status() != hyper::StatusCode::OK {
            return false;
        }
        let Ok(mut models) = client.get("http://localhost/v1/models").send().await else {
            return false;
        };
        if models.status() != hyper::StatusCode::OK {
            return false;
        }
        let mut data = Vec::new();
        loop {
            match models.chunk().await {
                Ok(Some(chunk)) if data.len() + chunk.len() <= 65536 => {
                    data.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                _ => return false,
            }
        }
        serde_json::from_slice::<serde_json::Value>(&data).is_ok_and(|v| {
            matches!(v["data"].as_array().map(Vec::as_slice), Some([model]) if model["id"] == endpoint.model)
        })
    }
}

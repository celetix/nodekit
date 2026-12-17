//! Local validation and acceptance only. No HTTP handler, writer authority,
//! engine admission or completion is implied by accepting a snapshot.
pub(crate) mod runtime;
use crate::model::{hub::Inventory, validate_source};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_BODY: usize = 64 * 1024;
// Fail closed instead of evicting an identity and permitting its reuse.
const MAX_IDENTITIES: usize = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    TooLarge,
    Malformed,
    Unsupported,
    Conflict,
    Unavailable,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    generation: i64,
    models: Vec<Delivery>,
    placements: Vec<Placement>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    id: String,
    source: String,
    revision: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Intent {
    Running,
    Draining,
    Stopped,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Placement {
    pub id: String,
    pub model: String,
    pub state: Intent,
}

#[derive(Clone, PartialEq, Eq)]
struct Content {
    source: String,
    revision: String,
}

impl Delivery {
    fn validate(self) -> Result<(String, Content), Rejection> {
        if self.id.contains('/') || crate::engine::valid_model_name(&self.id).is_err() {
            return Err(Rejection::Malformed);
        }
        validate_source(&self.source, &self.revision).map_err(|_| Rejection::Malformed)?;
        Ok((
            self.id,
            Content {
                source: self.source,
                revision: self.revision,
            },
        ))
    }
}

/// Owned by the serialized local driver. The caller must authenticate and
/// authorize the writer before parsing; all admission remains closed at boot.
#[derive(Default)]
pub struct Desired {
    generation: i64,
    models: BTreeMap<String, Content>,
    placement: Option<Placement>,
    cleaned: bool,
    // Keep process-lifetime identity fences across removal and re-addition.
    known: BTreeMap<String, Content>,
    retired: BTreeSet<String>,
}

impl Desired {
    #[must_use]
    pub fn generation(&self) -> i64 {
        self.generation
    }

    #[must_use]
    pub fn placement(&self) -> Option<&Placement> {
        self.placement.as_ref()
    }

    /// Resolve the complete file set from the public Hub before downloading any weights.
    ///
    /// # Errors
    /// Rejects missing models, origin failures and incomplete or altered inventories.
    pub async fn resolve(&self, id: &str) -> Result<Inventory, crate::https::Error> {
        let model = self.models.get(id).ok_or("model is not desired")?;
        Inventory::fetch(&model.source, &model.revision).await
    }

    /// Consume verified handles only if the exact execution is still current.
    /// Call on the serialized owner before allowing a generation to start.
    ///
    /// # Errors
    /// Rejects stale, draining or mismatched execution data and unsafe mounts.
    pub fn mount(
        &self,
        generation: i64,
        placement: &str,
        files: crate::model::store::VerifiedFiles,
    ) -> Result<crate::engine::Model, crate::https::Error> {
        let intent = self.placement.as_ref().ok_or("no desired execution")?;
        let model = &self.models[&intent.model];
        let identity = files.identity();
        if self.generation != generation
            || intent.id != placement
            || intent.state != Intent::Running
            || model.source != identity.source()
            || model.revision != identity.revision()
        {
            return Err("stale or mismatched model preparation".into());
        }
        crate::engine::Model::verified(intent.model.clone(), intent.id.clone(), files)
    }

    /// Called only after local teardown, reaping and cgroup checks. A remote
    /// stopped intent, an EOF or an obsolete completion is not confirmation.
    #[must_use]
    pub fn confirm_cleanup(&mut self, generation: i64, id: &str) -> bool {
        if generation != self.generation
            || !self
                .placement
                .as_ref()
                .is_some_and(|p| p.id == id && p.state == Intent::Stopped)
        {
            return false;
        }
        self.cleaned = true;
        true
    }

    /// Atomically accept pinned references, returning whether generation advanced.
    ///
    /// # Errors
    /// No rejection mutates the active intent. File lists and URLs are not accepted.
    pub fn accept(&mut self, body: &[u8]) -> Result<bool, Rejection> {
        if body.len() > MAX_BODY {
            return Err(Rejection::TooLarge);
        }
        let next: Snapshot = serde_json::from_slice(body).map_err(|_| Rejection::Malformed)?;
        if next.generation <= 0 {
            return Err(Rejection::Malformed);
        }
        if next.generation < self.generation {
            return Err(Rejection::Conflict);
        }
        if next.placements.len() > 1 || next.models.len() > 32 + next.placements.len() {
            return Err(Rejection::Unsupported);
        }
        let mut models = BTreeMap::new();
        for item in next.models {
            let (id, model) = item.validate()?;
            if self.known.get(&id).is_some_and(|old| old != &model) {
                return Err(Rejection::Conflict);
            }
            if models.insert(id, model).is_some() {
                return Err(Rejection::Malformed);
            }
        }
        let placement = next.placements.into_iter().next();
        if placement
            .as_ref()
            .is_some_and(|p| !crate::valid_id(&p.id, 6) || !models.contains_key(&p.model))
        {
            return Err(Rejection::Malformed);
        }
        let same = next.generation == self.generation;
        if same && (placement != self.placement || models.keys().ne(self.models.keys())) {
            return Err(Rejection::Conflict);
        }
        if placement
            .as_ref()
            .is_some_and(|p| self.retired.contains(&p.id))
        {
            return Err(Rejection::Conflict);
        }
        let added = models
            .keys()
            .filter(|id| !self.known.contains_key(*id))
            .count();
        if self.known.len() + added > MAX_IDENTITIES {
            return Err(Rejection::Unavailable);
        }
        if let Some(old) = &self.placement {
            match &placement {
                Some(p) if p.id == old.id => {
                    if p.model != old.model || p.state < old.state {
                        return Err(Rejection::Conflict);
                    }
                }
                _ if !self.cleaned => return Err(Rejection::Conflict),
                _ => {
                    if self.retired.len() == MAX_IDENTITIES {
                        return Err(Rejection::Unavailable);
                    }
                    self.retired.insert(old.id.clone());
                    self.cleaned = false;
                }
            }
        }
        for (id, model) in &models {
            self.known
                .entry(id.clone())
                .or_insert_with(|| model.clone());
        }
        self.models = models;
        self.placement = placement;
        self.generation = next.generation;
        Ok(!same)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn snapshot() -> Value {
        json!({"generation":1,"models":[{"id":"sku","source":"owner/model","revision":"a".repeat(40)}],
            "placements":[{"id":"pabc23","model":"sku","state":"running"}]})
    }

    #[test]
    fn idempotent_intent_stop_and_stale_completion() {
        let mut state = Desired::default();
        let mut data = snapshot();
        let apply = |s: &mut Desired, v: &Value| s.accept(&serde_json::to_vec(v).unwrap());
        assert_eq!(apply(&mut state, &data), Ok(true));
        assert_eq!(apply(&mut state, &data), Ok(false));
        let mut empty = json!({"generation":2,"models":[],"placements":[]});
        assert_eq!(apply(&mut state, &empty), Err(Rejection::Conflict));
        data["placements"][0]["state"] = json!("stopped");
        assert_eq!(apply(&mut state, &data), Err(Rejection::Conflict));
        data["generation"] = json!(2);
        assert_eq!(apply(&mut state, &data), Ok(true));
        assert_eq!(apply(&mut state, &snapshot()), Err(Rejection::Conflict));
        empty["generation"] = json!(3);
        assert!(!state.confirm_cleanup(1, "pabc23"));
        assert_eq!(apply(&mut state, &empty), Err(Rejection::Conflict));
        assert!(state.confirm_cleanup(2, "pabc23"));
        assert_eq!(apply(&mut state, &empty), Ok(true));
        let mut replay = snapshot();
        replay["generation"] = json!(4);
        assert_eq!(apply(&mut state, &replay), Err(Rejection::Conflict));
        replay["placements"][0]["id"] = json!("pabc24");
        replay["models"][0]["source"] = json!("other/repo");
        assert_eq!(apply(&mut state, &replay), Err(Rejection::Conflict));
        replay["models"][0]["source"] = json!("owner/model");
        replay["models"][0]["revision"] = json!("b".repeat(40));
        assert_eq!(apply(&mut state, &replay), Err(Rejection::Conflict));
        replay["models"][0]["revision"] = json!("a".repeat(40));
        assert_eq!(apply(&mut state, &replay), Ok(true));
    }

    #[test]
    fn rejects_unresolved_or_untrusted_delivery_without_partial_acceptance() {
        let mut state = Desired::default();
        for (field, value) in [
            ("/models/0/source", json!("https://evil.invalid/x")),
            ("/models/0/revision", json!("main")),
            ("/placements/0/model", json!("other")),
            ("/models/0/revision", json!("0".repeat(40))),
            ("/generation", json!(0)),
        ] {
            let mut body = snapshot();
            *body.pointer_mut(field).unwrap() = value;
            assert!(state.accept(&serde_json::to_vec(&body).unwrap()).is_err());
            assert_eq!(state.generation(), 0);
        }
        for key in ["digest", "size", "files", "url", "bucket"] {
            let mut body = snapshot();
            body["models"][0][key] = json!(format!("sha256:{}", "b".repeat(64)));
            assert_eq!(
                state.accept(&serde_json::to_vec(&body).unwrap()),
                Err(Rejection::Malformed)
            );
        }
    }
}

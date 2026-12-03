//! Build-time composition, independent of provider and evidence format.
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Target {
    #[default]
    Node,
    Ca,
}

impl Target {
    /// Parse the exact build-target label without aliases.
    ///
    /// # Errors
    /// Rejects unknown or noncanonical labels.
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "node" => Ok(Self::Node),
            "ca" => Ok(Self::Ca),
            _ => bail!("unknown image target: {value}"),
        }
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Ca => "ca",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_are_exact_labels_and_round_trip() {
        for target in [Target::Node, Target::Ca] {
            assert_eq!(Target::parse(target.as_str()).unwrap(), target);
            let json = serde_json::to_string(&target).unwrap();
            assert_eq!(json, format!("\"{}\"", target.as_str()));
            assert_eq!(serde_json::from_str::<Target>(&json).unwrap(), target);
        }
        for label in ["", "CA", "nodekit", "gcp", " ca", "ca "] {
            assert!(Target::parse(label).is_err());
            assert!(serde_json::from_value::<Target>(serde_json::json!(label)).is_err());
        }
    }

    #[test]
    fn default_remains_node_and_ca_is_a_distinct_composition() {
        assert_eq!(Target::default(), Target::Node);
        assert_ne!(Target::Node, Target::Ca);
    }
}

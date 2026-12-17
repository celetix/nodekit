use crate::https::Error;
#[cfg(test)]
use std::fs;
use std::{fs::File, sync::Arc};

/// A trusted local assignment, never a pathname or model selected by a task.
/// The descriptor pins the prepared mount across engine restarts.
#[derive(Clone)]
pub struct Model {
    pub(super) name: String,
    pub(super) root: Arc<File>,
    pub(super) draining: bool,
    projection: Projection,
}

#[derive(Clone)]
enum Projection {
    Mounted(Arc<super::mount::MountedModel>),
    // Only the unprivileged watch-state tests have no mount namespace.
    #[cfg(test)]
    InMemory(crate::model::Identity),
}

impl Model {
    #[cfg(test)]
    pub(super) fn fixture(name: &str) -> Self {
        Self {
            name: name.into(),
            root: Arc::new(tempfile::tempfile().unwrap()),
            draining: false,
            projection: Projection::InMemory(
                crate::model::Identity::measure(
                    "test/fixture",
                    &"a".repeat(40),
                    &[crate::model::ModelFile {
                        path: "config.json".into(),
                        size: 2,
                        sha256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
                            .into(),
                    }],
                    |_| Ok(&b"{}"[..]),
                )
                .unwrap(),
            ),
        }
    }

    pub(crate) fn verified(
        name: String,
        placement: String,
        files: crate::model::store::VerifiedFiles,
    ) -> Result<Self, Error> {
        validate_name(&name)?;
        let (mounted, root) = super::mount::MountedModel::create(placement, files)?;
        Ok(Self {
            name,
            root: Arc::new(root),
            draining: false,
            projection: Projection::Mounted(Arc::new(mounted)),
        })
    }

    /// The Placement and file identity belong to the same pinned projection.
    #[must_use]
    pub fn execution(&self) -> (&str, &crate::model::Identity) {
        match &self.projection {
            Projection::Mounted(view) => (&view.placement, view.identity()),
            #[cfg(test)]
            Projection::InMemory(identity) => ("pabc23", identity),
        }
    }

    #[cfg(test)]
    pub(crate) fn assert_readonly_fixture(&self) {
        use std::os::fd::AsRawFd as _;
        let path = format!("/proc/self/fd/{}/config.json", self.root.as_raw_fd());
        assert_eq!(fs::read(&path).unwrap(), b"{}");
        assert!(fs::write(&path, b"[]").is_err());
        assert!(
            File::create_new(format!("/proc/self/fd/{}/extra", self.root.as_raw_fd())).is_err()
        );
    }

    pub(super) fn same(&self, other: &Self) -> bool {
        self.name == other.name && Arc::ptr_eq(&self.root, &other.root)
    }
}

pub(crate) fn validate_name(name: &str) -> Result<(), Error> {
    if name.len() > 256
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./-".contains(&b))
        || name.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err("invalid engine model name".into());
    }
    Ok(())
}

//! Load scan-wide trust anchors once, keeping the primary policy separate.

use std::{collections::BTreeMap, path::PathBuf, str::FromStr, sync::Arc};

use testls_checks::TrustStore;

use super::{Cli, trust_store};

/// One `--compare-ca NAME=FILE` argument.
#[derive(Clone, Debug)]
pub(super) struct Bundle {
    /// User-facing identifier, independent of the file path.
    name: String,
    /// Local PEM trust bundle.
    path: PathBuf,
}

impl FromStr for Bundle {
    type Err = String;

    /// Parses the first equals as the separator so paths may contain equals.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (name, path) = s.split_once('=').ok_or("expected NAME=FILE")?;
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err(
                "bundle name must be 1–64 ASCII letters, digits, dots, underscores or hyphens"
                    .into(),
            );
        }
        if path.is_empty() {
            return Err("bundle file path is empty".into());
        }
        Ok(Self {
            name: name.to_owned(),
            path: path.into(),
        })
    }
}

/// Primary roots and optional comparison bundles shared across targets.
#[derive(Debug)]
pub(super) struct ScanRoots {
    /// The only store used for grading and baseline findings.
    pub(super) primary: TrustStore,
    /// Each named store is checked independently, not merged with the primary.
    pub(super) bundles: Arc<BTreeMap<String, TrustStore>>,
}

impl ScanRoots {
    /// Fail before scanning if any bundle is unusable or repeats a label.
    pub(super) fn load(cli: &Cli) -> Result<Self, String> {
        let mut bundles = BTreeMap::new();
        for bundle in &cli.compare_ca {
            match bundles.entry(bundle.name.clone()) {
                std::collections::btree_map::Entry::Occupied(_) => {
                    return Err(format!("duplicate --compare-ca name: {}", bundle.name));
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(trust_store(Some(&bundle.path), false)?);
                }
            }
        }
        Ok(Self {
            primary: trust_store(cli.ca_file.as_deref(), cli.system_roots)?,
            bundles: Arc::new(bundles),
        })
    }
}

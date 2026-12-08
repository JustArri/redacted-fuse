//! What bytes a regular file exposes, with a cache of scan results.
//!
//! Redaction changes file sizes, and `stat` must report the redacted size, so
//! a file is scanned the first time it is looked up and the result is cached.
//! Entries are validated against the source file's identity and timestamps,
//! so edits to the source are picked up on the next access.

use std::collections::HashMap;
use std::fs::{self, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tracing::{debug, warn};

use crate::policy::{PathClass, Policy};
use crate::redact::{self, Redaction, Scanned};

/// The bytes a file exposes through the mount.
pub(super) enum Content {
    /// Serve the source file as-is.
    Passthrough,
    /// Serve these bytes instead of the source.
    Replaced { data: Arc<[u8]>, why: Redaction },
}

impl Content {
    /// Size as seen through the mount.
    pub(super) fn size(&self, source_size: u64) -> u64 {
        match self {
            Content::Passthrough => source_size,
            Content::Replaced { data, .. } => data.len() as u64,
        }
    }

    pub(super) fn redaction(&self) -> Option<Redaction> {
        match self {
            Content::Passthrough => None,
            Content::Replaced { why, .. } => Some(*why),
        }
    }
}

/// Identifies one version of a source file.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl Stamp {
    fn of(md: &Metadata) -> Self {
        Self {
            dev: md.dev(),
            ino: md.ino(),
            size: md.size(),
            mtime: (md.mtime(), md.mtime_nsec()),
            ctime: (md.ctime(), md.ctime_nsec()),
        }
    }
}

pub(super) struct ContentCache {
    passthrough: Arc<Content>,
    path_rule: Arc<Content>,
    too_large: Arc<Content>,
    scanned: Mutex<HashMap<PathBuf, (Stamp, Arc<Content>)>>,
}

impl ContentCache {
    pub(super) fn new(policy: &Policy) -> Self {
        Self {
            passthrough: Arc::new(Content::Passthrough),
            path_rule: Arc::new(Content::Replaced {
                data: policy.markers().file_replacement.as_bytes().into(),
                why: Redaction::PathRule,
            }),
            too_large: Arc::new(Content::Replaced {
                data: policy.markers().file_replacement.as_bytes().into(),
                why: Redaction::TooLarge,
            }),
            scanned: Mutex::new(HashMap::new()),
        }
    }

    /// Content of the file at `real` (mount-relative `rel`), whose metadata
    /// is `md` and whose path class is `class`.
    pub(super) fn get(
        &self,
        policy: &Policy,
        real: &Path,
        rel: &Path,
        md: &Metadata,
        class: PathClass,
    ) -> io::Result<Arc<Content>> {
        if !md.is_file() {
            return Ok(self.passthrough.clone());
        }
        if class == PathClass::Redacted {
            return Ok(self.path_rule.clone());
        }

        let stamp = Stamp::of(md);
        if let Some((s, c)) = self.scanned.lock().unwrap().get(rel)
            && *s == stamp
        {
            return Ok(c.clone());
        }

        let rules = policy.content_rules_for(rel);
        let content = if md.size() > policy.max_scan_bytes() {
            if rules.is_empty() {
                // Only markers could apply; scanning every big binary would
                // be slow, and markers in huge files are unlikely.
                debug!(target: "access", path = %rel.display(), size = md.size(), "too large to scan for markers");
                self.passthrough.clone()
            } else {
                // The config says this file needs redacting but we won't
                // scan it: fail closed rather than serve it unredacted.
                warn!(
                    target: "access",
                    path = %rel.display(),
                    size = md.size(),
                    max_scan_bytes = policy.max_scan_bytes(),
                    "too large to scan but redact_content rules apply: serving it fully \
                     redacted (raise max_scan_bytes to redact only the matches)"
                );
                self.too_large.clone()
            }
        } else {
            let mut data = Vec::with_capacity(md.size() as usize);
            fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(real)?
                .take(policy.max_scan_bytes() + 1)
                .read_to_end(&mut data)?;
            match redact::scan(&data, policy.markers(), &rules) {
                Scanned::Clean => self.passthrough.clone(),
                Scanned::Redacted { data, why } => Arc::new(Content::Replaced {
                    data: data.into(),
                    why,
                }),
            }
        };
        self.scanned
            .lock()
            .unwrap()
            .insert(rel.to_owned(), (stamp, content.clone()));
        Ok(content)
    }
}

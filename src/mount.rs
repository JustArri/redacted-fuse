//! Validating paths, choosing mount options, mounting and unmounting.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use fuser::{Config, MountOption, SessionACL};
use tracing::{info, warn};

use crate::fs::PassthroughFs;
use crate::policy::{Config as PolicyConfig, Policy};

/// Who besides the mounting user may use the mount.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Access {
    /// Only the mounting user (FUSE default).
    #[default]
    Owner,
    /// The mounting user and root (`allow_root`), e.g. for a Docker bind mount.
    RootAndOwner,
    /// Every user (`allow_other`).
    All,
}

/// A validated source / mountpoint pair with its policy, ready to mount.
pub struct Mount {
    source: PathBuf,
    mountpoint: PathBuf,
    policy: Policy,
    threads: usize,
    access: Access,
}

impl Mount {
    /// Canonicalizes and checks both paths and loads the policy from
    /// `config` (or uses the default: nothing hidden, markers active).
    /// `threads` is the number of FUSE worker threads (at least 1).
    pub fn new(
        source: &Path,
        mountpoint: &Path,
        config: Option<&Path>,
        threads: usize,
    ) -> Result<Self> {
        let source = source
            .canonicalize()
            .with_context(|| format!("source {source:?}"))?;
        let mountpoint = mountpoint
            .canonicalize()
            .with_context(|| format!("mountpoint {mountpoint:?}"))?;

        if !source.is_dir() {
            bail!("source {source:?} is not a directory");
        }
        // Mounting inside the source would make the view contain itself.
        if mountpoint.starts_with(&source) {
            bail!("mountpoint {mountpoint:?} must not be inside source {source:?}");
        }

        let policy = match config {
            None => Policy::passthrough(&source),
            Some(path) => {
                let path = path
                    .canonicalize()
                    .with_context(|| format!("config {path:?}"))?;
                // A config inside the source would tell the reader exactly
                // what is hidden; always hide it.
                let extra: Vec<PathBuf> = path
                    .strip_prefix(&source)
                    .ok()
                    .map(Path::to_path_buf)
                    .into_iter()
                    .collect();
                if !extra.is_empty() {
                    warn!("config {path:?} is inside the source; hiding it from the mount");
                }
                Policy::new(&source, PolicyConfig::load(&path)?, &extra)
                    .with_context(|| format!("config {path:?}"))?
            }
        };

        Ok(Self {
            source,
            mountpoint,
            policy,
            threads: threads.max(1),
            access: Access::Owner,
        })
    }

    /// Sets who besides the mounting user may use the mount.
    pub fn with_access(mut self, access: Access) -> Self {
        self.access = access;
        self
    }

    /// The canonical mountpoint (e.g. for a signal handler to unmount).
    pub fn mountpoint(&self) -> &Path {
        &self.mountpoint
    }

    /// The filesystem name shown in `/proc/*/mountinfo` for this mount.
    pub fn fs_name(&self) -> String {
        format!("redacted-fuse:{}", self.source.display())
    }

    /// Mounts and serves requests; blocks until the filesystem is unmounted
    /// *everywhere*: if another mount namespace holds a copy of the mount
    /// (e.g. a sandbox started while it was mounted), unmounting here alone
    /// does not end the session.
    pub fn run(self) -> Result<()> {
        let mut config = Config::default();
        // Deliberately NOT `ro` and NOT `default_permissions`: either would
        // make the kernel reject writes before they reach us, so attempts
        // could not be logged. Read-only is enforced in `fs` instead.
        config.mount_options.extend([
            MountOption::FSName(self.fs_name()),
            MountOption::Subtype("redacted-fuse".into()),
            MountOption::NoDev,
            MountOption::NoSuid,
        ]);
        config.n_threads = Some(self.threads);
        config.acl = match self.access {
            Access::Owner => SessionACL::Owner,
            Access::RootAndOwner => SessionACL::RootAndOwner,
            Access::All => SessionACL::All,
        };
        if self.access != Access::Owner {
            info!("access: {:?} (requires user_allow_other in /etc/fuse.conf)", self.access);
        }

        info!(
            "mounting {:?} read-only at {:?}",
            self.source, self.mountpoint
        );
        let fs = PassthroughFs::new(self.source, self.policy);
        fuser::mount(fs, &self.mountpoint, &config).context("FUSE session failed")?;
        info!("unmounted");
        Ok(())
    }
}

/// Unmounts `mountpoint`, which makes a running [`Mount::run`] return.
///
/// Tries a direct `umount2` first, which works when we are root (including
/// root inside a user namespace), then the setuid `fusermount3 -u` helper.
pub fn unmount(mountpoint: &Path) -> Result<()> {
    let direct = CString::new(mountpoint.as_os_str().as_bytes())
        // SAFETY: valid NUL-terminated path.
        .is_ok_and(|c| unsafe { libc::umount2(c.as_ptr(), 0) } == 0);
    if direct {
        return Ok(());
    }
    let status = Command::new("fusermount3")
        .arg("-u")
        .arg(mountpoint)
        .status()
        .context("running fusermount3")?;
    if !status.success() {
        bail!("fusermount3 -u failed ({status})");
    }
    Ok(())
}

/// Processes (one per mount namespace) that still have the mount named
/// `fs_name` in their mount table, as `(pid, command name)`. Only processes
/// whose `/proc` entries we may read are seen.
pub fn mount_holders(fs_name: &str) -> Vec<(u32, String)> {
    // mountinfo escapes spaces, tabs, newlines and backslashes as octal.
    let escaped: String = fs_name
        .chars()
        .map(|c| match c {
            ' ' => "\\040".to_owned(),
            '\t' => "\\011".to_owned(),
            '\n' => "\\012".to_owned(),
            '\\' => "\\134".to_owned(),
            c => c.to_string(),
        })
        .collect();
    let needle = format!(" {escaped} ");
    let me = std::process::id();

    let mut seen_ns = std::collections::HashSet::new();
    let mut holders = Vec::new();
    let Ok(procs) = std::fs::read_dir("/proc") else {
        return holders;
    };
    for entry in procs.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if pid == me {
            continue;
        }
        let dir = entry.path();
        let holds = std::fs::read_to_string(dir.join("mountinfo"))
            // The type is `fuse.redacted-fuse` via fusermount3 but plain `fuse`
            // when mounted directly; the source field (our fs name) is unique.
            .is_ok_and(|m| {
                m.lines()
                    .any(|l| l.contains(" - fuse") && l.contains(&needle))
            });
        if !holds {
            continue;
        }
        // One representative process per mount namespace is enough.
        let ns = std::fs::read_link(dir.join("ns/mnt")).ok();
        if !seen_ns.insert(ns) {
            continue;
        }
        let comm = std::fs::read_to_string(dir.join("comm")).unwrap_or_default();
        holders.push((pid, comm.trim_end().to_owned()));
    }
    holders
}

//! Inode-number <-> relative-path bookkeeping.
//!
//! Inode numbers are our own, assigned per mount-relative path, so the mount
//! never exposes the source's real inode numbers and later redaction logic
//! can key on paths.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use fuser::INodeNo;

pub(super) struct Inodes {
    by_ino: HashMap<u64, Node>,
    by_path: HashMap<PathBuf, u64>,
    next_ino: u64,
}

struct Node {
    /// Path relative to the source root ("" for the root itself).
    path: PathBuf,
    /// Kernel lookup count; the node is dropped when it reaches zero.
    nlookup: u64,
}

impl Inodes {
    pub(super) fn new() -> Self {
        let mut by_ino = HashMap::new();
        let mut by_path = HashMap::new();
        by_ino.insert(
            INodeNo::ROOT.0,
            Node {
                path: PathBuf::new(),
                nlookup: 1,
            },
        );
        by_path.insert(PathBuf::new(), INodeNo::ROOT.0);
        Self {
            by_ino,
            by_path,
            next_ino: INodeNo::ROOT.0 + 1,
        }
    }

    /// Relative path of `ino`, if the kernel still holds a reference to it.
    pub(super) fn path(&self, ino: INodeNo) -> Option<PathBuf> {
        self.by_ino.get(&ino.0).map(|n| n.path.clone())
    }

    /// Inode already assigned to `path`, without touching its lookup count.
    pub(super) fn ino_of(&self, path: &Path) -> Option<u64> {
        self.by_path.get(path).copied()
    }

    /// Returns the inode for `path`, creating it if needed, and bumps its lookup count.
    pub(super) fn lookup(&mut self, path: PathBuf) -> u64 {
        if let Some(&ino) = self.by_path.get(&path) {
            if let Some(node) = self.by_ino.get_mut(&ino) {
                node.nlookup += 1;
            }
            return ino;
        }
        let ino = self.next_ino;
        self.next_ino += 1;
        self.by_path.insert(path.clone(), ino);
        self.by_ino.insert(ino, Node { path, nlookup: 1 });
        ino
    }

    /// Drops `n` kernel references to `ino`, forgetting it when none remain.
    pub(super) fn forget(&mut self, ino: INodeNo, n: u64) {
        if ino == INodeNo::ROOT {
            return;
        }
        let remove = match self.by_ino.get_mut(&ino.0) {
            Some(node) => {
                node.nlookup = node.nlookup.saturating_sub(n);
                node.nlookup == 0
            }
            None => false,
        };
        if remove && let Some(node) = self.by_ino.remove(&ino.0) {
            self.by_path.remove(&node.path);
        }
    }
}

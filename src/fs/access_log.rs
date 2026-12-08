//! Formatting helpers for the `access` log target.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::path::Path;

use fuser::{Errno, INodeNo, Request};
use tracing::warn;

use super::PassthroughFs;

/// Who made a request. The process name is read from `/proc` lazily, only
/// when an event is actually emitted.
#[derive(Clone, Copy)]
pub(super) struct Caller {
    pid: u32,
}

impl Caller {
    pub(super) fn of(req: &Request) -> Self {
        Self { pid: req.pid() }
    }
}

impl fmt::Display for Caller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.pid == 0 {
            return f.write_str("kernel");
        }
        let comm = fs::read_to_string(format!("/proc/{}/comm", self.pid)).unwrap_or_default();
        match comm.trim_end() {
            "" => write!(f, "{}", self.pid),
            name => write!(f, "{}[{}]", name, self.pid),
        }
    }
}

/// Mount-relative path for log output: "/" for the root, "/a/b" otherwise.
pub(super) struct Shown<'a>(pub(super) &'a Path);

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "/{}", self.0.display())
    }
}

impl PassthroughFs {
    /// Mount-relative display path of `ino` (or "?" if unknown).
    pub(super) fn shown(&self, ino: INodeNo) -> String {
        match self.rel_path(ino) {
            Ok(p) => Shown(&p).to_string(),
            Err(_) => format!("?(ino {})", ino.0),
        }
    }

    /// Mount-relative display path of `name` inside directory `parent`.
    pub(super) fn shown_child(&self, parent: INodeNo, name: &OsStr) -> String {
        match self.rel_path(parent) {
            Ok(p) => Shown(&p.join(name)).to_string(),
            Err(_) => format!("?(ino {})/{}", parent.0, name.to_string_lossy()),
        }
    }

    /// Logs a refused write attempt and returns the error to reply with.
    pub(super) fn refuse(
        &self,
        req: &Request,
        op: &str,
        path: &str,
        detail: Option<&str>,
    ) -> Errno {
        let caller = Caller::of(req);
        match detail {
            // `%path` (Display) so it prints unquoted, like every other event.
            Some(detail) => {
                warn!(target: "access", op, path = %path, %caller, detail, "refused: read-only")
            }
            None => warn!(target: "access", op, path = %path, %caller, "refused: read-only"),
        }
        Errno::EROFS
    }
}

//! Read-only passthrough filesystem.
//!
//! Every request is served from the source directory. Inode numbers are our
//! own (assigned per relative path), so the mount never exposes the source's
//! real inode numbers in `stat`, and later redaction logic can key on paths.
//!
//! The mount is read-only by *this code*, not by the kernel: it is mounted
//! without `ro` and without `default_permissions` so that every write attempt
//! reaches us and can be logged. Each write-type operation must therefore
//! refuse with EROFS — see the "Write operations" section below.
//! (Only the mounting user can access the mount at all, since `allow_other`
//! is not set, so read permissions are still enforced by the source
//! filesystem when we open files on that user's behalf.)
//!
//! On top of that, the [`Policy`] decides per path:
//! - hidden paths never appear in listings and look up as ENOENT;
//! - "empty" directories are listed but have no entries;
//! - redacted files (by path rule or marker) expose replacement bytes, and
//!   `stat` reports the size of those bytes;
//! - renamed entries are listed under a keyed-hash pseudonym. Internally all
//!   paths stay real (inodes map to real paths); names are translated only
//!   at the boundary: listings show pseudonyms, `lookup` maps them back, and
//!   the real name of a renamed entry does not resolve.
//!
//! Every access is traced under the `access` target:
//! - `warn`: every refused write attempt
//! - `info`: open / opendir / readlink and a summary on close
//! - `debug`: lookups and individual read chunks
//! - `trace`: getattr / access / statfs (very chatty)

mod access_log;
mod attr;
mod content;
mod inodes;

use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use fuser::{
    AccessFlags, BsdFileFlags, CopyFileRangeFlags, Errno, FileAttr, FileHandle, FileType,
    Filesystem, FopenFlags, Generation, INodeNo, LockOwner, OpenAccMode, OpenFlags, RenameFlags,
    ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen,
    ReplyStatfs, ReplyWrite, ReplyXattr, Request, TimeOrNow, WriteFlags,
};
use tracing::{debug, info, trace, warn};

use crate::policy::{PSEUDONYM_PREFIX, PathClass, Policy, SymlinkMode, resolve_link_target};
use crate::redact::Redaction;
use access_log::{Caller, Shown};
use attr::{file_type, to_attr};
use content::{Content, ContentCache};
use inodes::Inodes;

/// How long the kernel may cache attributes and directory entries.
const TTL: Duration = Duration::from_secs(1);

/// Where an open file's bytes come from.
enum Source {
    File(File),
    Buffer(Arc<[u8]>),
}

/// An open file handle, with counters for the close summary.
struct OpenFile {
    source: Source,
    redaction: Option<Redaction>,
    path: PathBuf,
    caller: Caller,
    reads: AtomicU64,
    bytes: AtomicU64,
}

/// Outcome of resolving a name inside a directory.
enum Resolved {
    /// The real mount-relative path the name refers to.
    Found(PathBuf),
    /// The name is the *real* name of an entry shown under a pseudonym.
    RealNameOfRenamed(PathBuf),
    /// The source filesystem resolved the name, but only by ignoring case:
    /// no entry is spelled exactly like this.
    CaseMismatch(PathBuf),
    Missing,
}

/// Identifies one version of a directory's contents (any add, remove or
/// rename of an entry updates its mtime/ctime).
#[derive(Clone, Copy, PartialEq, Eq)]
struct DirStamp {
    dev: u64,
    ino: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl DirStamp {
    fn of(md: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: md.dev(),
            ino: md.ino(),
            mtime: (md.mtime(), md.mtime_nsec()),
            ctime: (md.ctime(), md.ctime_nsec()),
        }
    }
}

type DirNames = (DirStamp, Arc<std::collections::HashSet<OsString>>);

/// How `symlinks = "follow"` treats a link.
enum Follow {
    /// Served as its target, the canonical path outside the source.
    Target(PathBuf),
    /// Leads back to a directory it is reached through (or to one holding
    /// the source): following it would never end, so it is hidden.
    Loop,
    /// An ordinary link (its target is inside the source, or missing).
    No,
}

/// Log value for an optional redaction.
fn redaction_str(r: Option<Redaction>) -> String {
    r.map_or_else(|| "none".to_owned(), |r| r.to_string())
}

struct DirEntry {
    ino: u64,
    kind: FileType,
    name: OsString,
}

/// The FUSE filesystem: a read-only, policy-filtered view of `root`.
pub struct PassthroughFs {
    root: PathBuf,
    policy: Policy,
    content: ContentCache,
    inodes: Mutex<Inodes>,
    files: Mutex<HashMap<u64, Arc<OpenFile>>>,
    dirs: Mutex<HashMap<u64, Arc<Vec<DirEntry>>>>,
    next_fh: AtomicU64,
    /// `parent_real_rel/pseudonym` -> real rel path, filled by listings.
    pseudonyms: Mutex<HashMap<PathBuf, PathBuf>>,
    /// Exact entry names per directory, for case-exact lookups.
    dir_names: Mutex<HashMap<PathBuf, DirNames>>,
    /// Links already warned about for pointing outside the source.
    external_links: Mutex<HashSet<PathBuf>>,
    /// `symlinks = "follow"`: mount-relative path of each followed link ->
    /// its canonical target outside the source. Filled by lookups, which
    /// the kernel makes for every component before going below it.
    followed: Mutex<HashMap<PathBuf, PathBuf>>,
}

impl PassthroughFs {
    /// Creates a filesystem exposing `root` (which should be canonical)
    /// filtered through `policy`.
    pub fn new(root: PathBuf, policy: Policy) -> Self {
        Self {
            root,
            content: ContentCache::new(&policy),
            policy,
            inodes: Mutex::new(Inodes::new()),
            files: Mutex::new(HashMap::new()),
            dirs: Mutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            pseudonyms: Mutex::new(HashMap::new()),
            dir_names: Mutex::new(HashMap::new()),
            external_links: Mutex::new(HashSet::new()),
            followed: Mutex::new(HashMap::new()),
        }
    }

    /// Real path of `rel`. Followed links on the way are replaced by their
    /// targets.
    fn real(&self, rel: &Path) -> PathBuf {
        let followed = self.followed.lock().unwrap();
        if followed.is_empty() {
            return self.root.join(rel);
        }

        let mut real = self.root.clone();
        let mut prefix = PathBuf::new();
        for c in rel.components() {
            prefix.push(c);
            match followed.get(&prefix) {
                Some(target) => real.clone_from(target),
                None => real.push(c),
            }
        }
        real
    }

    /// Where the entry `rel` itself is: like [`Self::real`], but a followed
    /// link at `rel` is not replaced by its target.
    fn location(&self, rel: &Path) -> PathBuf {
        match (rel.parent(), rel.file_name()) {
            (Some(parent), Some(name)) => self.real(parent).join(name),
            _ => self.root.clone(),
        }
    }

    fn follows(&self) -> bool {
        self.policy.symlink_mode() == SymlinkMode::Follow
    }

    /// `symlinks = "follow"`: decides how the link at `rel` is shown and
    /// records followed links for [`Self::real`].
    fn follow(&self, rel: &Path) -> Follow {
        let target = match fs::canonicalize(self.location(rel)) {
            Ok(target) if !target.starts_with(&self.root) => target,
            _ => {
                self.followed.lock().unwrap().remove(rel);
                return Follow::No;
            }
        };

        let mut followed = self.followed.lock().unwrap();

        // Through a link to a directory holding the source, the source's own
        // files would appear under other paths, where its rules don't match.
        let looping = self.root.starts_with(&target)
            || rel
                .ancestors()
                .skip(1)
                .filter_map(|a| followed.get(a))
                .any(|above| above.starts_with(&target));

        if looping {
            followed.remove(rel);
            drop(followed);
            if self
                .external_links
                .lock()
                .unwrap()
                .insert(rel.to_path_buf())
            {
                warn!(
                    path = %Shown(rel), target = %target.display(),
                    "symlink leads to a directory it is reached through (or that holds the source): hidden (symlinks = \"follow\")"
                );
            }
            return Follow::Loop;
        }

        followed.insert(rel.to_path_buf(), target.clone());
        Follow::Target(target)
    }

    fn rel_path(&self, ino: INodeNo) -> Result<PathBuf, Errno> {
        self.inodes.lock().unwrap().path(ino).ok_or(Errno::ENOENT)
    }

    fn alloc_fh(&self) -> u64 {
        self.next_fh.fetch_add(1, Ordering::Relaxed)
    }

    /// Maps a name the kernel asks for inside directory `parent` (real rel
    /// path) to the real entry: real names of non-renamed entries resolve
    /// directly, pseudonyms resolve to their entry, and real names of renamed
    /// entries do not resolve at all.
    fn resolve_child(&self, parent: &Path, name: &OsStr) -> Resolved {
        let direct = parent.join(name);
        if let Ok((md, _)) = self.stat(&direct) {
            // On a case-insensitive source, `.GIT` would open `.git` and
            // slip past every case-sensitive rule. Only exact names count.
            if !self.has_exact_entry(parent, name) {
                return Resolved::CaseMismatch(direct);
            }
            return if self.policy.is_renamed(&direct, md.is_dir()) {
                Resolved::RealNameOfRenamed(direct)
            } else {
                Resolved::Found(direct)
            };
        }
        if !name.as_bytes().starts_with(PSEUDONYM_PREFIX.as_bytes()) {
            return Resolved::Missing;
        }

        // Known from a listing? Verify it still maps to the same name.
        let cached = self.pseudonyms.lock().unwrap().get(&direct).cloned();
        if let Some(real) = cached
            && let Ok((md, _)) = self.stat(&real)
            && self.policy.is_renamed(&real, md.is_dir())
            && self.policy.pseudonym(&real, md.is_dir()) == name
        {
            return Resolved::Found(real);
        }

        // Not listed yet (e.g. a path typed directly): scan the directory.
        let Ok(iter) = fs::read_dir(self.real(parent)) else {
            return Resolved::Missing;
        };
        for entry in iter.flatten() {
            let child = parent.join(entry.file_name());
            let is_dir = entry
                .file_type()
                .is_ok_and(|t| self.shown_as_dir(&child, t));
            if self.policy.is_renamed(&child, is_dir)
                && self.policy.pseudonym(&child, is_dir) == name
            {
                self.pseudonyms
                    .lock()
                    .unwrap()
                    .insert(direct, child.clone());
                return Resolved::Found(child);
            }
        }
        Resolved::Missing
    }

    /// True if directory `parent` has an entry spelled exactly `name`.
    /// Listings are cached per directory and re-read when it changes.
    fn has_exact_entry(&self, parent: &Path, name: &OsStr) -> bool {
        let Ok(md) = fs::symlink_metadata(self.real(parent)) else {
            return false;
        };
        let stamp = DirStamp::of(&md);
        if let Some((s, names)) = self.dir_names.lock().unwrap().get(parent)
            && *s == stamp
        {
            return names.contains(name);
        }
        let Ok(iter) = fs::read_dir(self.real(parent)) else {
            return false;
        };
        let names: std::collections::HashSet<OsString> =
            iter.flatten().map(|e| e.file_name()).collect();
        let found = names.contains(name);
        self.dir_names
            .lock()
            .unwrap()
            .insert(parent.to_owned(), (stamp, Arc::new(names)));
        found
    }

    /// `lstat` of `rel` plus its policy class. In follow mode a link that
    /// leaves the source gives its target's metadata instead.
    fn stat(&self, rel: &Path) -> io::Result<(Metadata, PathClass)> {
        let md = fs::symlink_metadata(self.location(rel))?;
        self.resolve(rel, md)
    }

    /// Metadata and class of the entry `rel`, whose own (`lstat`) metadata
    /// is `md`.
    fn resolve(&self, rel: &Path, md: Metadata) -> io::Result<(Metadata, PathClass)> {
        if self.follows() {
            if !md.file_type().is_symlink() {
                // It may have been a followed link before.
                self.followed.lock().unwrap().remove(rel);
            } else {
                match self.follow(rel) {
                    Follow::Target(target) => {
                        let md = fs::metadata(target)?;
                        let class = self.policy.classify(rel, md.is_dir());
                        return Ok((md, class));
                    }
                    Follow::Loop => return Ok((md, PathClass::Hidden)),
                    Follow::No => {}
                }
            }
        }
        let class = self.classify(rel, md.file_type());
        Ok((md, class))
    }

    /// Whether the entry `rel` of type `ft` is shown as a directory.
    fn shown_as_dir(&self, rel: &Path, ft: fs::FileType) -> bool {
        if ft.is_symlink() && self.follows() {
            self.stat(rel).is_ok_and(|(md, _)| md.is_dir())
        } else {
            ft.is_dir()
        }
    }

    /// Policy class of `rel`, whose type is `ft` (symlinks are judged by
    /// their target too).
    fn classify(&self, rel: &Path, ft: fs::FileType) -> PathClass {
        if !ft.is_symlink() {
            return self.policy.classify(rel, ft.is_dir());
        }
        match fs::read_link(self.real(rel)) {
            Ok(target) => {
                let class = self.policy.classify_symlink(rel, &target, |t| {
                    fs::symlink_metadata(self.real(t)).is_ok_and(|m| m.is_dir())
                });
                if class == PathClass::Visible && self.policy.symlink_mode() == SymlinkMode::All {
                    self.warn_if_external(rel, &target);
                }
                class
            }
            // Can't tell where it points: don't show it.
            Err(_) => PathClass::Hidden,
        }
    }

    /// Warns (once per link) that the shown link at `rel` leads outside the
    /// source, where no rule applies: the reader gets the real files.
    fn warn_if_external(&self, rel: &Path, target: &Path) {
        let external = match fs::canonicalize(self.real(rel)) {
            Ok(real) => !real.starts_with(&self.root),
            // Dangling: judge by the link text.
            Err(_) => resolve_link_target(rel, target).is_none(),
        };
        if external
            && self
                .external_links
                .lock()
                .unwrap()
                .insert(rel.to_path_buf())
        {
            warn!(
                path = %Shown(rel), target = %target.display(),
                "symlink points outside the source: no rules apply behind it (symlinks = \"all\")"
            );
        }
    }

    /// Exposed content of `rel` (scans the file on a cache miss).
    fn content(&self, rel: &Path, md: &Metadata, class: PathClass) -> io::Result<Arc<Content>> {
        self.content
            .get(&self.policy, &self.real(rel), rel, md, class)
    }

    /// Attributes as seen through the mount (redacted size for files).
    fn attr_for(&self, ino: u64, rel: &Path, md: &Metadata, class: PathClass) -> FileAttr {
        let mut attr = to_attr(ino, md);
        match self.content(rel, md, class) {
            Ok(c) => {
                attr.size = c.size(md.len());
                attr.blocks = attr.size.div_ceil(512);
            }
            Err(e) => {
                debug!(target: "access", path = %Shown(rel), error = %e, "could not scan for markers");
            }
        }
        attr
    }
}

impl Filesystem for PassthroughFs {
    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let parent_path = match self.rel_path(parent) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let rel = match self.resolve_child(&parent_path, name) {
            Resolved::Found(rel) => rel,
            Resolved::RealNameOfRenamed(rel) => {
                // The caller knows (or guessed) a real name that is listed
                // under a pseudonym. Deny it exists, but record the probe.
                info!(target: "access", op = "lookup", path = %Shown(&rel), caller = %Caller::of(req), "hidden: real name of renamed entry");
                return reply.error(Errno::ENOENT);
            }
            Resolved::CaseMismatch(rel) => {
                info!(target: "access", op = "lookup", path = %Shown(&rel), caller = %Caller::of(req), "refused: name differs in case from the entry on disk");
                return reply.error(Errno::ENOENT);
            }
            Resolved::Missing => {
                let rel = parent_path.join(name);
                debug!(target: "access", op = "lookup", path = %Shown(&rel), caller = %Caller::of(req), error = "not found");
                return reply.error(Errno::ENOENT);
            }
        };
        match self.stat(&rel) {
            Ok((_, PathClass::Hidden)) => {
                // Someone asked for a hidden path by name: worth knowing.
                info!(target: "access", op = "lookup", path = %Shown(&rel), caller = %Caller::of(req), "hidden");
                reply.error(Errno::ENOENT);
            }
            Ok((md, class)) => {
                debug!(target: "access", op = "lookup", path = %Shown(&rel), caller = %Caller::of(req));
                let ino = self.inodes.lock().unwrap().lookup(rel.clone());
                reply.entry(&TTL, &self.attr_for(ino, &rel, &md, class), Generation(0));
            }
            Err(e) => {
                debug!(target: "access", op = "lookup", path = %Shown(&rel), caller = %Caller::of(req), error = %e);
                reply.error(e.into());
            }
        }
    }

    fn forget(&self, _req: &Request, ino: INodeNo, nlookup: u64) {
        self.inodes.lock().unwrap().forget(ino, nlookup);
    }

    fn getattr(&self, req: &Request, ino: INodeNo, _fh: Option<FileHandle>, reply: ReplyAttr) {
        let rel = match self.rel_path(ino) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        trace!(target: "access", op = "getattr", path = %Shown(&rel), caller = %Caller::of(req));
        match self.stat(&rel) {
            Ok((_, PathClass::Hidden)) => reply.error(Errno::ENOENT),
            Ok((md, class)) => reply.attr(&TTL, &self.attr_for(ino.0, &rel, &md, class)),
            Err(e) => reply.error(e.into()),
        }
    }

    fn readlink(&self, req: &Request, ino: INodeNo, reply: ReplyData) {
        let rel = match self.rel_path(ino) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        // Re-check: the link may have been re-pointed since it was looked up.
        if matches!(self.stat(&rel), Ok((_, PathClass::Hidden))) {
            info!(target: "access", op = "readlink", path = %Shown(&rel), caller = %Caller::of(req), "hidden");
            return reply.error(Errno::ENOENT);
        }
        match fs::read_link(self.real(&rel)) {
            Ok(target) => {
                info!(target: "access", op = "readlink", path = %Shown(&rel), caller = %Caller::of(req), link = %target.display());
                reply.data(target.as_os_str().as_bytes());
            }
            Err(e) => {
                info!(target: "access", op = "readlink", path = %Shown(&rel), caller = %Caller::of(req), error = %e);
                reply.error(e.into());
            }
        }
    }

    fn open(&self, req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let rel = match self.rel_path(ino) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let caller = Caller::of(req);
        let mode = flags.acc_mode();
        if mode != OpenAccMode::O_RDONLY {
            let detail = format!("{mode:?}");
            return reply.error(self.refuse(req, "open", &Shown(&rel).to_string(), Some(&detail)));
        }
        // Decide the content at open time; the handle keeps that snapshot.
        let opened = self.stat(&rel).and_then(|(md, class)| {
            if class == PathClass::Hidden {
                return Err(io::Error::from_raw_os_error(libc::ENOENT));
            }
            let content = self.content(&rel, &md, class)?;
            let source = match &*content {
                Content::Passthrough => Source::File(
                    fs::OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(self.real(&rel))?,
                ),
                Content::Replaced { data, .. } => Source::Buffer(data.clone()),
            };
            Ok((source, content.redaction()))
        });
        match opened {
            Ok((source, redaction)) => {
                let fh = self.alloc_fh();
                info!(target: "access", op = "open", path = %Shown(&rel), %caller, fh, redaction = %redaction_str(redaction));
                self.files.lock().unwrap().insert(
                    fh,
                    Arc::new(OpenFile {
                        source,
                        redaction,
                        path: rel,
                        caller,
                        reads: AtomicU64::new(0),
                        bytes: AtomicU64::new(0),
                    }),
                );
                reply.opened(FileHandle(fh), FopenFlags::empty());
            }
            Err(e) => {
                info!(target: "access", op = "open", path = %Shown(&rel), %caller, error = %e);
                reply.error(e.into());
            }
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let Some(of) = self.files.lock().unwrap().get(&fh.0).cloned() else {
            return reply.error(Errno::EBADF);
        };
        let file = match &of.source {
            Source::Buffer(data) => {
                let start = (offset as usize).min(data.len());
                let end = start.saturating_add(size as usize).min(data.len());
                of.reads.fetch_add(1, Ordering::Relaxed);
                of.bytes.fetch_add((end - start) as u64, Ordering::Relaxed);
                debug!(target: "access", op = "read", path = %Shown(&of.path), fh = fh.0, offset, len = end - start, "redacted");
                return reply.data(&data[start..end]);
            }
            Source::File(file) => file,
        };
        let mut buf = vec![0u8; size as usize];
        let mut filled = 0;
        while filled < buf.len() {
            match file.read_at(&mut buf[filled..], offset + filled as u64) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    warn!(target: "access", op = "read", path = %Shown(&of.path), fh = fh.0, offset, error = %e);
                    return reply.error(e.into());
                }
            }
        }
        of.reads.fetch_add(1, Ordering::Relaxed);
        of.bytes.fetch_add(filled as u64, Ordering::Relaxed);
        debug!(target: "access", op = "read", path = %Shown(&of.path), fh = fh.0, offset, len = filled);
        reply.data(&buf[..filled]);
    }

    // Called on every close(); nothing to write back on a read-only mount.
    fn flush(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _fh: FileHandle,
        _lock_owner: LockOwner,
        reply: ReplyEmpty,
    ) {
        reply.ok();
    }

    fn release(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        if let Some(of) = self.files.lock().unwrap().remove(&fh.0) {
            // One line per open/close pair, saying what was actually served.
            info!(
                target: "access",
                op = "close",
                path = %Shown(&of.path),
                caller = %of.caller,
                fh = fh.0,
                reads = of.reads.load(Ordering::Relaxed),
                bytes = of.bytes.load(Ordering::Relaxed),
                redaction = %redaction_str(of.redaction),
            );
        }
        reply.ok();
    }

    fn opendir(&self, req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let rel = match self.rel_path(ino) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        let caller = Caller::of(req);
        let class = match self.stat(&rel) {
            Ok((_, class)) => class,
            Err(e) => {
                info!(target: "access", op = "opendir", path = %Shown(&rel), %caller, error = %e);
                return reply.error(e.into());
            }
        };
        if class == PathClass::Hidden {
            return reply.error(Errno::ENOENT);
        }
        let iter = match fs::read_dir(self.real(&rel)) {
            Ok(it) => it,
            Err(e) => {
                info!(target: "access", op = "opendir", path = %Shown(&rel), %caller, error = %e);
                return reply.error(e.into());
            }
        };

        // Snapshot the listing at opendir time so offsets stay stable.
        let mut entries = vec![
            DirEntry {
                ino: ino.0,
                kind: FileType::Directory,
                name: ".".into(),
            },
            DirEntry {
                // The kernel ignores d_ino for "..", any non-zero value works.
                ino: ino.0,
                kind: FileType::Directory,
                name: "..".into(),
            },
        ];
        // An "empty" directory lists nothing at all.
        let iter = (class != PathClass::EmptyDir)
            .then_some(iter)
            .into_iter()
            .flatten();
        let mut hidden = 0usize;
        let mut renamed = 0usize;
        for entry in iter {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    info!(target: "access", op = "opendir", path = %Shown(&rel), %caller, error = %e);
                    return reply.error(e.into());
                }
            };
            let child = rel.join(entry.file_name());
            let Ok(ft) = entry.file_type() else {
                hidden += 1;
                continue;
            };
            // A followed link is listed as what it points to.
            let (ft, class) = if ft.is_symlink() && self.follows() {
                match entry.metadata().and_then(|md| self.resolve(&child, md)) {
                    Ok((md, class)) => (md.file_type(), class),
                    Err(_) => (ft, PathClass::Hidden),
                }
            } else {
                (ft, self.classify(&child, ft))
            };
            if class == PathClass::Hidden {
                hidden += 1;
                continue;
            }
            let kind = file_type(ft);
            // readdir's d_ino is informational; real numbers come from lookup.
            // Reuse ours when known, otherwise report a placeholder.
            let ino = self
                .inodes
                .lock()
                .unwrap()
                .ino_of(&child)
                .unwrap_or(u64::MAX);
            let is_dir = ft.is_dir();
            let name = if self.policy.is_renamed(&child, is_dir) {
                let pseudo = self.policy.pseudonym(&child, is_dir);
                self.pseudonyms
                    .lock()
                    .unwrap()
                    .insert(rel.join(&pseudo), child.clone());
                renamed += 1;
                pseudo
            } else {
                entry.file_name()
            };
            entries.push(DirEntry { ino, kind, name });
        }

        let fh = self.alloc_fh();
        info!(
            target: "access",
            op = "opendir",
            path = %Shown(&rel),
            %caller,
            fh,
            entries = entries.len() - 2,
            hidden,
            renamed,
            empty = class == PathClass::EmptyDir,
        );
        self.dirs.lock().unwrap().insert(fh, Arc::new(entries));
        reply.opened(FileHandle(fh), FopenFlags::empty());
    }

    fn readdir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        let Some(entries) = self.dirs.lock().unwrap().get(&fh.0).cloned() else {
            return reply.error(Errno::EBADF);
        };
        for (i, e) in entries.iter().enumerate().skip(offset as usize) {
            // The offset passed back to us is the index of the *next* entry.
            if reply.add(INodeNo(e.ino), (i + 1) as u64, e.kind, &e.name) {
                break;
            }
        }
        reply.ok();
    }

    fn releasedir(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.dirs.lock().unwrap().remove(&fh.0);
        reply.ok();
    }

    fn statfs(&self, req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        trace!(target: "access", op = "statfs", caller = %Caller::of(req));
        let Ok(c_root) = CString::new(self.root.as_os_str().as_bytes()) else {
            return reply.error(Errno::EIO);
        };
        let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: c_root is a valid NUL-terminated path and st is a valid out-pointer.
        if unsafe { libc::statvfs(c_root.as_ptr(), &mut st) } != 0 {
            return reply.error(io::Error::last_os_error().into());
        }
        reply.statfs(
            st.f_blocks,
            st.f_bfree,
            st.f_bavail,
            st.f_files,
            st.f_ffree,
            st.f_bsize as u32,
            st.f_namemax as u32,
            st.f_frsize as u32,
        );
    }

    fn access(&self, req: &Request, ino: INodeNo, mask: AccessFlags, reply: ReplyEmpty) {
        let rel = match self.rel_path(ino) {
            Ok(p) => p,
            Err(e) => return reply.error(e),
        };
        if mask.contains(AccessFlags::W_OK) {
            debug!(target: "access", op = "access", path = %Shown(&rel), caller = %Caller::of(req), error = "read-only");
            return reply.error(Errno::EROFS);
        }
        trace!(target: "access", op = "access", path = %Shown(&rel), caller = %Caller::of(req), mask = ?mask);
        // Without `default_permissions` the kernel asks us; answer with the
        // source filesystem's verdict for the mounting user.
        let Ok(c_path) = CString::new(self.real(&rel).as_os_str().as_bytes()) else {
            return reply.error(Errno::EIO);
        };
        // SAFETY: c_path is a valid NUL-terminated path.
        if unsafe { libc::access(c_path.as_ptr(), mask.bits()) } == 0 {
            reply.ok();
        } else {
            reply.error(io::Error::last_os_error().into());
        }
    }

    // Extended attributes are not exposed. ENOSYS makes the kernel stop asking.
    fn getxattr(
        &self,
        _req: &Request,
        _ino: INodeNo,
        _name: &OsStr,
        _size: u32,
        reply: ReplyXattr,
    ) {
        reply.error(Errno::ENOSYS);
    }

    fn listxattr(&self, _req: &Request, _ino: INodeNo, _size: u32, reply: ReplyXattr) {
        reply.error(Errno::ENOSYS);
    }

    // ---- Write operations ------------------------------------------------
    // The kernel does not enforce read-only for us (no `ro` mount option), so
    // every operation that could modify anything is overridden here to log
    // the attempt and refuse it. fuser's defaults would return ENOSYS, which
    // for some ops (e.g. `create`) makes the kernel retry another way.

    fn setattr(
        &self,
        req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        _fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        flags: Option<BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        let mut changes = Vec::new();
        if let Some(m) = mode {
            changes.push(format!("mode={:o}", m & 0o7777));
        }
        if uid.is_some() || gid.is_some() {
            changes.push(format!("owner={uid:?}:{gid:?}"));
        }
        if let Some(s) = size {
            changes.push(format!("size={s}"));
        }
        if atime.is_some() || mtime.is_some() {
            changes.push("times".into());
        }
        if flags.is_some() {
            changes.push("flags".into());
        }
        let detail = changes.join(",");
        reply.error(self.refuse(req, "setattr", &self.shown(ino), Some(&detail)));
    }

    fn mknod(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _rdev: u32,
        reply: ReplyEntry,
    ) {
        reply.error(self.refuse(req, "mknod", &self.shown_child(parent, name), None));
    }

    fn mkdir(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        reply: ReplyEntry,
    ) {
        reply.error(self.refuse(req, "mkdir", &self.shown_child(parent, name), None));
    }

    fn unlink(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        reply.error(self.refuse(req, "unlink", &self.shown_child(parent, name), None));
    }

    fn rmdir(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        reply.error(self.refuse(req, "rmdir", &self.shown_child(parent, name), None));
    }

    fn symlink(
        &self,
        req: &Request,
        parent: INodeNo,
        link_name: &OsStr,
        target: &Path,
        reply: ReplyEntry,
    ) {
        let detail = format!("-> {}", target.display());
        reply.error(self.refuse(
            req,
            "symlink",
            &self.shown_child(parent, link_name),
            Some(&detail),
        ));
    }

    fn rename(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        _flags: RenameFlags,
        reply: ReplyEmpty,
    ) {
        let detail = format!("-> {}", self.shown_child(newparent, newname));
        reply.error(self.refuse(
            req,
            "rename",
            &self.shown_child(parent, name),
            Some(&detail),
        ));
    }

    fn link(
        &self,
        req: &Request,
        ino: INodeNo,
        newparent: INodeNo,
        newname: &OsStr,
        reply: ReplyEntry,
    ) {
        let detail = format!("-> {}", self.shown_child(newparent, newname));
        reply.error(self.refuse(req, "link", &self.shown(ino), Some(&detail)));
    }

    fn create(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        _mode: u32,
        _umask: u32,
        _flags: i32,
        reply: ReplyCreate,
    ) {
        reply.error(self.refuse(req, "create", &self.shown_child(parent, name), None));
    }

    // Unreachable in practice (write opens are refused), kept as a backstop.
    fn write(
        &self,
        req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        offset: u64,
        data: &[u8],
        _write_flags: WriteFlags,
        _flags: OpenFlags,
        _lock_owner: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let detail = format!("offset={offset} len={}", data.len());
        reply.error(self.refuse(req, "write", &self.shown(ino), Some(&detail)));
    }

    fn fallocate(
        &self,
        req: &Request,
        ino: INodeNo,
        _fh: FileHandle,
        _offset: u64,
        _length: u64,
        _mode: i32,
        reply: ReplyEmpty,
    ) {
        reply.error(self.refuse(req, "fallocate", &self.shown(ino), None));
    }

    fn copy_file_range(
        &self,
        req: &Request,
        _ino_in: INodeNo,
        _fh_in: FileHandle,
        _offset_in: u64,
        ino_out: INodeNo,
        _fh_out: FileHandle,
        _offset_out: u64,
        _len: u64,
        _flags: CopyFileRangeFlags,
        reply: ReplyWrite,
    ) {
        reply.error(self.refuse(req, "copy_file_range", &self.shown(ino_out), None));
    }

    fn setxattr(
        &self,
        req: &Request,
        ino: INodeNo,
        name: &OsStr,
        _value: &[u8],
        _flags: i32,
        _position: u32,
        reply: ReplyEmpty,
    ) {
        let detail = name.to_string_lossy();
        reply.error(self.refuse(req, "setxattr", &self.shown(ino), Some(&detail)));
    }

    fn removexattr(&self, req: &Request, ino: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let detail = name.to_string_lossy();
        reply.error(self.refuse(req, "removexattr", &self.shown(ino), Some(&detail)));
    }
}

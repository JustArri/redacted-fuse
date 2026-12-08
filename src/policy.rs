//! What to hide and what to redact: the TOML config and its compiled form.
//!
//! ```toml
//! # Gone entirely: not listed, ENOENT on access.
//! hide   = [".git/", "build/", "*.o"]
//! # Also hidden: any entry whose *name* matches a regex (and its subtree).
//! hide_names = ['(?i)falcon']
//! # Directory is listed but appears empty (a matching *file* is redacted).
//! empty  = ["vendor/licensed/"]
//! # Listed with real names, but each file's whole content is replaced.
//! redact = ["src/engine/**", "!src/engine/include/**"]
//! # Listed under a keyed-hash pseudonym instead of the real name.
//! rename = ["src/engine/"]
//! # Which symlinks are shown: "internal" (default), "hide", "all" or "follow".
//! symlinks = "internal"
//!
//! [markers]
//! begin = "REDACT-BEGIN"
//! end   = "REDACT-END"
//! file  = "REDACT-FILE"
//! block_replacement = "/* (redacted) */"
//! file_replacement  = "/* (redacted) */\n"
//! ```
//!
//! Patterns use gitignore syntax relative to the source root, but each path
//! is matched on its own (itself first, then its parents; the last matching
//! pattern wins), so `!` re-includes work even under an excluded directory.
//! Rules are matched against real paths: an anchored pattern written through
//! a symlinked directory (`lib/x` with `lib -> vendor/lib`) is also
//! applied to the real path (`/vendor/lib/x`).
//!
//! Precedence: hide > empty > redact > `REDACT-FILE` marker > marker blocks
//! > `[[redact_content]]` regex rules (for files that can't carry markers).
//!
//! Symlinks: a link's *target text* is visible to anyone (`readlink`), and
//! targets outside the tree are resolved by the kernel outside the mount.
//! In `internal` mode a link is hidden unless its target, resolved lexically
//! against the link's directory, stays inside the tree and is not hidden.
//! (Following a kept link still goes through the mount, so the target's own
//! rules apply: a link to a redacted file shows redacted content.)
//! In `follow` mode a link whose target is outside the tree is not shown as
//! a link: the mount serves the target's content under the link's path, and
//! rules are matched against that path (`submodules/cars/config.json`).

use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use serde::Deserialize;
use tracing::info;

/// Default upper bound on file size scanned for markers.
const DEFAULT_MAX_SCAN_BYTES: u64 = 8 * 1024 * 1024;

/// A commented starting config that suits most code bases: hides version
/// control, compiled artifacts, code indexes, editor swap files and common
/// secret files. Written by `--create-default-config`.
pub const DEFAULT_CONFIG: &str = include_str!("default-config.toml");

/// Writes [`DEFAULT_CONFIG`] to `path`, refusing to overwrite an existing file.
pub fn write_default_config(path: &Path) -> Result<()> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("creating {path:?}"))?;
    f.write_all(DEFAULT_CONFIG.as_bytes())
        .with_context(|| format!("writing {path:?}"))
}

/// Human-readable reference for the config file, shown by `--help`.
/// The example in it is parsed by a unit test, so it can't drift.
pub const CONFIG_HELP: &str = r#"CONFIG FILE (--config, TOML; every key is optional, unknown keys are errors).
A good starting point for any code base: --create-default-config PATH

Case sensitivity: everything is case-sensitive. Regexes (hide_names,
redact_content) can opt out with (?i); gitignore patterns and markers can't.

  # Patterns use gitignore syntax, relative to SOURCE. Each path is matched on
  # its own (itself, then its parents; the last matching pattern wins), so
  # "!" re-includes work even under an excluded directory.
  # Reads through a symlink are judged by the real path, so a pattern written
  # through a symlinked directory inside SOURCE (lib/x, with
  # lib -> vendor/lib) is also applied as /vendor/lib/x (logged at startup).

  # Gone entirely: not listed, "No such file" on access.
  hide = [".git/", "build/", "*.o"]

  # Also hidden: any file or directory whose NAME matches one of these
  # regexes (and everything below a matching directory). Matched against
  # each name on its own, unanchored; case-sensitive unless (?i).
  hide_names = ['(?i)falcon', '^secret_']

  # Directory is listed but has no entries (a matching file is redacted).
  empty = ["vendor/licensed/"]

  # Listed with real names, but each file's whole content is replaced.
  redact = ["src/engine/**", "!src/engine/include/**"]

  # Listed under a pseudonym (redacted-<12 hex>[.ext]) instead of the real
  # name; a matching directory renames everything below it too. Looking up
  # the real name gives "No such file". Content is unaffected (combine with
  # `redact` to hide it too).
  rename = ["src/engine/", "!src/engine/include/"]
  rename_keep_extension = true   # keep ".c" etc. on pseudonyms
  # Pseudonyms are a keyed hash of the real path. Without a key, a random one
  # is used per mount; set one (64 hex chars) to keep names stable:
  # rename_key = "<output of: openssl rand -hex 32>"

  # Which symlinks are shown:
  #   "internal" (default) - only links whose target stays inside SOURCE,
  #                          is not hidden and doesn't pass through a
  #                          renamed entry
  #   "hide"               - no symlinks at all
  #   "all"                - every symlink; no rules apply behind links
  #                          that leave SOURCE (warned once per link)
  #   "follow"             - links that leave SOURCE show as the folder or
  #                          file they point to, with the rules applied by
  #                          their path in the mount; other links as in
  #                          "internal"
  symlinks = "internal"

  # Files larger than this are not scanned for markers (default 8 MiB).
  # If redact_content rules apply to such a file, it is fully redacted.
  max_scan_bytes = 8388608

  # Regex replacements, for files where markers can't be used (README etc.).
  # Repeat the [[redact_content]] block for more rules; they run in order,
  # after marker blocks. `^`/`$` match at line boundaries; add (?s) to let
  # `.` cross lines. Replacement default "(redacted)"; $1 / ${name} insert
  # groups, $$ is a literal "$".
  [[redact_content]]
  files = ["README*", "docs/**/*.md"]    # gitignore patterns (required)
  pattern = '(?i)project\s+falcon'
  replacement = "(redacted)"

  [markers]                              # defaults shown
  begin = "REDACT-BEGIN"                 # starts a redacted block
  end   = "REDACT-END"                   # ends it (inclusive)
  file  = "REDACT-FILE"                  # in the first 4 KiB: redact whole file
  block_replacement = "/* (redacted) */" # replaces each block, on one line
  file_replacement  = "/* (redacted) */\n"

  Precedence: hide > empty > redact > REDACT-FILE > marker blocks >
  redact_content patterns.

MARKERS in source files must be the only content of their line, optionally
inside a comment (//, /* */, #, --, ;):

    int handle(void) {
        // REDACT-BEGIN
        int r = engine_secret();
        // REDACT-END
        return r;
    }

  is shown as:

    int handle(void) {
        /* (redacted) */
        return r;
    }

Without --config nothing is hidden, but markers still apply. Keep the config
outside SOURCE; if it is inside, it is hidden from the mount automatically."#;

/// The config file as written. Unknown keys are rejected: a typo must never
/// silently leave something unredacted.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub hide: Vec<String>,
    /// Regexes matched against every file/dir *name* (each path component);
    /// a match hides the entry and everything below it.
    pub hide_names: Vec<String>,
    pub empty: Vec<String>,
    pub redact: Vec<String>,
    /// Entries listed under a pseudonym instead of their real name.
    pub rename: Vec<String>,
    /// Regex replacements for files where markers can't be used.
    pub redact_content: Vec<ContentRuleConfig>,
    /// Keep the file extension on pseudonyms (`redacted-…​.c`).
    pub rename_keep_extension: bool,
    /// 64 hex chars; makes pseudonyms stable across mounts. Random if unset.
    pub rename_key: Option<String>,
    pub symlinks: SymlinkMode,
    /// Files larger than this are not scanned for markers (path rules still
    /// apply); if `redact_content` rules apply, they are fully redacted.
    pub max_scan_bytes: u64,
    pub markers: Markers,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hide: Vec::new(),
            hide_names: Vec::new(),
            empty: Vec::new(),
            redact: Vec::new(),
            rename: Vec::new(),
            redact_content: Vec::new(),
            rename_keep_extension: true,
            rename_key: None,
            symlinks: SymlinkMode::default(),
            max_scan_bytes: DEFAULT_MAX_SCAN_BYTES,
            markers: Markers::default(),
        }
    }
}

/// One `[[redact_content]]` entry as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRuleConfig {
    /// Gitignore-style patterns selecting the files this rule applies to.
    pub files: Vec<String>,
    /// Regex (multi-line mode: `^`/`$` match at line boundaries).
    pub pattern: String,
    /// Replacement for each match; `$1` / `${name}` expand groups, `$$` is `$`.
    #[serde(default = "default_content_replacement")]
    pub replacement: String,
}

fn default_content_replacement() -> String {
    "(redacted)".into()
}

/// A compiled `[[redact_content]]` rule.
pub struct ContentRule {
    files: Gitignore,
    pub(crate) regex: regex::bytes::Regex,
    pub(crate) replacement: Vec<u8>,
}

impl ContentRule {
    /// Compiles a rule; `index` is only used in error messages.
    pub fn new(root: &Path, index: usize, rule: &ContentRuleConfig) -> Result<Self> {
        let what = format!("redact_content[{index}]");
        if rule.files.is_empty() {
            bail!("{what}: `files` must list at least one pattern");
        }
        let regex = regex::bytes::RegexBuilder::new(&rule.pattern)
            .multi_line(true)
            .build()
            .with_context(|| format!("{what}: invalid pattern {:?}", rule.pattern))?;
        // A pattern that can match nothing would insert the replacement
        // between every byte.
        if regex.is_match(b"") {
            bail!(
                "{what}: pattern {:?} matches the empty string",
                rule.pattern
            );
        }
        Ok(Self {
            files: compile(root, &format!("{what}.files"), &rule.files)?,
            regex,
            replacement: rule.replacement.as_bytes().to_vec(),
        })
    }

    fn applies_to(&self, rel: &Path) -> bool {
        self.files
            .matched_path_or_any_parents(rel, false)
            .is_ignore()
    }
}

/// Which symlinks the mount shows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SymlinkMode {
    /// Only links whose target stays inside the tree and is not hidden.
    #[default]
    Internal,
    /// No symlinks at all.
    Hide,
    /// Every symlink, whatever it points to.
    All,
    /// Links that leave the tree are shown as the directory or file they
    /// point to, served through the mount so the rules apply behind them;
    /// links inside the tree are judged as in `Internal`.
    Follow,
}

/// Resolves `target` (a symlink's content) against the directory of the
/// link at mount-relative `link`, purely lexically. Returns the
/// mount-relative result, or `None` if the target is absolute or climbs
/// above the root.
pub fn resolve_link_target(link: &Path, target: &Path) -> Option<PathBuf> {
    let mut out: Vec<&std::ffi::OsStr> = link
        .parent()
        .into_iter()
        .flat_map(Path::components)
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s),
            _ => None,
        })
        .collect();
    for c in target.components() {
        match c {
            Component::RootDir | Component::Prefix(_) => return None,
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop()?;
            }
            Component::Normal(s) => out.push(s),
        }
    }
    Some(out.iter().collect())
}

/// In-file markers and the text that replaces redacted content.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Markers {
    /// Starts a redacted block (the marker line itself is redacted too).
    pub begin: String,
    /// Ends a redacted block (included in the redaction).
    pub end: String,
    /// Near the top of a file, redacts the whole file.
    pub file: String,
    /// Replaces each block, on one line, keeping the begin line's indentation.
    pub block_replacement: String,
    /// The entire content of a fully redacted file.
    pub file_replacement: String,
}

impl Default for Markers {
    fn default() -> Self {
        Self {
            begin: "REDACT-BEGIN".into(),
            end: "REDACT-END".into(),
            file: "REDACT-FILE".into(),
            block_replacement: "/* (redacted) */".into(),
            file_replacement: "/* (redacted) */\n".into(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| format!("reading {path:?}"))?;
        toml::from_str(&text).with_context(|| format!("parsing {path:?}"))
    }
}

/// How a single path is exposed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathClass {
    /// Shown as-is (content may still contain marker blocks).
    Visible,
    /// Not listed, ENOENT.
    Hidden,
    /// A directory that is listed but has no entries.
    EmptyDir,
    /// A file whose entire content is replaced.
    Redacted,
}

/// The compiled policy used by the filesystem.
pub struct Policy {
    hide: Gitignore,
    hide_names: regex::bytes::RegexSet,
    empty: Gitignore,
    redact: Gitignore,
    rename: Gitignore,
    content_rules: Vec<ContentRule>,
    rename_keep_extension: bool,
    rename_key: [u8; 32],
    symlinks: SymlinkMode,
    markers: Markers,
    max_scan_bytes: u64,
}

/// Prefix of every pseudonym.
pub const PSEUDONYM_PREFIX: &str = "redacted-";

fn parse_key(hex: &str) -> Result<[u8; 32]> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("rename_key must be exactly 64 hex characters");
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)?;
    }
    Ok(key)
}

fn random_key() -> Result<[u8; 32]> {
    use std::io::Read;
    let mut key = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut key))
        .context("reading /dev/urandom for rename_key")?;
    Ok(key)
}

fn compile_name_patterns(patterns: &[String]) -> Result<regex::bytes::RegexSet> {
    for (i, p) in patterns.iter().enumerate() {
        let re = regex::bytes::Regex::new(p)
            .with_context(|| format!("hide_names[{i}]: invalid pattern {p:?}"))?;
        // Would match every name and hide the whole tree.
        if re.is_match(b"") {
            bail!("hide_names[{i}]: pattern {p:?} matches the empty string");
        }
    }
    regex::bytes::RegexSet::new(patterns).context("compiling hide_names")
}

/// Compiles gitignore `patterns` for `root`. A pattern written through a
/// symlinked directory inside `root` is followed by the same pattern for the
/// real path (see [`through_symlinks`]), so it keeps its place in the
/// last-match-wins order.
fn compile(root: &Path, key: &str, patterns: &[String]) -> Result<Gitignore> {
    let mut b = GitignoreBuilder::new(root);
    for p in patterns {
        b.add_line(None, p)
            .with_context(|| format!("invalid `{key}` pattern {p:?}"))?;
        if let Some(real) = through_symlinks(root, p) {
            info!("`{key}` pattern {p:?} goes through a symlink; also applying {real:?}");
            b.add_line(None, &real)
                .with_context(|| format!("invalid `{key}` pattern {real:?} (from {p:?})"))?;
        }
    }
    b.build()
        .with_context(|| format!("compiling `{key}` patterns"))
}

/// Escapes gitignore glob characters so `s` matches literally.
fn escape_glob(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            '*' | '?' | '[' | ']' | '!' | '\\' | '#' => vec!['\\', c],
            c => vec![c],
        })
        .collect()
}

/// The kernel resolves symlinks itself: a read of `link/x` reaches us as
/// `target/x`, so a rule written as `link/x` would never match. If the
/// leading literal directories of the anchored `pattern` pass through a
/// symlink that stays inside `root` (which must be canonical), returns the
/// same pattern for the real path. Unanchored patterns (`build/`,
/// `*.o`) match at any depth and need no rewrite.
fn through_symlinks(root: &Path, pattern: &str) -> Option<String> {
    let (neg, body) = match pattern.strip_prefix('!') {
        Some(b) => ("!", b),
        None => ("", pattern),
    };
    if body.starts_with('#') || !body.trim_end_matches('/').contains('/') {
        return None;
    }
    let comps: Vec<&str> = body.strip_prefix('/').unwrap_or(body).split('/').collect();
    // Directories traversed by the pattern: every component but the last
    // one; the entry itself (even a symlink) is matched where it is.
    let last = comps.iter().rposition(|c| !c.is_empty())?;
    let is_literal = |c: &&&str| {
        !c.is_empty() && **c != "." && **c != ".." && !c.contains(['*', '?', '[', '\\'])
    };
    let literal = comps[..last].iter().take_while(is_literal).count();
    // The longest literal prefix that exists decides.
    for k in (1..=literal).rev() {
        let lexical: PathBuf = comps[..k].iter().collect();
        let Ok(canon) = fs::canonicalize(root.join(&lexical)) else {
            continue;
        };
        // Leaving the source: no rule can apply there.
        let real = canon.strip_prefix(root).ok()?;
        if real == lexical {
            return None;
        }
        let rest = comps[k..].join("/");
        return Some(if real.as_os_str().is_empty() {
            format!("{neg}/{rest}")
        } else {
            format!("{neg}/{}/{rest}", escape_glob(&real.to_string_lossy()))
        });
    }
    None
}

impl Policy {
    /// Compiles `config` for the source directory `root`.
    /// `extra_hidden` are mount-relative paths to hide in addition (e.g. the
    /// config file itself when it lives inside the source).
    pub fn new(root: &Path, config: Config, extra_hidden: &[PathBuf]) -> Result<Self> {
        let m = &config.markers;
        for (name, v) in [("begin", &m.begin), ("end", &m.end), ("file", &m.file)] {
            if v.trim().is_empty() {
                bail!("markers.{name} must not be empty");
            }
        }
        if m.begin == m.end {
            bail!("markers.begin and markers.end must differ");
        }

        let mut hide = config.hide.clone();
        // Anchored, escaped exact paths.
        hide.extend(
            extra_hidden
                .iter()
                .map(|p| format!("/{}", escape_glob(&p.to_string_lossy()))),
        );

        Ok(Self {
            hide: compile(root, "hide", &hide)?,
            hide_names: compile_name_patterns(&config.hide_names)?,
            empty: compile(root, "empty", &config.empty)?,
            redact: compile(root, "redact", &config.redact)?,
            rename: compile(root, "rename", &config.rename)?,
            content_rules: config
                .redact_content
                .iter()
                .enumerate()
                .map(|(i, r)| ContentRule::new(root, i, r))
                .collect::<Result<_>>()?,
            rename_keep_extension: config.rename_keep_extension,
            rename_key: match &config.rename_key {
                Some(hex) => parse_key(hex)?,
                None => random_key()?,
            },
            symlinks: config.symlinks,
            markers: config.markers,
            max_scan_bytes: config.max_scan_bytes,
        })
    }

    /// A policy that exposes everything (markers still apply).
    pub fn passthrough(root: &Path) -> Self {
        Self::new(root, Config::default(), &[]).expect("default config is valid")
    }

    pub fn symlink_mode(&self) -> SymlinkMode {
        self.symlinks
    }

    pub fn markers(&self) -> &Markers {
        &self.markers
    }

    /// The `[[redact_content]]` rules that apply to the file at `rel`, in
    /// config order.
    pub fn content_rules_for(&self, rel: &Path) -> Vec<&ContentRule> {
        self.content_rules
            .iter()
            .filter(|r| r.applies_to(rel))
            .collect()
    }

    pub fn max_scan_bytes(&self) -> u64 {
        self.max_scan_bytes
    }

    /// Classifies a mount-relative path. The root ("") is always visible.
    pub fn classify(&self, rel: &Path, is_dir: bool) -> PathClass {
        if rel.as_os_str().is_empty() {
            return PathClass::Visible;
        }
        if self
            .hide
            .matched_path_or_any_parents(rel, is_dir)
            .is_ignore()
            || self.name_hidden(rel)
        {
            return PathClass::Hidden;
        }
        // Anything *inside* an empty directory is hidden.
        if let Some(parent) = rel.parent()
            && !parent.as_os_str().is_empty()
            && self
                .empty
                .matched_path_or_any_parents(parent, true)
                .is_ignore()
        {
            return PathClass::Hidden;
        }
        if self.empty.matched(rel, is_dir).is_ignore() {
            return if is_dir {
                PathClass::EmptyDir
            } else {
                PathClass::Redacted
            };
        }
        if !is_dir
            && self
                .redact
                .matched_path_or_any_parents(rel, is_dir)
                .is_ignore()
        {
            return PathClass::Redacted;
        }
        PathClass::Visible
    }

    /// Classifies the symlink at `rel` whose content is `target`.
    /// `target_is_dir` reports whether a resolved, in-tree target is a
    /// directory (it affects dir-only patterns such as `.git/`).
    pub fn classify_symlink(
        &self,
        rel: &Path,
        target: &Path,
        target_is_dir: impl FnOnce(&Path) -> bool,
    ) -> PathClass {
        let own = self.classify(rel, false);
        if own == PathClass::Hidden {
            return own;
        }
        match self.symlinks {
            SymlinkMode::All => PathClass::Visible,
            SymlinkMode::Hide => PathClass::Hidden,
            // Links leaving the tree never get here in follow mode: the
            // filesystem serves their target instead.
            SymlinkMode::Internal | SymlinkMode::Follow => match resolve_link_target(rel, target) {
                None => PathClass::Hidden,
                Some(t) => {
                    let is_dir = target_is_dir(&t);
                    // A target through a renamed entry would spell out the
                    // real name in the link text.
                    if self.classify(&t, is_dir) == PathClass::Hidden
                        || self.any_component_renamed(&t, is_dir)
                    {
                        PathClass::Hidden
                    } else {
                        PathClass::Visible
                    }
                }
            },
        }
    }

    /// True if any component of `rel` (the entry's own name or a directory
    /// above it) matches a `hide_names` pattern.
    fn name_hidden(&self, rel: &Path) -> bool {
        use std::os::unix::ffi::OsStrExt;
        !self.hide_names.is_empty()
            && rel.components().any(|c| match c {
                Component::Normal(name) => self.hide_names.is_match(name.as_bytes()),
                _ => false,
            })
    }

    /// True if `rel` (or a directory above it) is listed under a pseudonym.
    pub fn is_renamed(&self, rel: &Path, is_dir: bool) -> bool {
        !rel.as_os_str().is_empty()
            && self
                .rename
                .matched_path_or_any_parents(rel, is_dir)
                .is_ignore()
    }

    /// True if `rel` or any directory on the way to it is renamed, i.e. the
    /// path written out would contain a real name that is hidden behind a
    /// pseudonym. (Unlike [`Self::is_renamed`], a `!` re-include of `rel`
    /// itself doesn't help: its parent's real name is still in the path.)
    pub fn any_component_renamed(&self, rel: &Path, is_dir: bool) -> bool {
        rel.ancestors()
            .filter(|a| !a.as_os_str().is_empty())
            .any(|a| self.is_renamed(a, a != rel || is_dir))
    }

    /// The pseudonym for `rel`: a keyed hash of its full real path, so the
    /// same name in different directories differs, and real names can't be
    /// confirmed by hashing guesses.
    pub fn pseudonym(&self, rel: &Path, is_dir: bool) -> std::ffi::OsString {
        use std::os::unix::ffi::OsStrExt;
        let hash = blake3::keyed_hash(&self.rename_key, rel.as_os_str().as_bytes());
        let hex: String = hash.as_bytes()[..6]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut name = format!("{PSEUDONYM_PREFIX}{hex}");
        if !is_dir
            && self.rename_keep_extension
            && let Some(ext) = rel.extension()
        {
            name.push('.');
            name.push_str(&ext.to_string_lossy());
        }
        name.into()
    }

    /// The name `rel` is listed under: its pseudonym if renamed, else its
    /// real file name.
    pub fn display_name(&self, rel: &Path, is_dir: bool) -> std::ffi::OsString {
        if self.is_renamed(rel, is_dir) {
            self.pseudonym(rel, is_dir)
        } else {
            rel.file_name().unwrap_or_default().to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(toml_src: &str) -> Policy {
        let config: Config = toml::from_str(toml_src).unwrap();
        Policy::new(Path::new("/src"), config, &[PathBuf::from("rules.toml")]).unwrap()
    }

    fn class(p: &Policy, path: &str, is_dir: bool) -> PathClass {
        p.classify(Path::new(path), is_dir)
    }

    #[test]
    fn hide_dirs_and_globs() {
        let p = policy(r#"hide = [".git/", "*.o"]"#);
        assert_eq!(class(&p, ".git", true), PathClass::Hidden);
        assert_eq!(class(&p, ".git/objects/ab/cd", false), PathClass::Hidden);
        assert_eq!(class(&p, "src/x.o", false), PathClass::Hidden);
        assert_eq!(class(&p, "src/x.c", false), PathClass::Visible);
        // A *file* named .git is not matched by the dir-only pattern.
        assert_eq!(class(&p, ".git", false), PathClass::Visible);
    }

    #[test]
    fn extra_hidden_is_exact_and_anchored() {
        let p = policy("");
        assert_eq!(class(&p, "rules.toml", false), PathClass::Hidden);
        assert_eq!(class(&p, "sub/rules.toml", false), PathClass::Visible);
    }

    #[test]
    fn redact_with_reinclude_under_excluded_dir() {
        let p = policy(r#"redact = ["src/engine/**", "!src/engine/include/**"]"#);
        assert_eq!(class(&p, "src/engine/core.c", false), PathClass::Redacted);
        assert_eq!(
            class(&p, "src/engine/sub/deep.c", false),
            PathClass::Redacted
        );
        assert_eq!(
            class(&p, "src/engine/include/api.h", false),
            PathClass::Visible
        );
        // Directories themselves stay browsable.
        assert_eq!(class(&p, "src/engine", true), PathClass::Visible);
        assert_eq!(class(&p, "src/other.c", false), PathClass::Visible);
    }

    #[test]
    fn redact_dir_pattern_covers_children() {
        let p = policy(r#"redact = ["secret/", "!secret/README"]"#);
        assert_eq!(class(&p, "secret/a.c", false), PathClass::Redacted);
        assert_eq!(class(&p, "secret/README", false), PathClass::Visible);
    }

    #[test]
    fn empty_dir() {
        let p = policy(r#"empty = ["vendor/licensed/"]"#);
        assert_eq!(class(&p, "vendor/licensed", true), PathClass::EmptyDir);
        assert_eq!(class(&p, "vendor/licensed/a.c", false), PathClass::Hidden);
        assert_eq!(class(&p, "vendor/licensed/sub", true), PathClass::Hidden);
        assert_eq!(
            class(&p, "vendor/licensed/sub/b.c", false),
            PathClass::Hidden
        );
        assert_eq!(class(&p, "vendor/other.c", false), PathClass::Visible);
    }

    #[test]
    fn empty_pattern_on_file_redacts_it() {
        let p = policy(r#"empty = ["notes.txt"]"#);
        assert_eq!(class(&p, "notes.txt", false), PathClass::Redacted);
    }

    #[test]
    fn precedence_hide_over_redact() {
        let p = policy(
            r#"
            hide = ["secret/private.c"]
            redact = ["secret/"]
            "#,
        );
        assert_eq!(class(&p, "secret/private.c", false), PathClass::Hidden);
        assert_eq!(class(&p, "secret/other.c", false), PathClass::Redacted);
    }

    #[test]
    fn root_is_always_visible() {
        let p = policy(r#"hide = ["*"]"#);
        assert_eq!(class(&p, "", true), PathClass::Visible);
        assert_eq!(class(&p, "a", false), PathClass::Hidden);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(toml::from_str::<Config>(r#"hidde = ["x"]"#).is_err());
        assert!(toml::from_str::<Config>("[markers]\nbegn = \"X\"").is_err());
    }

    #[test]
    fn resolve_lexically() {
        let r = |l: &str, t: &str| resolve_link_target(Path::new(l), Path::new(t));
        assert_eq!(r("link", "a.txt"), Some(PathBuf::from("a.txt")));
        assert_eq!(r("sub/up", "../a.txt"), Some(PathBuf::from("a.txt")));
        assert_eq!(r("a/b/l", "./../c/./d"), Some(PathBuf::from("a/c/d")));
        assert_eq!(r("sub/self", "."), Some(PathBuf::from("sub")));
        assert_eq!(r("top", ".."), None);
        assert_eq!(r("sub/l", "../../etc/passwd"), None);
        assert_eq!(r("l", "/etc/hostname"), None);
        // Escapes and comes back: still refused, lexically it left the tree.
        assert_eq!(r("sub/l", "../../src/a"), None);
    }

    fn link(p: &Policy, rel: &str, target: &str, target_is_dir: bool) -> PathClass {
        p.classify_symlink(Path::new(rel), Path::new(target), |_| target_is_dir)
    }

    #[test]
    fn symlinks_internal_default() {
        let p = policy(
            r#"
            hide = [".git/"]
            redact = ["engine/"]
            empty = ["vendor/"]
            "#,
        );
        assert_eq!(link(&p, "l", "a.txt", false), PathClass::Visible);
        assert_eq!(link(&p, "sub/l", "../a.txt", false), PathClass::Visible);
        assert_eq!(link(&p, "l", "/etc/hostname", false), PathClass::Hidden);
        assert_eq!(link(&p, "sub/l", "../../outside", false), PathClass::Hidden);
        assert_eq!(link(&p, "l", ".git/HEAD", false), PathClass::Hidden);
        // Dir-only pattern: the target itself being a directory matters.
        assert_eq!(link(&p, "l", ".git", true), PathClass::Hidden);
        assert_eq!(link(&p, "l", "vendor/x.c", false), PathClass::Hidden);
        // Redacted targets are fine: following them yields redacted content.
        assert_eq!(link(&p, "l", "engine/core.c", false), PathClass::Visible);
    }

    #[test]
    fn symlinks_link_itself_hidden() {
        let p = policy(r#"hide = ["secret-link"]"#);
        assert_eq!(link(&p, "secret-link", "a.txt", false), PathClass::Hidden);
    }

    #[test]
    fn symlinks_hide_and_all() {
        let hide = policy(r#"symlinks = "hide""#);
        assert_eq!(link(&hide, "l", "a.txt", false), PathClass::Hidden);
        let all = policy(r#"symlinks = "all""#);
        assert_eq!(link(&all, "l", "/etc/hostname", false), PathClass::Visible);
        // Outside links are served by the filesystem; links that reach
        // the policy are judged as internal ones.
        let follow = policy(r#"symlinks = "follow""#);
        assert_eq!(
            link(&follow, "sub/l", "../a.txt", false),
            PathClass::Visible
        );
        assert_eq!(
            link(&follow, "l", "/etc/hostname", false),
            PathClass::Hidden
        );
        assert!(toml::from_str::<Config>(r#"symlinks = "some""#).is_err());
    }

    /// The TOML example in `--help` must be a valid config with the
    /// documented defaults.
    #[test]
    fn help_example_parses() {
        let start = CONFIG_HELP.find("  # Patterns").unwrap();
        let end = CONFIG_HELP.find("  Precedence:").unwrap();
        let example = &CONFIG_HELP[start..end];
        let config: Config = toml::from_str(example).expect("help example must parse");
        let defaults = Config::default();
        assert_eq!(config.symlinks, defaults.symlinks);
        assert_eq!(config.max_scan_bytes, defaults.max_scan_bytes);
        assert_eq!(config.rename_keep_extension, defaults.rename_keep_extension);
        assert!(!config.rename.is_empty());
        assert_eq!(config.hide_names.len(), 2);
        assert_eq!(config.redact_content.len(), 1);
        let (m, d) = (&config.markers, &defaults.markers);
        assert_eq!(
            (
                &m.begin,
                &m.end,
                &m.file,
                &m.block_replacement,
                &m.file_replacement
            ),
            (
                &d.begin,
                &d.end,
                &d.file,
                &d.block_replacement,
                &d.file_replacement
            ),
        );
        assert!(Policy::new(Path::new("/src"), config, &[]).is_ok());
    }

    #[test]
    fn default_config_parses_and_hides_the_usual_suspects() {
        let config: Config = toml::from_str(DEFAULT_CONFIG).expect("default config must parse");
        let d = Config::default();
        assert_eq!(config.symlinks, d.symlinks);
        assert_eq!(config.max_scan_bytes, d.max_scan_bytes);
        assert_eq!(
            config.markers.block_replacement,
            d.markers.block_replacement
        );
        assert_eq!(config.markers.file_replacement, d.markers.file_replacement);
        let p = Policy::new(Path::new("/src"), config, &[]).unwrap();

        for (path, is_dir) in [
            (".git", true),
            (".git/objects/ab/cdef", false),
            ("sub/.git", true), // submodules too
            (".hg", true),
            ("src/engine.o", false),
            ("lib/libfoo.so.1.2", false),
            ("lib/libfoo.a", false),
            (".ccls-cache", true),
            ("src/.core.c.swp", false),
            ("src/core.c~", false),
            (".env", false),
            (".env.production", false),
            ("deploy/server.key", false),
        ] {
            assert_eq!(
                p.classify(Path::new(path), is_dir),
                PathClass::Hidden,
                "{path}"
            );
        }
        for (path, is_dir) in [
            ("src/main.c", false),
            ("include/api.h", false),
            ("Makefile", false),
            (".env.example", false),
            (".gitignore", false), // not the .git dir
            ("build", true),       // build dirs are opt-in
            ("README.md", false),
        ] {
            assert_eq!(
                p.classify(Path::new(path), is_dir),
                PathClass::Visible,
                "{path}"
            );
        }
    }

    #[test]
    fn write_default_config_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("redacted-fuse-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules.toml");
        let _ = fs::remove_file(&path);
        write_default_config(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), DEFAULT_CONFIG);
        assert!(write_default_config(&path).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    const KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn rename_policy(extra: &str) -> Policy {
        policy(&format!(
            "rename = [\"proj_x/\", \"!proj_x/README\", \"lone.c\"]\nrename_key = \"{KEY}\"\n{extra}"
        ))
    }

    #[test]
    fn rename_matching() {
        let p = rename_policy("");
        assert!(p.is_renamed(Path::new("proj_x"), true));
        assert!(p.is_renamed(Path::new("proj_x/a.c"), false));
        assert!(p.is_renamed(Path::new("proj_x/sub/b.c"), false));
        assert!(!p.is_renamed(Path::new("proj_x/README"), false));
        assert!(p.is_renamed(Path::new("lone.c"), false));
        assert!(!p.is_renamed(Path::new("other.c"), false));
        assert!(!p.is_renamed(Path::new(""), true));
    }

    #[test]
    fn pseudonym_shape_and_stability() {
        let p = rename_policy("");
        let a = p.pseudonym(Path::new("proj_x/a.c"), false);
        let a = a.to_str().unwrap();
        assert!(a.starts_with(PSEUDONYM_PREFIX) && a.ends_with(".c"), "{a}");
        assert_eq!(a.len(), PSEUDONYM_PREFIX.len() + 12 + 2);
        // Deterministic for a fixed key...
        assert_eq!(
            rename_policy("").pseudonym(Path::new("proj_x/a.c"), false),
            a
        );
        // ...but differs per path, so equal names in different dirs differ.
        assert_ne!(p.pseudonym(Path::new("proj_x/sub/a.c"), false), a);
        // Directories get no extension.
        assert!(
            !p.pseudonym(Path::new("proj_x.d"), true)
                .to_str()
                .unwrap()
                .contains('.')
        );
        // A different key gives different names.
        let other = policy(r#"rename = ["proj_x/"]"#); // random key
        assert_ne!(other.pseudonym(Path::new("proj_x/a.c"), false), a);
    }

    #[test]
    fn pseudonym_without_extension() {
        let p = rename_policy("rename_keep_extension = false");
        let a = p.pseudonym(Path::new("proj_x/a.c"), false);
        assert!(!a.to_str().unwrap().contains('.'));
    }

    #[test]
    fn display_name() {
        let p = rename_policy("");
        assert_eq!(p.display_name(Path::new("proj_x/README"), false), "README");
        assert_eq!(p.display_name(Path::new("dir/plain.c"), false), "plain.c");
        assert_ne!(p.display_name(Path::new("proj_x/a.c"), false), "a.c");
    }

    #[test]
    fn bad_rename_key() {
        let config: Config = toml::from_str(r#"rename_key = "abc""#).unwrap();
        assert!(Policy::new(Path::new("/src"), config, &[]).is_err());
    }

    #[test]
    fn symlink_through_renamed_is_hidden() {
        let p = rename_policy("");
        assert_eq!(link(&p, "l", "proj_x/a.c", false), PathClass::Hidden);
        assert_eq!(link(&p, "l", "proj_x", true), PathClass::Hidden);
        // README itself keeps its name, but the link text names `proj_x`.
        assert_eq!(link(&p, "l", "proj_x/README", false), PathClass::Hidden);
        assert_eq!(link(&p, "l", "other.c", false), PathClass::Visible);
    }

    #[test]
    fn content_rules_select_files() {
        let p = policy(
            r#"
            [[redact_content]]
            files = ["README*", "docs/**/*.md"]
            pattern = "falcon"

            [[redact_content]]
            files = ["*.md"]
            pattern = "eagle"
            replacement = "[x]"
            "#,
        );
        assert_eq!(p.content_rules_for(Path::new("README.md")).len(), 2);
        assert_eq!(p.content_rules_for(Path::new("sub/README")).len(), 1);
        assert_eq!(p.content_rules_for(Path::new("docs/a/b.md")).len(), 2);
        assert_eq!(p.content_rules_for(Path::new("src/main.c")).len(), 0);
        // Defaults and unknown keys.
        assert_eq!(
            p.content_rules_for(Path::new("README"))[0].replacement,
            b"(redacted)"
        );
        assert!(
            toml::from_str::<Config>(
                "[[redact_content]]\nfiles=[\"x\"]\npattern=\"y\"\nreplace=\"z\""
            )
            .is_err()
        );
    }

    #[test]
    fn hide_names_matches_any_component() {
        let p = policy(r#"hide_names = ['(?i)falcon', '^secret_', '\.bak$']"#);
        for (path, is_dir) in [
            ("falcon.c", false),
            ("src/Project-FALCON", true),
            ("src/Project-FALCON/main.c", false), // below a hidden dir
            ("docs/falcon/notes/readme.md", false),
            ("secret_keys.txt", false),
            ("src/old.c.bak", false),
        ] {
            assert_eq!(class(&p, path, is_dir), PathClass::Hidden, "{path}");
        }
        for (path, is_dir) in [
            ("src/main.c", false),
            ("my_secret_keys.txt", false), // `^` anchors to the name start
            ("src/bak.c", false),
            ("", true),
        ] {
            assert_eq!(class(&p, path, is_dir), PathClass::Visible, "{path}");
        }
    }

    #[test]
    fn hide_names_is_case_sensitive_by_default() {
        let p = policy(r#"hide_names = ['falcon']"#);
        assert_eq!(class(&p, "falcon.c", false), PathClass::Hidden);
        assert_eq!(class(&p, "Falcon.c", false), PathClass::Visible);
    }

    #[test]
    fn hide_names_validation() {
        for bad in [r#"hide_names = ['(unclosed']"#, r#"hide_names = ['.*']"#] {
            let config: Config = toml::from_str(bad).unwrap();
            assert!(
                Policy::new(Path::new("/src"), config, &[]).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn symlink_to_name_hidden_target_is_hidden() {
        let p = policy(r#"hide_names = ['(?i)falcon']"#);
        assert_eq!(link(&p, "l", "src/Falcon/x.c", false), PathClass::Hidden);
    }

    #[test]
    fn marker_validation() {
        let config: Config = toml::from_str("[markers]\nbegin = \"X\"\nend = \"X\"").unwrap();
        assert!(Policy::new(Path::new("/src"), config, &[]).is_err());
    }

    /// A canonical temp tree: real/pkg/__pycache__, pkglink -> real/pkg,
    /// up -> . (the root), out -> outside the tree.
    fn symlink_tree() -> PathBuf {
        use std::os::unix::fs::symlink;
        let base = std::env::temp_dir().join(format!(
            "redacted-fuse-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src/real/pkg/__pycache__")).unwrap();
        fs::create_dir_all(base.join("outside")).unwrap();
        let root = base.join("src").canonicalize().unwrap();
        symlink("real/pkg", root.join("pkglink")).unwrap();
        symlink(".", root.join("up")).unwrap();
        symlink("../outside", root.join("out")).unwrap();
        root
    }

    #[test]
    fn patterns_through_symlinks_are_rewritten() {
        let root = symlink_tree();
        let t = |p: &str| through_symlinks(&root, p);
        assert_eq!(
            t("pkglink/__pycache__/").as_deref(),
            Some("/real/pkg/__pycache__/")
        );
        assert_eq!(
            t("/pkglink/**/*.pyc").as_deref(),
            Some("/real/pkg/**/*.pyc")
        );
        assert_eq!(t("!pkglink/keep.c").as_deref(), Some("!/real/pkg/keep.c"));
        // Missing deeper directories: the existing prefix decides.
        assert_eq!(t("pkglink/new/x").as_deref(), Some("/real/pkg/new/x"));
        // Chains and links to the root.
        assert_eq!(t("up/pkglink/x").as_deref(), Some("/real/pkg/x"));
        assert_eq!(t("up/x").as_deref(), Some("/x"));
        // No rewrite: unanchored, no symlink, the link itself, globs first,
        // or leaving the tree.
        for p in [
            "__pycache__/",
            "*.pyc",
            "real/pkg/x",
            "pkglink",
            "/pkglink/",
            "*/pkglink/x",
            "**/pkglink/x",
            "out/x",
            "# pkglink/x",
        ] {
            assert_eq!(t(p), None, "{p}");
        }
        let _ = fs::remove_dir_all(root.parent().unwrap());
    }

    #[test]
    fn rules_through_symlinks_apply_to_the_real_path() {
        let root = symlink_tree();
        let config: Config = toml::from_str(
            r#"
            hide = ["pkglink/__pycache__/"]
            redact = ["pkglink/**", "!pkglink/open.c"]
            [[redact_content]]
            files = ["pkglink/*.md"]
            pattern = "x"
            "#,
        )
        .unwrap();
        let p = Policy::new(&root, config, &[]).unwrap();
        let c = |path: &str, dir| p.classify(Path::new(path), dir);
        assert_eq!(c("real/pkg/__pycache__", true), PathClass::Hidden);
        assert_eq!(c("real/pkg/__pycache__/m.pyc", false), PathClass::Hidden);
        assert_eq!(c("real/pkg/m.py", false), PathClass::Redacted);
        // The re-include keeps its order after the rewritten rule.
        assert_eq!(c("real/pkg/open.c", false), PathClass::Visible);
        assert_eq!(p.content_rules_for(Path::new("real/pkg/a.md")).len(), 1);
        // The written paths still match, too.
        assert_eq!(c("pkglink/__pycache__", true), PathClass::Hidden);
        let _ = fs::remove_dir_all(root.parent().unwrap());
    }
}

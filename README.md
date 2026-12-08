# redacted-fuse

A read-only FUSE filesystem that shows a source tree with parts hidden or
redacted. It is meant for giving an AI agent (or anyone else) access to a code
base that contains code they must not see. They get a normal-looking
directory, and every redaction is marked with `(redacted)`.

```
redacted-fuse -c redact.toml ~/src/project /mnt/project-redacted
```

## What it can do

- **Read-only.** Every write is refused with `EROFS` and logged.
- **Hide** files and directories completely, by path (gitignore syntax) or by
  any name matching a regex.
- **Empty** a directory: it is listed but has no entries.
- **Redact a whole file:** it is listed, but its content is replaced.
- **Rename** files and directories to stable pseudonyms
  (`redacted-1a2b3c4d5e6f.c`).
- **Redact parts of files:**
  - with `REDACT-BEGIN` / `REDACT-END` markers placed in the source;
  - with a `REDACT-FILE` marker for the whole file;
  - with regex rules, for files that can't carry markers (README, docs, …).
- **Symlinks:** by default only links that stay inside the source and don't
  lead to hidden or renamed entries are shown. With `symlinks = "follow"`,
  links that leave the source are served as the folder or file they point
  to, with the rules applied.
- **Access log:** every lookup, open, read and refused write, with the
  calling process.

Sizes reported by `stat` match the redacted content, so tools that rely on
them (`cat`, editors, `grep`, `git diff --no-index`) see consistent files.

## Building

```
cargo build --release
```

FUSE is used without libfuse, so no C library is needed. Mounting needs either
the `fusermount3` helper (package `fuse3`) or root (a user namespace is
enough, see [Testing](#testing)).

## Usage

```
redacted-fuse [OPTIONS] <SOURCE> <MOUNTPOINT>
redacted-fuse --create-default-config <PATH>
```

| Option | |
|---|---|
| `-c, --config <FILE>` | TOML config with the rules (see below) |
| `--create-default-config <PATH>` | Write a commented starter config and exit (never overwrites) |
| `--threads <N>` | FUSE worker threads (default 4) |

The full config reference is at the end of `redacted-fuse --help`.

A typical start:

```
redacted-fuse --create-default-config redact.toml
$EDITOR redact.toml
redacted-fuse -c redact.toml ~/src/project /mnt/project-redacted
```

The default config hides version control directories (`.git` etc.), compiled
artifacts, code indexes, editor swap files and common secret files (`.env`,
`*.pem`, `*.key`, SSH keys).

Without `--config` nothing is hidden, but markers still apply. Keep the config
outside the source; if it's inside, it is hidden from the mount
automatically.

### Stopping

Press Ctrl+C (or send SIGTERM) to unmount and exit. If the mount is still in
use, it keeps serving and tells you; a second Ctrl+C exits anyway. If a copy
of the mount is held in another mount namespace (for example, a sandbox
started while it was mounted), it exits after 2 seconds and names the
processes holding it.

## Config

Every key is optional, and unknown keys are errors. Path patterns use
gitignore syntax relative to the source; the last matching pattern wins, and
`!` re-includes.

Reads through a symlink are judged by the real path, because the kernel
follows links itself. A pattern written through a symlinked directory inside
the source still works: with `lib -> vendor/lib`, `lib/internal/` is also
applied as `/vendor/lib/internal/`. Each rewrite is logged at startup.
Links are resolved once, at mount time.

A link that leaves the source (for example `submodules/cars ->
../../../git/cars`) can't be judged that way: the kernel follows it outside
the mount, so with `symlinks = "all"` the reader gets the real files, and in
a sandbox that only sees the mount the link leads nowhere. With
`symlinks = "follow"` the mount serves such a link as the directory or file
it points to, and the rules match its path in the mount:
`submodules/cars/config.json` is hidden by `config.json`, and
`submodules/cars/static/` can be named directly. Links inside the source
behave as in `internal`. A link that leads back to a directory it is reached
through, or to one that holds the source, is hidden and warned about.

```toml
# Not listed; "No such file" on access.
hide = [".git/", "build/", "*.o"]

# Also hidden: anything whose name matches a regex (unanchored, per name).
hide_names = ['(?i)falcon']

# Listed, but with no entries.
empty = ["vendor/licensed/"]

# Listed with real names, content replaced.
redact = ["src/engine/**", "!src/engine/include/**"]

# Listed under pseudonyms; looking up the real name fails.
rename = ["src/engine/"]
rename_keep_extension = true
# rename_key = "<64 hex chars>"  # stable pseudonyms across mounts

symlinks = "internal"            # or "hide" / "all" / "follow"
max_scan_bytes = 8388608         # larger files are not scanned (see below)

[[redact_content]]               # repeat for more rules; they run in order
files = ["README*", "docs/**/*.md"]
pattern = '(?i)project\s+falcon'
replacement = "(redacted)"       # default; $1 / ${name} insert groups

[markers]                        # defaults
begin = "REDACT-BEGIN"
end   = "REDACT-END"
file  = "REDACT-FILE"
block_replacement = "/* (redacted) */"
file_replacement  = "/* (redacted) */\n"
```

Precedence: `hide` > `empty` > `redact` > `REDACT-FILE` > marker blocks >
`redact_content` patterns.

### Case sensitivity

Everything is case-sensitive. Regexes can opt out with `(?i)`; gitignore
patterns can't, so use character classes (`*[xX][yY][zZ]*`). On a
case-insensitive source (e.g. casefold directories), only names spelled
exactly as on disk are accepted, so `.GIT/` can't get around a rule for
`.git/`.

### Markers

A marker must be the only thing on its line, optionally inside a comment
(`//`, `/* */`, `#`, `--`, `;`):

```c
int handle(void) {
    // REDACT-BEGIN
    int r = engine_secret();
    // REDACT-END
    return r;
}
```

is shown as:

```c
int handle(void) {
    /* (redacted) */
    return r;
}
```

A `REDACT-BEGIN` without a matching end redacts to the end of the file.
`REDACT-FILE` in the first 4 KiB of a file replaces the whole file.

### Large files

Files over `max_scan_bytes` are not scanned. If no `redact_content` rule
applies to such a file, it is served as is (markers in it are ignored). If a
rule applies, it is served fully redacted, with a warning; raise the limit
to redact only the matches.

## Example: redacting a component by name

Say everything about a component called "xyz" must go: file and directory
names containing it, every identifier containing it, and the `xc_` / `xc-`
prefixes it uses.

```toml
# Pseudonyms for any name containing xyz, in any case.
rename = ["*[xX][yY][zZ]*"]

# Any word containing xyz (also xyzw), in any case.
[[redact_content]]
files = ["*.c", "*.h", "*.md", "*.txt", "Makefile"]
pattern = '(?i)\w*xyz\w*'

# xc_ / xc- at the start of a word or after a separator: replace the prefix only.
[[redact_content]]
files = ["*.c", "*.h", "*.md", "*.txt", "Makefile"]
pattern = '(?i)(^|[^A-Za-z0-9])xc([_-])'
replacement = "${1}(redacted)${2}"
```

```c
#include "XyzDriver/xyzw_api.h"          →  #include "(redacted)/(redacted).h"
int my_XYZ_init(void);                   →  int (redacted)(void);
static int xc_counter;                   →  static int (redacted)_counter;
int foo_xc_bar(void);                    →  int foo_(redacted)_bar(void);
```

The `files` lists must name every text file type that can mention the
component; files of other types aren't changed.

## Logging

Logs go to stderr. Every access is logged under the `access` target; the
filter is set with `REDACTED_FUSE_LOG` (default `info`):

```
REDACTED_FUSE_LOG=info,access=debug redacted-fuse -c redact.toml src mnt
```

Each open and close records which redaction applied (`path-rule`,
`file-marker`, `blocks:N`, `patterns:M`, `too-large`). Every event names the
calling process. Lookups of hidden names are logged at info; refused writes
are warnings.

## Security notes

- The agent must not be able to reach the real source directory. Run it in a
  sandbox or container that only sees the mountpoint.
- With `symlinks = "all"`, no rules apply behind links that point outside
  the source; each such link is warned about once. Use `symlinks = "follow"`
  to apply the rules there.
- Hard links inside the source that point to a redacted file elsewhere show
  its real content under the other name.
- Names that appear inside file contents (`#include` paths, comments) are
  only redacted by markers or `redact_content` rules, not by `rename`.
- Pseudonyms come from a keyed hash of the real path. Without `rename_key`,
  a random key is used on each mount.

## Testing

```
cargo clippy
cargo test
scripts/smoke_test.sh
```

The smoke test mounts a throwaway tree and checks passthrough, hiding,
renaming, redaction, refused writes, the access log, and shutdown. Where the
setuid `fusermount3` can't be used (processes with `no_new_privs`, as in some
sandboxes), run it as root in a user namespace:

```
unshare -rm scripts/smoke_test.sh
```

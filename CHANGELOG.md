# Change Log
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).
## [0.4.0] - 2026-12-08
### Added
 - `symlinks = "follow"`: links that leave the source are served as the directory or file they point to, so the hide, redact and marker rules apply behind them (matched by their path in the mount). Links that loop back are hidden.
 - Warning (once per link) when `symlinks = "all"` shows a link that points outside the source, where no rules apply.
 - Startup log line for each rule rewritten to its real path.

### Fixed
 - Anchored path rules written through a symlinked directory inside the source (e.g. `lib/internal/` with `lib -> vendor/lib`) now apply. Previously they never matched, because reads through a link reach the real path.

## [0.3.0] - 2026-12-08

## [0.2.0] - 2026-12-08

[0.4.0]: https://github.com/JustArri/redacted-fuse/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/JustArri/redacted-fuse/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/JustArri/redacted-fuse/compare/v0.1.0...v0.2.0

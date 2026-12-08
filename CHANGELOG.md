# Change Log
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).
## [Unreleased]
### Added
 - Warning (once per link) when `symlinks = "all"` shows a link that points outside the source, where no rules apply.
 - Startup log line for each rule rewritten to its real path.

### Fixed
 - Anchored path rules written through a symlinked directory inside the source (e.g. `lib/internal/` with `lib -> vendor/lib`) now apply. Previously they never matched, because reads through a link reach the real path.

## [0.3.0] - 2026-12-08

## [0.2.0] - 2026-12-08

[Unreleased]: https://github.com/JustArri/redacted-fuse/compare/main...dev
[0.3.0]: https://github.com/JustArri/redacted-fuse/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/JustArri/redacted-fuse/compare/v0.1.0...v0.2.0

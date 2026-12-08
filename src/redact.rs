//! Marker-based content redaction (pure functions, no I/O).
//!
//! A marker line is a line whose only content, after stripping whitespace and
//! one comment delimiter pair, is the marker itself:
//!
//! ```c
//! // REDACT-BEGIN        /* REDACT-BEGIN */        # REDACT-BEGIN
//! ```
//!
//! - `REDACT-FILE` within the first [`FILE_MARKER_WINDOW`] bytes redacts the
//!   whole file.
//! - `REDACT-BEGIN` ... `REDACT-END` (inclusive) collapses into one
//!   replacement line with the begin line's indentation. A missing end
//!   redacts to end of file. Nested begins are just part of the block.
//!
//! After markers, the `[[redact_content]]` regex rules that apply to the file
//! run in config order over the (already block-redacted) text.

use std::borrow::Cow;
use std::fmt;

use memchr::memmem;
use regex::bytes::Captures;

use crate::policy::{ContentRule, Markers};

/// How far into a file the whole-file marker is looked for.
pub const FILE_MARKER_WINDOW: usize = 4096;

/// Why (and how much) a file's content was replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redaction {
    /// Matched a `redact` / `empty` path rule.
    PathRule,
    /// Contains the whole-file marker.
    FileMarker,
    /// Content rules apply, but the file exceeds `max_scan_bytes`, so it is
    /// replaced entirely (fail closed).
    TooLarge,
    /// Parts replaced: `blocks` marker blocks (the last one possibly
    /// `unterminated`) and `patterns` regex matches.
    Content {
        blocks: usize,
        unterminated: bool,
        patterns: usize,
    },
}

impl fmt::Display for Redaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Redaction::PathRule => f.write_str("path-rule"),
            Redaction::FileMarker => f.write_str("file-marker"),
            Redaction::TooLarge => f.write_str("too-large"),
            Redaction::Content {
                blocks,
                unterminated,
                patterns,
            } => {
                let mut parts = Vec::new();
                if blocks > 0 {
                    parts.push(format!("blocks:{blocks}"));
                }
                if unterminated {
                    parts.push("unterminated".into());
                }
                if patterns > 0 {
                    parts.push(format!("patterns:{patterns}"));
                }
                f.write_str(&parts.join("+"))
            }
        }
    }
}

/// Result of scanning a file's content.
#[derive(Debug, PartialEq, Eq)]
pub enum Scanned {
    /// No markers: serve the original bytes.
    Clean,
    /// Serve these bytes instead.
    Redacted { data: Vec<u8>, why: Redaction },
}

/// True if `line` (without its line ending) is exactly `marker`, optionally
/// wrapped in a comment: `//`, `#`, `--`, `;`, or `/* ... */`.
fn is_marker(line: &[u8], marker: &[u8]) -> bool {
    let mut s = line.trim_ascii();
    if let Some(rest) = s.strip_prefix(b"/*") {
        s = rest.strip_suffix(b"*/").unwrap_or(rest);
    } else {
        for p in [&b"//"[..], b"#", b"--", b";"] {
            if let Some(rest) = s.strip_prefix(p) {
                s = rest;
                break;
            }
        }
    }
    s.trim_ascii() == marker
}

/// Splits into lines, each including its trailing `\n` (if any).
fn lines(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    data.split_inclusive(|&b| b == b'\n')
}

fn strip_eol(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Scans `data` for markers, applies the content `rules`, and returns the
/// content to expose.
pub fn scan(data: &[u8], m: &Markers, rules: &[&ContentRule]) -> Scanned {
    let file = m.file.as_bytes();

    // Whole-file marker near the top.
    let head = &data[..data.len().min(FILE_MARKER_WINDOW)];
    if memmem::find(head, file).is_some() && lines(head).any(|l| is_marker(strip_eol(l), file)) {
        return Scanned::Redacted {
            data: m.file_replacement.as_bytes().to_vec(),
            why: Redaction::FileMarker,
        };
    }

    let (mut out, blocks, unterminated) = match redact_blocks(data, m) {
        Some((v, blocks, unterminated)) => (Cow::Owned(v), blocks, unterminated),
        None => (Cow::Borrowed(data), 0, false),
    };

    let mut patterns = 0;
    for rule in rules {
        let replaced = rule.regex.replace_all(&out, |caps: &Captures| {
            patterns += 1;
            let mut dst = Vec::new();
            caps.expand(&rule.replacement, &mut dst);
            dst
        });
        // `Borrowed` means no match: keep `out` as it is.
        let new = match replaced {
            Cow::Owned(v) => Some(v),
            Cow::Borrowed(_) => None,
        };
        if let Some(v) = new {
            out = Cow::Owned(v);
        }
    }

    if blocks == 0 && patterns == 0 {
        return Scanned::Clean;
    }
    Scanned::Redacted {
        data: out.into_owned(),
        why: Redaction::Content {
            blocks,
            unterminated,
            patterns,
        },
    }
}

/// Collapses marker blocks. Returns `None` if there are none, otherwise the
/// new text, the number of blocks, and whether the last was unterminated.
fn redact_blocks(data: &[u8], m: &Markers) -> Option<(Vec<u8>, usize, bool)> {
    let begin = m.begin.as_bytes();
    let end = m.end.as_bytes();

    // Fast path: no begin marker anywhere.
    memmem::find(data, begin)?;

    let mut out = Vec::with_capacity(data.len());
    let mut count = 0;
    let mut inside = false;
    for line in lines(data) {
        let content = strip_eol(line);
        if inside {
            if is_marker(content, end) {
                inside = false;
            }
            continue;
        }
        if is_marker(content, begin) {
            inside = true;
            count += 1;
            let indent = content.len() - content.trim_ascii_start().len();
            out.extend_from_slice(&content[..indent]);
            out.extend_from_slice(m.block_replacement.as_bytes());
            // Keep the original line ending style.
            out.extend_from_slice(&line[content.len()..]);
            continue;
        }
        out.extend_from_slice(line);
    }

    if count == 0 {
        return None;
    }
    // An unterminated last block swallowed the final newline; restore one if
    // the original had it, so the file still ends with a line break.
    if inside && data.ends_with(b"\n") && !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    Some((out, count, inside))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m() -> Markers {
        Markers::default()
    }

    fn blocks(blocks: usize, unterminated: bool) -> Redaction {
        Redaction::Content {
            blocks,
            unterminated,
            patterns: 0,
        }
    }

    fn redacted(src: &str) -> (String, Redaction) {
        match scan(src.as_bytes(), &m(), &[]) {
            Scanned::Redacted { data, why } => (String::from_utf8(data).unwrap(), why),
            Scanned::Clean => panic!("expected redaction for {src:?}"),
        }
    }

    #[test]
    fn clean_file() {
        assert_eq!(
            scan(b"int main(void) { return 0; }\n", &m(), &[]),
            Scanned::Clean
        );
        assert_eq!(scan(b"", &m(), &[]), Scanned::Clean);
    }

    #[test]
    fn marker_text_inside_code_is_not_a_marker() {
        let src = "const char *s = \"REDACT-BEGIN\";\n// see REDACT-BEGIN docs\n";
        assert_eq!(scan(src.as_bytes(), &m(), &[]), Scanned::Clean);
    }

    #[test]
    fn single_block_keeps_indent() {
        let src = "int f(void) {\n    // REDACT-BEGIN\n    secret();\n    more();\n    // REDACT-END\n    return 1;\n}\n";
        let (out, why) = redacted(src);
        assert_eq!(
            out,
            "int f(void) {\n    /* (redacted) */\n    return 1;\n}\n"
        );
        assert_eq!(why, blocks(1, false));
    }

    #[test]
    fn comment_styles() {
        for (b, e) in [
            ("/* REDACT-BEGIN */", "/* REDACT-END */"),
            ("/*REDACT-BEGIN*/", "/*REDACT-END*/"),
            ("# REDACT-BEGIN", "# REDACT-END"),
            ("REDACT-BEGIN", "REDACT-END"),
        ] {
            let src = format!("a\n{b}\nx\n{e}\nb\n");
            let (out, _) = redacted(&src);
            assert_eq!(out, "a\n/* (redacted) */\nb\n", "style {b}");
        }
    }

    #[test]
    fn multiple_blocks_and_crlf() {
        let src = "a\r\n// REDACT-BEGIN\r\nx\r\n// REDACT-END\r\nb\r\n// REDACT-BEGIN\r\ny\r\n// REDACT-END\r\n";
        let (out, why) = redacted(src);
        assert_eq!(out, "a\r\n/* (redacted) */\r\nb\r\n/* (redacted) */\r\n");
        assert_eq!(why, blocks(2, false));
    }

    #[test]
    fn nested_begin_is_part_of_block() {
        let src = "// REDACT-BEGIN\nx\n// REDACT-BEGIN\ny\n// REDACT-END\nz\n";
        let (out, why) = redacted(src);
        assert_eq!(out, "/* (redacted) */\nz\n");
        assert_eq!(why, blocks(1, false));
    }

    #[test]
    fn unterminated_block_redacts_to_eof() {
        let src = "a\n// REDACT-BEGIN\nsecret\nmore\n";
        let (out, why) = redacted(src);
        assert_eq!(out, "a\n/* (redacted) */\n");
        assert_eq!(why, blocks(1, true));
    }

    #[test]
    fn no_trailing_newline() {
        let (out, _) = redacted("a\n// REDACT-BEGIN\nx\n// REDACT-END");
        assert_eq!(out, "a\n/* (redacted) */\n");
        let (out, _) = redacted("a\n// REDACT-BEGIN");
        assert_eq!(out, "a\n/* (redacted) */");
    }

    #[test]
    fn stray_end_is_kept() {
        // Reveals nothing, and removing it would hide a config mistake.
        assert_eq!(scan(b"a\n// REDACT-END\nb\n", &m(), &[]), Scanned::Clean);
    }

    #[test]
    fn whole_file_marker() {
        let (out, why) = redacted("/* REDACT-FILE */\nint secret;\n");
        assert_eq!(out, "/* (redacted) */\n");
        assert_eq!(why, Redaction::FileMarker);
    }

    #[test]
    fn whole_file_marker_beyond_window_is_ignored() {
        let mut src = "x\n".repeat(FILE_MARKER_WINDOW);
        src.push_str("// REDACT-FILE\n");
        assert_eq!(scan(src.as_bytes(), &m(), &[]), Scanned::Clean);
    }

    #[test]
    fn display() {
        assert_eq!(Redaction::PathRule.to_string(), "path-rule");
        assert_eq!(blocks(2, true).to_string(), "blocks:2+unterminated");
        let both = Redaction::Content {
            blocks: 1,
            unterminated: false,
            patterns: 3,
        };
        assert_eq!(both.to_string(), "blocks:1+patterns:3");
    }

    // ---- [[redact_content]] rules ----------------------------------------

    use crate::policy::ContentRuleConfig;
    use std::path::Path;

    fn rule(pattern: &str, replacement: Option<&str>) -> ContentRule {
        let cfg = ContentRuleConfig {
            files: vec!["*".into()],
            pattern: pattern.into(),
            replacement: replacement.unwrap_or("(redacted)").into(),
        };
        ContentRule::new(Path::new("/src"), 0, &cfg).unwrap()
    }

    fn with_rules(src: &str, rules: &[&ContentRule]) -> Scanned {
        scan(src.as_bytes(), &m(), rules)
    }

    fn patterns(n: usize) -> Redaction {
        Redaction::Content {
            blocks: 0,
            unterminated: false,
            patterns: n,
        }
    }

    #[test]
    fn pattern_replaces_every_match() {
        let r = rule(r"(?i)project\s+falcon", None);
        let out = with_rules("# Project Falcon\nUses project  falcon.\n", &[&r]);
        assert_eq!(
            out,
            Scanned::Redacted {
                data: b"# (redacted)\nUses (redacted).\n".to_vec(),
                why: patterns(2)
            }
        );
    }

    #[test]
    fn pattern_without_match_is_clean() {
        let r = rule("falcon", None);
        assert_eq!(with_rules("nothing here\n", &[&r]), Scanned::Clean);
    }

    #[test]
    fn pattern_capture_groups() {
        let r = rule(r"(?m)^(API_KEY=).*$", Some("${1}(redacted)"));
        let out = with_rules("A=1\nAPI_KEY=sk-123\nB=2\n", &[&r]);
        assert_eq!(
            out,
            Scanned::Redacted {
                data: b"A=1\nAPI_KEY=(redacted)\nB=2\n".to_vec(),
                why: patterns(1)
            }
        );
    }

    #[test]
    fn pattern_multiline_section() {
        // Remove a markdown section up to (not including) the next heading.
        let r = rule(
            r"(?s)^## Engine\n.*?(?:^## |\z)",
            Some("## Engine\n(redacted)\n\n## "),
        );
        let src = "# Title\n## Engine\nsecret stuff\nmore\n\n## Usage\nrun it\n";
        let Scanned::Redacted { data, .. } = with_rules(src, &[&r]) else {
            panic!("expected redaction")
        };
        assert_eq!(
            String::from_utf8(data).unwrap(),
            "# Title\n## Engine\n(redacted)\n\n## Usage\nrun it\n"
        );
    }

    #[test]
    fn rules_apply_in_order_after_markers() {
        let a = rule("alpha", Some("beta"));
        let b = rule("beta", Some("gamma"));
        let src = "alpha\n// REDACT-BEGIN\nalpha inside block\n// REDACT-END\n";
        let out = with_rules(src, &[&a, &b]);
        assert_eq!(
            out,
            Scanned::Redacted {
                // The block is gone before patterns run; then a -> b -> c.
                data: b"gamma\n/* (redacted) */\n".to_vec(),
                why: Redaction::Content {
                    blocks: 1,
                    unterminated: false,
                    patterns: 2
                }
            }
        );
    }

    #[test]
    fn file_marker_wins_over_patterns() {
        let r = rule("int", None);
        let out = with_rules("/* REDACT-FILE */\nint x;\n", &[&r]);
        assert!(matches!(
            out,
            Scanned::Redacted {
                why: Redaction::FileMarker,
                ..
            }
        ));
    }

    #[test]
    fn invalid_rules_are_rejected() {
        let bad = |pattern: &str, files: Vec<String>| {
            let cfg = ContentRuleConfig {
                files,
                pattern: pattern.into(),
                replacement: "x".into(),
            };
            ContentRule::new(Path::new("/src"), 0, &cfg).is_err()
        };
        assert!(bad("(unclosed", vec!["*".into()]));
        assert!(bad("x*", vec!["*".into()]), "matches empty string");
        assert!(bad("^", vec!["*".into()]), "matches empty string");
        assert!(bad("falcon", vec![]), "no files");
    }
}

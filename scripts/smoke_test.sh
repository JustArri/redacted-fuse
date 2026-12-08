#!/usr/bin/env bash
# Mounts a throwaway tree with redacted-fuse and checks read-only passthrough,
# hiding, redaction and the access log.
# Usage: scripts/smoke_test.sh   (from the repo root; builds first)
#
# Where the setuid fusermount3 can't work (processes with no_new_privs set,
# e.g. shells started by the Claude desktop app), run it as root of a user
# namespace instead, so the mount happens directly without the helper:
#   unshare -rm scripts/smoke_test.sh
set -u
cd "$(dirname "$0")/.."
cargo build -q || exit 1
BIN="$PWD/target/debug/redacted-fuse"

T=$(mktemp -d)
trap 'for m in "$T/mnt" "$T/smnt" "$T/fmnt" "$T/cimnt"; do umount -l "$m" 2>/dev/null || fusermount3 -uz "$m" 2>/dev/null; done
      umount -l "$T/ci" 2>/dev/null; rm -rf "$T"' EXIT
cd "$T"
mkdir -p src/sub/deep mnt

# --- plain files -----------------------------------------------------------
printf 'hello\n' > src/a.txt
printf 'int main(void){return 0;}\n' > src/sub/main.c
head -c 3000000 /dev/urandom > src/sub/deep/big.bin
ln -s a.txt src/link
ln -s ../a.txt src/sub/uplink
chmod 755 src/a.txt

# --- things to hide / redact -----------------------------------------------
mkdir -p src/.git src/build src/engine/include src/vendor/lic
printf 'ref: refs/heads/main\n' > src/.git/HEAD
printf 'ELF' > src/build/out.o
printf 'int engine_secret(void) { return 42; }\n' > src/engine/core.c
printf 'int engine_secret(void);\n' > src/engine/include/api.h
printf 'licensed code\n' > src/vendor/lic/x.c
cat > src/sub/blocks.c <<'EOF'
#include "api.h"
int handle(void) {
    // REDACT-BEGIN
    int r = engine_secret();
    // REDACT-END
    return 0;
}
EOF
printf '/* REDACT-FILE */\nint hidden_algo;\n' > src/sub/whole.c

# --- symlinks (default mode: internal) -------------------------------------
mkdir -p src/links
ln -s /etc/hostname src/links/absolute        # hidden: absolute
ln -s ../../outside src/links/escape          # hidden: leaves the tree
ln -s ../.git/HEAD src/links/to_hidden        # hidden: target is hidden
ln -s ../vendor/lic/x.c src/links/to_empty    # hidden: inside empty dir
ln -s ../engine/core.c src/links/to_redacted  # kept: shows redacted content
ln -s ../sub src/links/to_dir                 # kept: internal directory
ln -s ../proj_x/algo.c src/links/to_renamed   # hidden: target text names proj_x
# Rules written through a symlinked directory apply to the real path too.
mkdir -p src/pylib/pkg/__pycache__
printf 'import os\n' > src/pylib/pkg/mod.py
printf 'TOKEN = 1\n' > src/pylib/pkg/secret.py
printf 'pyc' > src/pylib/pkg/__pycache__/mod.pyc
ln -s pylib/pkg src/pkglink

# --- renamed entries -------------------------------------------------------
mkdir -p src/proj_x/inner
printf 'int proj_x_algo;\n' > src/proj_x/algo.c
printf 'readme\n' > src/proj_x/README

# --- content patterns (no markers possible) --------------------------------
printf '# Demo\nBuilt on Project  Falcon.\nAPI_KEY=sk-live-123\n## Usage\nrun it\n' > src/README.md
# Over max_scan_bytes (set to 2 MB below) with rules applying: fail closed.
# (sub/deep/big.bin is also over the limit but no rules apply: passthrough.)
{ printf 'Project Falcon\n'; head -c 2500000 /dev/zero | tr '\0' x; } > src/README-big.md
printf 'falcon notes stay: rule only covers README*\n' > src/sub/notes.txt

# --- name patterns ---------------------------------------------------------
mkdir -p src/sub/FALCON-core
printf 'x\n' > src/sub/FALCON-core/impl.c
printf 'x\n' > src/sub/falcon_util.c
printf 'int deep;\n' > src/proj_x/inner/deep.h

cat > rules.toml <<'EOF'
hide   = [".git/", "build/", "pkglink/__pycache__/"]
hide_names = ['(?i)falcon']
empty  = ["vendor/lic/"]
redact = ["engine/**", "!engine/include/**", "pkglink/secret.py"]
max_scan_bytes = 2000000
rename = ["proj_x/", "!proj_x/README"]

[[redact_content]]
files = ["README*"]
pattern = '(?i)project\s+falcon'

[[redact_content]]
files = ["README*"]
pattern = '^(API_KEY=).*$'
replacement = '${1}(redacted)'
EOF

fails=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }

"$BIN" --config rules.toml src mnt > fuse.log 2>&1 &
PID=$!
for _ in $(seq 25); do mountpoint -q mnt && break; sleep 0.2; done
if ! mountpoint -q mnt; then echo "FAIL mount"; cat fuse.log; exit 1; fi

# --- passthrough -----------------------------------------------------------
# Everything except hidden entries and the renamed tree (checked separately).
expected_listing() {
  (cd src && find . | grep -vE '^\./(\.git|build|proj_x)(/|$)|^\./vendor/lic/|^\./pylib/pkg/__pycache__|^\./links/(absolute|escape|to_hidden|to_empty|to_renamed)$' | grep -vi '/[^/]*falcon' | sort)
}
check "listing (minus hidden)" '[ "$(expected_listing)" = "$(cd mnt && find . -not -path "./redacted-*" | sort)" ]'
check "file content"           '[ "$(cat mnt/a.txt)" = hello ]'
check "symlink + relative up"  '[ "$(cat mnt/link mnt/sub/uplink)" = "$(printf "hello\nhello")" ]'
check "readlink"               '[ "$(readlink mnt/link)" = a.txt ]'
check "3MB binary identical"   'cmp -s src/sub/deep/big.bin mnt/sub/deep/big.bin'
check "size reported"          '[ "$(stat -c %s mnt/sub/deep/big.bin)" = 3000000 ]'
check "write bits stripped"    '[ "$(stat -c %a mnt/a.txt)" = 555 ]'
check "test -w is false"       '! [ -w mnt/a.txt ]'
check "grep works"             '[ "$(grep -rl main mnt)" = mnt/sub/main.c ]'
check "missing -> ENOENT"      'cat mnt/nope 2>&1 | grep -q "No such file"'
check "statfs works"           'df mnt > /dev/null'

# --- hiding ----------------------------------------------------------------
check "hidden: not listed"     '! ls -A mnt | grep -qE "^(\.git|build)$"'
check "hidden: dir ENOENT"     'cat mnt/.git/HEAD 2>&1 | grep -q "No such file"'
check "hidden: file ENOENT"    '! [ -e mnt/build/out.o ]'
check "name: file hidden"      '! ls mnt/sub | grep -qi falcon && ! [ -e mnt/sub/falcon_util.c ]'
check "name: dir subtree"      '! [ -e mnt/sub/FALCON-core ] && ! cat mnt/sub/FALCON-core/impl.c 2>/dev/null'
check "empty dir: listed"      '[ -d mnt/vendor/lic ]'
check "empty dir: no entries"  '[ -z "$(ls -A mnt/vendor/lic)" ]'
check "empty dir: child ENOENT" '! [ -e mnt/vendor/lic/x.c ]'

# --- symlinks --------------------------------------------------------------
for l in absolute escape to_hidden to_empty to_renamed; do
  check "symlink hidden: $l"   "! [ -L mnt/links/$l ] && ! readlink mnt/links/$l > /dev/null 2>&1"
done
check "symlink kept: internal" '[ "$(readlink mnt/links/to_redacted)" = ../engine/core.c ]'
check "symlink to redacted"    '[ "$(cat mnt/links/to_redacted)" = "/* (redacted) */" ]'
check "symlink to dir"         '[ -f mnt/links/to_dir/main.c ]'
check "via link: rule hides"   '[ -f mnt/pkglink/mod.py ] && ! [ -e mnt/pkglink/__pycache__ ]'
check "via link: real path too" '! [ -e mnt/pylib/pkg/__pycache__ ] && ! ls -A mnt/pylib/pkg | grep -q pycache'
check "via link: rule redacts" '[ "$(cat mnt/pkglink/secret.py)" = "/* (redacted) */" ] && [ "$(cat mnt/pylib/pkg/secret.py)" = "/* (redacted) */" ]'
check "via link: rewrite logged" 'grep -q "INFO .*pattern \"pkglink/__pycache__/\" goes through a symlink; also applying \"/pylib/pkg/__pycache__/\"" fuse.log'
check "repointed link hidden"  'ln -sfn /etc/hostname src/links/to_dir && sleep 1.2 && ! readlink mnt/links/to_dir > /dev/null 2>&1'

# --- renamed entries -------------------------------------------------------
P=$(ls mnt | grep '^redacted-')
check "rename: one pseudonym dir" '[ "$(printf "%s\n" $P | wc -l)" = 1 ] && [ -d "mnt/$P" ]'
check "rename: pseudonym shape" '[[ "$P" =~ ^redacted-[0-9a-f]{12}$ ]]'
check "rename: real name gone" '! ls -A mnt | grep -qx proj_x && ! [ -e mnt/proj_x ]'
check "rename: real child gone" '! [ -e "mnt/$P/algo.c" ] && ! [ -e "mnt/$P/inner" ]'
check "rename: re-include kept" '[ "$(cat "mnt/$P/README")" = readme ]'
check "rename: file keeps ext" '[ "$(ls "mnt/$P" | grep -cE "^redacted-[0-9a-f]{12}\.c$")" = 1 ]'
check "rename: nested dir"     '[ "$(ls "mnt/$P" | grep -cE "^redacted-[0-9a-f]{12}$")" = 1 ]'
check "rename: content intact" '[ "$(cat "mnt/$P"/redacted-*.c)" = "int proj_x_algo;" ]'
check "rename: nested file"    '[ "$(cat "mnt/$P"/redacted-*/redacted-*.h)" = "int deep;" ]'
check "rename: stable names"   '[ "$(ls -R mnt/$P)" = "$(ls -R mnt/$P)" ]'
check "rename: no real names leak" '! find "mnt/$P" | grep -qE "proj_x|algo|inner|deep"'

# --- redaction -------------------------------------------------------------
REDACTED='/* (redacted) */'
check "path rule: content"     '[ "$(cat mnt/engine/core.c)" = "$REDACTED" ]'
check "path rule: stat size"   '[ "$(stat -c %s mnt/engine/core.c)" = $((${#REDACTED} + 1)) ]'
check "re-include visible"     'cmp -s src/engine/include/api.h mnt/engine/include/api.h'
check "file marker: content"   '[ "$(cat mnt/sub/whole.c)" = "$REDACTED" ]'
check "blocks: content"        '[ "$(cat mnt/sub/blocks.c)" = "$(printf "#include \"api.h\"\nint handle(void) {\n    %s\n    return 0;\n}" "$REDACTED")" ]'
check "blocks: size = bytes"   '[ "$(stat -c %s mnt/sub/blocks.c)" = "$(cat mnt/sub/blocks.c | wc -c)" ]'
check "secret not greppable"   '[ "$(grep -rl engine_secret mnt)" = mnt/engine/include/api.h ]'
check "hidden_algo not greppable" '! grep -rq hidden_algo mnt'
check "patterns: content"      '[ "$(cat mnt/README.md)" = "$(printf "# Demo\nBuilt on (redacted).\nAPI_KEY=(redacted)\n## Usage\nrun it")" ]'
check "patterns: size = bytes" '[ "$(stat -c %s mnt/README.md)" = "$(cat mnt/README.md | wc -c)" ]'
check "patterns: scoped to files" '[ "$(grep -rli falcon mnt)" = mnt/sub/notes.txt ]'
check "patterns: secret gone"  '! grep -rq sk-live mnt'
check "too large + rules: fail closed" '[ "$(cat mnt/README-big.md)" = "/* (redacted) */" ]'
check "too large, no rules: passthrough" 'cmp -s src/sub/deep/big.bin mnt/sub/deep/big.bin'
# Edit the source; after the 1s attribute TTL the mount shows the new version.
printf 'int added;\n// REDACT-BEGIN\nint more_secret;\n// REDACT-END\n' >> src/sub/blocks.c
sleep 1.2
check "source edit picked up"  'grep -q "int added;" mnt/sub/blocks.c && ! grep -q more_secret mnt/sub/blocks.c'
check "edit: size = bytes"     '[ "$(stat -c %s mnt/sub/blocks.c)" = "$(cat mnt/sub/blocks.c | wc -c)" ]'

# --- refused writes --------------------------------------------------------
for c in "echo x > mnt/a.txt" "echo x >> mnt/new.txt" "touch mnt/sub/new" "mkdir mnt/d" \
         "rm mnt/a.txt < /dev/null" "mv mnt/a.txt mnt/b.txt" "chmod 777 mnt/a.txt" "ln -s x mnt/l2"; do
  check "refused: $c" "! ( $c ) 2>/dev/null"
done

# --- access log ------------------------------------------------------------
check "log: open traced"       'grep -Eq "op=\"?open\"? path=/a.txt caller=cat\[" fuse.log'
check "log: close summary"     'grep -Eq "op=\"?close\"? path=/sub/deep/big.bin .*bytes=3000000 redaction=none" fuse.log'
check "log: opendir traced"    'grep -Eq "op=\"?opendir\"? path=/sub " fuse.log'
check "log: opendir hidden count" 'grep -Eq "op=\"?opendir\"? path=/ .*hidden=2" fuse.log'
check "log: hidden symlinks"   'grep -Eq "op=\"?opendir\"? path=/links .*hidden=5" fuse.log'
check "log: renamed count"     'grep -Eq "op=\"?opendir\"? path=/ .*renamed=1" fuse.log'
check "log: real-name probe"   'grep -Eq "real name of renamed entry op=\"?lookup\"? path=/proj_x " fuse.log'
check "log: empty dir"         'grep -Eq "op=\"?opendir\"? path=/vendor/lic .*empty=true" fuse.log'
check "log: hidden lookup"     'grep -Eq "hidden op=\"?lookup\"? path=/.git " fuse.log'
check "log: name-hidden lookup" 'grep -Eq "hidden op=\"?lookup\"? path=/sub/FALCON-core " fuse.log'
check "log: sub hidden count"  'grep -Eq "op=\"?opendir\"? path=/sub .*hidden=2" fuse.log'
check "log: path-rule close"   'grep -Eq "op=\"?close\"? path=/engine/core.c .*redaction=path-rule" fuse.log'
check "log: blocks close"      'grep -Eq "op=\"?close\"? path=/sub/blocks.c .*redaction=blocks:1" fuse.log'
check "log: blocks after edit" 'grep -Eq "op=\"?close\"? path=/sub/blocks.c .*redaction=blocks:2" fuse.log'
check "log: file-marker close" 'grep -Eq "op=\"?close\"? path=/sub/whole.c .*redaction=file-marker" fuse.log'
check "log: patterns close"    'grep -Eq "op=\"?close\"? path=/README.md .*redaction=patterns:2" fuse.log'
check "log: no ANSI escapes"   '! grep -q $'"'"'\x1b'"'"' fuse.log'
check "log: too-large warning" 'grep -q "WARN .*too large to scan but redact_content rules apply.*path=README-big.md" fuse.log'
check "log: too-large close"   'grep -Eq "op=\"?close\"? path=/README-big.md .*redaction=too-large" fuse.log'
check "log: no other warnings" '! grep " WARN " fuse.log | grep -v "refused: read-only" | grep -qv "too large to scan"'
# Every write attempt above must be logged as a refusal.
logged() { grep " WARN " fuse.log | grep -E "op=\"?$1\"? path=$2 " | grep -q "refused: read-only"; }
check "log refused: open for write" 'logged open /a.txt'
check "log refused: create"    'logged create /new.txt && logged create /sub/new'
check "log refused: mkdir"     'logged mkdir /d'
check "log refused: unlink"    'logged unlink /a.txt'
check "log refused: rename"    'logged rename /a.txt'
check "log refused: chmod"     'grep -E "op=\"?setattr\"? path=/a.txt .*mode=777" fuse.log | grep -q refused'
check "log refused: symlink"   'logged symlink /l2'
check "source untouched"       '[ "$(cat src/a.txt)" = hello ] && [ "$(ls src | wc -l)" = 12 ] && grep -q engine_secret src/engine/core.c'

kill -INT "$PID"
for _ in $(seq 25); do kill -0 "$PID" 2>/dev/null || break; sleep 0.2; done
check "SIGINT unmounts"        '! mountpoint -q mnt'
check "process exited"         '! kill -0 $PID 2>/dev/null'

# --- symlinks = "follow" ---------------------------------------------------
# Links leaving the source are served as their target, with the rules applied
# by their path in the mount.
mkdir -p ext/pkg/__pycache__ ext/pkg/tpl fsrc/sub fmnt
printf 'public\n' > ext/pkg/mod.py
printf 'x\n' > ext/pkg/__pycache__/mod.pyc
printf '{"token":1}\n' > ext/pkg/config.json
printf 'ok\n// REDACT-BEGIN\nsecret\n// REDACT-END\n' > ext/pkg/code.c
printf '<p>\n' > ext/pkg/tpl/t.html
printf 'note\n' > ext/note.txt
ln -s . ext/pkg/self                       # loop: hidden
ln -s ../.. ext/pkg/up                     # holds the source: hidden
ln -s ../../ext/pkg fsrc/sub/pkg           # followed directory
ln -s ../ext/note.txt fsrc/note            # followed file
ln -s sub fsrc/inner                       # internal: stays a link
printf 'f\n' > fsrc/sub/f.txt
printf 'symlinks = "follow"\nhide = ["__pycache__/", "config.json"]\n' > follow.toml
"$BIN" --config follow.toml fsrc fmnt > follow.log 2>&1 &
FPID=$!
for _ in $(seq 25); do mountpoint -q fmnt && break; sleep 0.2; done
check "follow: link is a dir"     '[ -d fmnt/sub/pkg ] && ! [ -L fmnt/sub/pkg ]'
check "follow: content served"    '[ "$(cat fmnt/sub/pkg/mod.py)" = public ] && [ "$(cat fmnt/sub/pkg/tpl/t.html)" = "<p>" ]'
check "follow: hide applies"      '! [ -e fmnt/sub/pkg/config.json ] && ! [ -e fmnt/sub/pkg/__pycache__ ] && ! ls -A fmnt/sub/pkg | grep -qE "pycache|config"'
check "follow: markers apply"     '[ "$(cat fmnt/sub/pkg/code.c)" = "$(printf "ok\n/* (redacted) */")" ]'
check "follow: file link"         '[ -f fmnt/note ] && ! [ -L fmnt/note ] && [ "$(cat fmnt/note)" = note ]'
check "follow: loops hidden"      '! [ -e fmnt/sub/pkg/self ] && ! [ -e fmnt/sub/pkg/up ]'
check "follow: loops warned"      '[ "$(grep -c "it is reached through" follow.log)" = 2 ]'
check "follow: internal link"     '[ "$(readlink fmnt/inner)" = sub ] && [ "$(cat fmnt/inner/f.txt)" = f ]'
check "follow: re-pointed"        'ln -sfn ../../ext/note.txt fsrc/sub/pkg && sleep 1.2 && [ -f fmnt/sub/pkg ] && [ "$(cat fmnt/sub/pkg)" = note ]'
kill -INT "$FPID"
for _ in $(seq 25); do kill -0 "$FPID" 2>/dev/null || break; sleep 0.2; done

# --- shutdown --------------------------------------------------------------
mkdir -p smnt
start_s() { "$BIN" src smnt > "$1" 2>&1 & SPID=$!; for _ in $(seq 25); do mountpoint -q smnt && break; sleep 0.2; done; }
s_alive() { kill -0 "$SPID" 2>/dev/null; }
s_wait_exit() { for _ in $(seq 25); do s_alive || return 0; sleep 0.2; done; return 1; }
s_cleanup() { kill -9 "$SPID" 2>/dev/null; umount -l smnt 2>/dev/null || fusermount3 -uz smnt 2>/dev/null; }

# Busy mount (a shell's cwd inside): first Ctrl+C keeps serving, second exits.
start_s busy1.log
(cd smnt && sleep 3) & BUSY=$!
sleep 0.3; kill -INT "$SPID"; sleep 0.5
check "shutdown busy: keeps serving" 's_alive && grep -q "Still serving" busy1.log'
kill -INT "$SPID"
check "shutdown busy: 2nd signal exits" 's_wait_exit'
check "shutdown busy: cleanup hint"  'grep -q "fusermount3 -uz" busy1.log'
wait "$BUSY" 2>/dev/null; s_cleanup

# Busy at first, freed before the second Ctrl+C: clean unmount.
start_s busy2.log
(cd smnt && sleep 1) & BUSY=$!
sleep 0.3; kill -INT "$SPID"; wait "$BUSY" 2>/dev/null; kill -INT "$SPID"
check "shutdown freed: exits"         's_wait_exit'
check "shutdown freed: unmounted"     '! mountpoint -q smnt'
s_cleanup

# Another mount namespace holds a copy (like a sandbox started while mounted):
# unmounting here doesn't end the session, so exit after the grace period.
if unshare -m true 2>/dev/null; then
  start_s holder.log
  unshare -m --propagation private sh -c 'sleep 4; cat smnt/a.txt' > holder.out 2>&1 & HOLDER=$!
  sleep 0.5; kill -INT "$SPID"; sleep 1
  check "shutdown holder: waits grace"  's_alive'
  check "shutdown holder: then exits"   's_wait_exit'
  check "shutdown holder: names holder" 'grep -Eq "still alive in another mount namespace \(held by [^ ]+\[[0-9]+\]" holder.log'
  wait "$HOLDER" 2>/dev/null
  check "shutdown holder: copy cut off" 'grep -q "Transport endpoint is not connected" holder.out'
  s_cleanup
else
  echo "skip shutdown holder check (needs root or 'unshare -rm')"
fi

# --- case-insensitive source -----------------------------------------------
# A case-insensitive tmpfs needs root (or a user namespace) and Linux 6.13+.
mkdir -p ci cimnt
if mount -t tmpfs -o casefold tmpfs ci 2>/dev/null && mkdir ci/src && chattr +F ci/src 2>/dev/null; then
  mkdir -p ci/src/.git ci/src/engine
  printf 'secret-head\n' > ci/src/.git/HEAD
  printf 'int engine_secret;\n' > ci/src/engine/core.c
  printf 'hide = [".git/"]\nredact = ["engine/"]\n' > ci.toml
  "$BIN" --config ci.toml ci/src cimnt > ci.log 2>&1 &
  CIPID=$!
  for _ in $(seq 25); do mountpoint -q cimnt && break; sleep 0.2; done
  check "casefold: source ignores case" '[ "$(cat ci/src/.GIT/HEAD)" = secret-head ]'
  check "casefold: .GIT refused"  '! cat cimnt/.GIT/HEAD 2>/dev/null'
  check "casefold: ENGINE refused" '! cat cimnt/ENGINE/core.c 2>/dev/null'
  check "casefold: Core.C refused" '! cat cimnt/engine/Core.C 2>/dev/null'
  check "casefold: exact name ok" '[ "$(cat cimnt/engine/core.c)" = "/* (redacted) */" ]'
  check "casefold: logged"        'grep -Eq "differs in case .*path=/\.GIT " ci.log'
  kill -INT "$CIPID"
  for _ in $(seq 25); do kill -0 "$CIPID" 2>/dev/null || break; sleep 0.2; done
  umount ci
else
  echo "skip casefold checks (needs root or 'unshare -rm', and tmpfs casefold support)"
fi

echo "---"; [ "$fails" = 0 ] && echo "ALL PASSED" || { echo "$fails FAILED"; cat fuse.log; [ -f ci.log ] && cat ci.log; }

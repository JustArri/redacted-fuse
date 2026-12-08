#!/bin/sh
# rgf version script for Rust projects. The version is the `version` key of the
# [package] (or [workspace.package]) table in Cargo.toml.
#
#   cargo get [REF]    print the version (of the working tree or of a git revision)
#   cargo set X.Y.Z    write the version
set -eu

manifest=Cargo.toml

usage() {
    echo "usage: $0 get [REF] | set X.Y.Z" >&2
    exit 2
}

# reads Cargo.toml from stdin
extract() {
    awk '
        /^[[:space:]]*\[/ {
            section = $0
            gsub(/[[:space:]]/, "", section)
            next
        }

        (section == "[package]" || section == "[workspace.package]") && /^[[:space:]]*version[[:space:]]*=/ {
            line = $0
            sub(/^[^=]*=[[:space:]]*"/, "", line)
            sub(/".*$/, "", line)
            print line
            exit
        }
    '
}

get() {
    if [ $# -eq 0 ]; then
        version=$(extract < "$manifest")
    else
        version=$(git show "$1:$manifest" | extract)
    fi

    if [ -z "$version" ]; then
        echo "no package version in $manifest" >&2
        exit 1
    fi

    echo "$version"
}

set_version() {
    tmp=$(mktemp)

    if ! awk -v version="$1" '
        /^[[:space:]]*\[/ {
            section = $0
            gsub(/[[:space:]]/, "", section)
        }

        !done && (section == "[package]" || section == "[workspace.package]") && /^[[:space:]]*version[[:space:]]*=/ {
            sub(/"[^"]*"/, "\"" version "\"")
            done = 1
        }

        { print }

        END {
            if (!done) {
                exit 1
            }
        }
    ' "$manifest" > "$tmp"; then
        rm -f "$tmp"
        echo "no package version in $manifest" >&2
        exit 1
    fi

    # keep the file's permissions, only replace its content
    cat "$tmp" > "$manifest"
    rm -f "$tmp"

    # without this the next build changes Cargo.lock and leaves the tree dirty
    if [ -f Cargo.lock ] && command -v cargo > /dev/null 2>&1; then
        if ! cargo update --workspace --offline --quiet >&2; then
            echo "warning: Cargo.lock was not updated" >&2
        fi
    fi
}

[ $# -ge 1 ] || usage

case "$1" in
    get)
        [ $# -le 2 ] || usage
        shift
        get "$@"
        ;;

    set)
        [ $# -eq 2 ] || usage
        set_version "$2"
        ;;

    *)
        usage
        ;;
esac

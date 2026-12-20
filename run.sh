#!/bin/sh
# Run once, or pass "install" to keep the verified binary.
set -eu

fail() {
    printf 'sskeys: %s\n' "$1" >&2
    exit 1
}

download() {
    curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 2 \
        --connect-timeout 15 --max-time 120 -o "$dir/$1" "$base/$1" ||
        fail "Cannot download $1. Check the network and GitHub release."
}

main() {
    case $(uname -s) in
        Linux) os=linux ;;
        Darwin) os=darwin ;;
        *) fail "Use run.ps1 on Windows. run.sh supports Linux and macOS." ;;
    esac
    case $(uname -m) in
        x86_64|amd64) arch=amd64 ;;
        arm64|aarch64) arch=arm64 ;;
        *) fail "Supported architectures are x86-64 and ARM64." ;;
    esac

    version=${SSKEYS_VERSION:-latest}
    base=https://github.com/50UM3N/sskeys/releases
    if [ "$version" = latest ]; then
        base="$base/latest/download"
    else
        case "$version" in *[!v0-9.]*) fail "Expected a tag like v1.0.0." ;; esac
        printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$' ||
            fail "Expected a tag like v1.0.0."
        base="$base/download/$version"
    fi

    asset="sskeys-$os-$arch"
    umask 077
    dir=$(mktemp -d "${TMPDIR:-/tmp}/sskeys.XXXXXXXX")
    trap 'rm -f "$dir/$asset" "$dir/checksums.txt" && rmdir "$dir"' EXIT
    trap 'exit 1' HUP INT TERM
    download checksums.txt
    download "$asset"
    expected=$(awk -v name="$asset" 'NF == 2 && $2 == name {print $1}' "$dir/checksums.txt")
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$dir/$asset")
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$dir/$asset")
    else
        fail "Install sha256sum or shasum to verify the download."
    fi
    if [ -z "$expected" ] || [ "$expected" != "${actual%% *}" ]; then
        fail "SHA-256 check failed. Refusing to run the download."
    fi

    chmod 700 "$dir/$asset"
    # When invoked via curl | sh, stdin carries this script. Reopen the terminal.
    if [ ! -t 0 ] && ( : </dev/tty ) 2>/dev/null; then
        "$dir/$asset" "$@" </dev/tty
    else
        "$dir/$asset" "$@"
    fi
}

main "$@"

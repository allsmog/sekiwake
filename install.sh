#!/bin/sh
# Installs or upgrades Sekiwake on macOS and Linux:
#
#   curl -fsSL https://raw.githubusercontent.com/allsmog/sekiwake/main/install.sh | sh
#
# Settings, all optional environment variables:
#   SEKIWAKE_VERSION       release to install, for example v0.3.0 (default: the latest)
#   SEKIWAKE_INSTALL_DIR   folder for the program (default: ~/.local/bin)
#   SEKIWAKE_RELEASES_URL  for testing this script only: another place to download from
#
# Exit codes: 0 installed, 1 failed, 3 no download exists for this system or release.
# Nothing runs before the last line, so a download that was cut off does nothing.

set -eu

fail() {
    echo "error: $1" >&2
    exit 1
}

no_download() {
    {
        echo "error: $1"
        echo "To build it from source instead, with Rust 1.96 or newer:"
        echo "  cargo install --locked --git https://github.com/allsmog/sekiwake${SEKIWAKE_VERSION:+ --tag $tag}"
    } >&2
    exit 3
}

# Runs curl over the allowed protocols. Returns 3 when the file does not exist.
fetch() {
    code=$(curl --proto "$protocols" -fsSL --retry 2 -w '%{http_code}' "$@" 2>"$tmp/curl.log") && return 0
    status=$?
    # 37 is how curl reports a missing file:// path.
    if [ "$code" = 404 ] || [ "$status" = 37 ]; then return 3; fi
    cat "$tmp/curl.log" >&2
    return 1
}

pick_target() {
    os=$(uname -s)
    arch=$(uname -m)
    # A shell under Rosetta reports x86_64 on Apple silicon.
    if [ "$os" = Darwin ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null)" = 1 ]; then arch=arm64; fi
    case "$os:$arch" in
        Linux:x86_64 | Linux:amd64) target=x86_64-unknown-linux-gnu ;;
        Linux:aarch64 | Linux:arm64) target=aarch64-unknown-linux-gnu ;;
        Darwin:arm64) target=aarch64-apple-darwin ;;
        Darwin:x86_64) target=x86_64-apple-darwin ;;
        *) no_download "there is no Sekiwake download for $os on $arch" ;;
    esac
}

pick_tag() {
    if [ -n "$tag" ]; then return; fi
    # GitHub redirects /latest to /tag/<version>.
    latest=$(curl --proto "$protocols" -fsSLI --retry 2 -o /dev/null -w '%{url_effective}' "$releases/latest") ||
        fail "cannot reach $releases. Check your connection and try again"
    case "$latest" in
        */tag/*) tag=${latest##*/} ;;
        *) no_download "Sekiwake has no release yet" ;;
    esac
}

check_sum() {
    expected=$(awk -v f="$archive" '$2 == f || $2 == "*" f { print $1; exit }' "$tmp/SHA256SUMS.txt")
    [ -n "$expected" ] || fail "SHA256SUMS.txt of $tag does not list $archive. Nothing was installed"
    if command -v sha256sum >/dev/null 2>&1; then
        actual=$(sha256sum "$tmp/$archive")
    elif command -v shasum >/dev/null 2>&1; then
        actual=$(shasum -a 256 "$tmp/$archive")
    else
        fail "cannot check the download: install sha256sum or shasum and try again. Nothing was installed"
    fi
    [ "${actual%% *}" = "$expected" ] ||
        fail "the checksum of $archive is wrong: expected $expected, got ${actual%% *}. Nothing was installed"
}

main() {
    releases=${SEKIWAKE_RELEASES_URL:-https://github.com/allsmog/sekiwake/releases}
    protocols='=https'
    if [ -n "${SEKIWAKE_RELEASES_URL:-}" ]; then
        protocols='=https,http,file'
        echo "Downloading from $releases (SEKIWAKE_RELEASES_URL is set)"
    fi
    tag=${SEKIWAKE_VERSION:-}
    tag=${tag:+v${tag#v}}
    case "$tag" in *[!A-Za-z0-9.+-]*) fail "SEKIWAKE_VERSION is not a version: $tag" ;; esac
    dir=${SEKIWAKE_INSTALL_DIR:-${HOME:?set HOME or SEKIWAKE_INSTALL_DIR}/.local/bin}
    case "$dir" in /*) ;; *) dir=$(pwd)/$dir ;; esac
    command -v curl >/dev/null 2>&1 || fail "curl is needed to download Sekiwake"

    pick_target
    pick_tag
    archive="sekiwake-${tag}-${target}.tar.gz"
    staged="$dir/.sekiwake.$$"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"; rm -f "$staged"' EXIT
    trap 'exit 130' INT TERM HUP

    rc=0
    fetch -o "$tmp/$archive" "$releases/download/$tag/$archive" || rc=$?
    [ "$rc" != 3 ] || no_download "release $tag has no download for this system ($target)"
    [ "$rc" = 0 ] || fail "cannot download $archive. Check your connection and try again"
    fetch -o "$tmp/SHA256SUMS.txt" "$releases/download/$tag/SHA256SUMS.txt" ||
        fail "cannot get SHA256SUMS.txt of $tag, so the download cannot be checked. Nothing was installed"
    check_sum

    tar -xzf "$tmp/$archive" -C "$tmp" sekiwake || fail "cannot unpack $archive"
    { mkdir -p "$dir" && cp "$tmp/sekiwake" "$staged" && chmod 755 "$staged"; } ||
        fail "cannot write to $dir. Set SEKIWAKE_INSTALL_DIR to a folder you own"
    version=$("$staged" --version) ||
        no_download "the $tag download does not run on this system (on Linux it needs glibc 2.31 or newer)"
    # A rename replaces a copy that is running without disturbing it.
    mv -f "$staged" "$dir/sekiwake"
    echo "Installed $version in $dir"

    case ":$PATH:" in
        *":$dir:"*)
            found=$(command -v sekiwake || true)
            if [ "$found" != "$dir/sekiwake" ]; then
                echo "Another copy comes first on your PATH: $found. Remove it to use this one."
            fi
            ;;
        *)
            echo
            echo "Run this line now to use Sekiwake in this terminal. Add it to your shell profile for future terminals."
            echo "  export PATH=\"$dir:\$PATH\""
            ;;
    esac
    echo
    echo "Next:"
    echo "  sekiwake demo        look around a sample run (free, no API key)"
    echo "  sekiwake ./my-app    review a repository you may test (paid, needs an API key)"
}

main

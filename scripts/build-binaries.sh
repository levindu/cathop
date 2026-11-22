#!/usr/bin/env bash
#
# Build cathop binaries for Linux and/or Windows from one checkout.
#
# This is a local development helper. It is NOT a replacement for the release
# automation in .github/workflows/release.yml, which builds the published
# assets on native runners. Artifact names here mirror that workflow so local
# output is directly comparable.
#
# Windows builds cross-compile with the GNU toolchain
# (x86_64-pc-windows-gnu). The resulting .exe links only Windows system DLLs,
# so it is self-contained and needs no mingw runtime DLLs alongside it.
#
# Usage:
#   scripts/build-binaries.sh                 # both, release
#   scripts/build-binaries.sh --linux-only    # Linux only
#   scripts/build-binaries.sh --windows-only  # Windows only
#   scripts/build-binaries.sh --debug         # debug profile, faster link
#   scripts/build-binaries.sh --no-verify     # skip the post-build smoke test
#   scripts/build-binaries.sh --help

set -euo pipefail

# Run from the repository root so cargo sees the workspace,
# rust-toolchain.toml and any .cargo/config.toml.
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$ROOT"

BIN_NAME="cathop"
WIN_TRIPLE="x86_64-pc-windows-gnu"
DIST_DIR="$ROOT/dist"

want_linux=1
want_windows=1
profile="release"
verify=1

die() { printf 'error: %s\n' "$*" >&2; exit 1; }
info() { printf '  %s\n' "$*" >&2; }

usage() {
    sed -n '3,21p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --linux-only)   want_windows=0 ;;
        --windows-only) want_linux=0 ;;
        --debug)        profile="debug" ;;
        --release)      profile="release" ;;
        --no-verify)    verify=0 ;;
        -h|--help)      usage; exit 0 ;;
        *)              printf 'unknown option: %s\n\n' "$1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

# ---------------------------------------------------------------------------
# Resolve the toolchain.
#
# A Nix- or distro-provided cargo earlier on PATH can shadow rustup's cargo.
# That cargo has its own sysroot without cross targets, which produces the
# misleading "can't find crate for `core` ... target may not be installed"
# error. Prefer the cargo that rustup resolves for this directory, so the
# rust-toolchain.toml pin is honoured, and put its bin dir first on PATH so
# build scripts see a matching rustc.
# ---------------------------------------------------------------------------
if command -v rustup >/dev/null 2>&1; then
    CARGO="$(rustup which cargo 2>/dev/null)" \
        || die "rustup is installed but resolves no toolchain in $ROOT"
    PATH="$(dirname -- "$CARGO"):$PATH"
else
    CARGO="$(command -v cargo 2>/dev/null)" \
        || die "cargo not found; install rustup or a Rust toolchain"
fi
export PATH

version="$(awk '
    /^\[workspace\.package\]/ { inspkg = 1; next }
    /^\[/                    { inspkg = 0 }
    inspkg && /^version[ \t]*=/ {
        gsub(/^[^=]*=[ \t]*"|".*/, "")
        print
        exit
    }
' Cargo.toml)"
[ -n "$version" ] || die "could not read [workspace.package] version from Cargo.toml"

host="$(rustc -vV | sed -n 's/^host: //p')"
[ -n "$host" ] || die "could not determine rustc host target"

profile_flag="--release"
[ "$profile" = "debug" ] && profile_flag=""

printf 'cathop %s -- %s build\n' "$version" "$profile"
info "host target    $host"
info "toolchain      $(rustc -V) via $CARGO"
info "workspace      $ROOT"

# ---------------------------------------------------------------------------
# Check Windows prerequisites up front, so a missing cross compiler is an
# actionable message rather than a linker error 300 crates later.
# ---------------------------------------------------------------------------
if [ "$want_windows" -eq 1 ]; then
    if ! rustup target list --installed 2>/dev/null | grep -qx "$WIN_TRIPLE"; then
        info "missing rust target $WIN_TRIPLE"
        die "run: rustup target add $WIN_TRIPLE"
    fi

    linker="x86_64-w64-mingw32-gcc"
    command -v "$linker" >/dev/null 2>&1 || die "$linker not found. Install the mingw-w64 cross compiler, e.g.
       Debian/Ubuntu: sudo apt-get install -y gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64
       Fedora:        sudo dnf install -y mingw64-gcc mingw64-gcc-c++"

    info "windows target $WIN_TRIPLE ($("$linker" --version | head -1 | cut -d' ' -f1-4))"
fi

mkdir -p "$DIST_DIR"
built=()

# stage <stage-name> <binary-path> <archive-ext>
#
# Mirrors release.yml: the binary plus LICENSE and NOTICE in a versioned
# directory, archived the way CI archives it.
stage() {
    local stage_name="$1" binary="$2" ext="$3"
    [ -f "$binary" ] || die "expected built binary at $binary"

    local out="$DIST_DIR/$stage_name"
    rm -rf -- "$out"
    mkdir -p -- "$out"
    cp -- "$binary" "$ROOT/LICENSE" "$ROOT/NOTICE" "$out/"

    rm -f -- "$DIST_DIR/$stage_name.$ext"
    case "$ext" in
        tar.gz) tar -czf "$DIST_DIR/$stage_name.tar.gz" -C "$DIST_DIR" "$stage_name" ;;
        zip)    (cd -- "$DIST_DIR" && zip -q -r "$stage_name.zip" "$stage_name") ;;
        *)      die "unsupported archive type: $ext" ;;
    esac
    rm -rf -- "$out"

    built+=("$DIST_DIR/$stage_name.$ext")
    info "-> $stage_name.$ext"
}

# ---------------------------------------------------------------------------
# Linux
# ---------------------------------------------------------------------------
if [ "$want_linux" -eq 1 ]; then
    case "$host" in
        x86_64*)            arch_tag="x86_64" ;;
        aarch64* | arm64*)  arch_tag="aarch64" ;;
        *)                  arch_tag="${host%%-*}" ;;
    esac

    printf '\nbuilding linux  (%s)\n' "$host"
    "$CARGO" build $profile_flag --target "$host" -p cathop

    linux_bin="$ROOT/target/$host/$profile/$BIN_NAME"
    [ -x "$linux_bin" ] || die "linux build produced no $linux_bin"

    stage "cathop-$version-$arch_tag" "$linux_bin" "tar.gz"

    if [ "$verify" -eq 1 ]; then
        out="$("$linux_bin" --help 2>&1)" || die "linux binary failed to run"
        printf '%s' "$out" | grep -q '^Commands:' || die "linux binary --help looked wrong"
        info "verified linux binary runs"
    fi
fi

# ---------------------------------------------------------------------------
# Windows
# ---------------------------------------------------------------------------
if [ "$want_windows" -eq 1 ]; then
    printf '\nbuilding windows (%s)\n' "$WIN_TRIPLE"
    "$CARGO" build $profile_flag --target "$WIN_TRIPLE" -p cathop

    win_bin="$ROOT/target/$WIN_TRIPLE/$profile/$BIN_NAME.exe"
    [ -f "$win_bin" ] || die "windows build produced no $win_bin"

    ft="unknown"
    command -v file >/dev/null 2>&1 && ft="$(file -b -- "$win_bin")"
    info "artifact       $ft"
    case "$ft" in
        *PE32* | *Windows*) : ;;
        *) die "$win_bin is not a Windows PE executable (got: $ft)" ;;
    esac

    stage "cathop-windows-x86_64" "$win_bin" "zip"

    if [ "$verify" -eq 1 ]; then
        wine_bin="$(command -v wine64 2>/dev/null || command -v wine 2>/dev/null || true)"
        if [ -n "$wine_bin" ]; then
            # Wine is not Windows: this proves the image loads and the CLI
            # parses, but says nothing about clipboard behaviour.
            if WINEDEBUG=-all timeout 90 "$wine_bin" "$win_bin" --help >/dev/null 2>&1; then
                info "verified windows binary starts under wine"
            else
                info "NOTE: wine could not run the .exe -- still unverified on Windows"
            fi
        else
            info "NOTE: wine not installed -- windows binary not executed"
        fi
    fi
fi

# ---------------------------------------------------------------------------
# Checksums
# ---------------------------------------------------------------------------
if [ ${#built[@]} -gt 0 ]; then
    (
        cd -- "$DIST_DIR"
        # Checksum only what this run produced.
        printf '%s\n' "${built[@]##*/}" | xargs sha256sum > SHA256SUMS.tmp
        mv -- SHA256SUMS.tmp SHA256SUMS
    )
    built+=("$DIST_DIR/SHA256SUMS")
fi

printf '\ndone -- %s artifact(s) in %s\n' "${#built[@]}" "$DIST_DIR"
for a in "${built[@]}"; do
    printf '  %-40s %8s\n' "${a#"$DIST_DIR"/}" "$(du -h -- "$a" | cut -f1)"
done
printf '\nverify with: (cd dist && sha256sum -c SHA256SUMS)\n'

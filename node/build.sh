#!/bin/bash
set -euxo pipefail

# This script builds the Rust node binary (crates/quil-node) and
# places it alongside the historic Go build output so Docker images
# and packaging scripts find it without further changes.
#
# Output layout:
#   $ROOT_DIR/node/build/<platform>/node
#
# `<platform>` uses the same naming the Go releases used
# (amd64_linux, amd64_avx512_linux, arm64_linux, arm64_macos) so
# downstream artifact pipelines don't need to change.
#
# Environment overrides:
#   CARGO_PROFILE   — `release` (default) or `dev`.
#   CARGO_FEATURES  — passthrough features; e.g. `avx512`.
#   CARGO_TIMINGS   — set to `1` to save Cargo timing reports in target/.
#   TARGET_TRIPLE   — override the detected Rust target triple.
#   QUIL_PLATFORM   — override the destination sub-directory
#                     (e.g. `amd64_avx512_linux`).
#   QUIL_BUILD_COMMIT — the source commit the node reports.
#   QUIL_SOURCE_GIT — read that commit from this copy of `.git` when
#                     QUIL_BUILD_COMMIT is empty (image builds, which hold
#                     too little of `.git` for git itself).

ROOT_DIR="${ROOT_DIR:-$( cd "$(dirname "$(realpath "$( dirname "${BASH_SOURCE[0]}" )")")" >/dev/null 2>&1 && pwd )}"
NODE_DIR="$ROOT_DIR/node"
# Which workspace crate/binary to build, and where to publish it. The defaults
# preserve the node build; overriding them lets the same script build any
# workspace binary (identical FLINT/native-lib static-link path). For the
# qclient, the Taskfile passes:
#   CRATE_NAME=quil-client BIN_NAME=qclient OUT_BIN_NAME=qclient \
#     OUT_BASE_DIR=crates/quil-client/build node/build.sh
CRATE_NAME="${CRATE_NAME:-quil-node}"
BIN_NAME="${BIN_NAME:-quil-node}"
OUT_BIN_NAME="${OUT_BIN_NAME:-node}"
OUT_BASE_DIR="${OUT_BASE_DIR:-$NODE_DIR/build}"

# Build profile. Release is the default — matches the Go build script
# which only produced optimized binaries. Override with CARGO_PROFILE=dev
# for debug builds.
CARGO_PROFILE="${CARGO_PROFILE:-release}"

# ---------------------------------------------------------------
# Detect platform + Rust target triple
# ---------------------------------------------------------------
detect_platform() {
    local os arch
    os="$(uname | tr '[:upper:]' '[:lower:]')"
    arch="$(uname -m)"

    case "$os" in
        linux)
            case "$arch" in
                x86_64)
                    if [[ -n "${AVX512:-}" || "${CARGO_FEATURES:-}" == *avx512* ]]; then
                        echo "amd64_avx512_linux"
                    else
                        echo "amd64_linux"
                    fi
                    ;;
                aarch64|arm64) echo "arm64_linux" ;;
                *) echo "unknown_linux_${arch}" ;;
            esac
            ;;
        darwin)
            case "$arch" in
                arm64) echo "arm64_macos" ;;
                x86_64) echo "amd64_macos" ;;
                *) echo "unknown_macos_${arch}" ;;
            esac
            ;;
        *) echo "unknown_${os}_${arch}" ;;
    esac
}

detect_target_triple() {
    local os arch
    os="$(uname | tr '[:upper:]' '[:lower:]')"
    arch="$(uname -m)"
    case "$os" in
        linux)
            case "$arch" in
                x86_64) echo "x86_64-unknown-linux-gnu" ;;
                aarch64|arm64) echo "aarch64-unknown-linux-gnu" ;;
                *) echo "" ;;
            esac
            ;;
        darwin)
            case "$arch" in
                arm64) echo "aarch64-apple-darwin" ;;
                x86_64) echo "x86_64-apple-darwin" ;;
                *) echo "" ;;
            esac
            ;;
        *) echo "" ;;
    esac
}

PLATFORM="${QUIL_PLATFORM:-$(detect_platform)}"
TARGET_TRIPLE="${TARGET_TRIPLE:-$(detect_target_triple)}"

# ---------------------------------------------------------------
# Resolve native library paths
# ---------------------------------------------------------------
# `crates/classgroup/build.rs` and `crates/ferret/build.rs` expect
# either env-var overrides (`FLINT_DIR`, `GMP_DIR`, `MPFR_DIR`,
# `OPENSSL_DIR`) or a working `brew --prefix <lib>` on macOS. Linux
# uses `/usr/local` (where the Dockerfile gmp/flint builder stages
# install) so no shell-level setup is required.
#
# Static-linking flint on macOS is special because Homebrew's flint
# package ships only the dynamic library. The Rust build.rs falls
# back to dynamic linking when `FLINT_DIR` is unset (binary then
# depends on `libflint.dylib` at runtime). For a self-contained
# binary, point `FLINT_DIR` at an install root containing
# `lib/libflint.a` or an in-tree source build (libflint.a at the
# root + headers under src/). We try `~/src/flint` automatically as
# a developer-convenience default.
os_name="$(uname | tr '[:upper:]' '[:lower:]')"
if [[ "$os_name" == "darwin" ]]; then
    if [[ -z "${FLINT_DIR:-}" ]]; then
        if [[ -f "$HOME/src/flint/libflint.a" ]]; then
            export FLINT_DIR="$HOME/src/flint"
            echo "node/build.sh: auto-detected FLINT_DIR=$FLINT_DIR (in-tree source build)"
        elif [[ -f "/opt/homebrew/lib/libflint.a" ]]; then
            export FLINT_DIR="/opt/homebrew"
        else
            cat <<EOF >&2
node/build.sh: FLINT_DIR is not set and no static libflint.a was found.
The macOS build will fall back to DYNAMIC libflint linkage, producing a
binary that needs \`libflint.dylib\` (from \`brew install flint\`) on every
host it runs on. For a self-contained binary, build flint from source:
    git clone https://github.com/flintlib/flint && cd flint
    ./bootstrap.sh
    ./configure --enable-static --disable-shared \\
        --with-gmp=\$(brew --prefix gmp) \\
        --with-mpfr=\$(brew --prefix mpfr)
    make -j\$(sysctl -n hw.ncpu)
then re-run with FLINT_DIR=\$PWD.
EOF
        fi
    fi
fi

# ---------------------------------------------------------------
# Source commit
# ---------------------------------------------------------------
# Sets source_commit to HEAD's commit in the `.git` copy at $1, or
# commit_unread to why there is none. The copy holds HEAD, packed-refs and
# refs/heads only (docker/*.dockerignore).
source_commit=""
commit_unread=""
read_source_commit() {
    local git_dir="$1" head ref id=""
    if [[ -f "$git_dir" ]]; then
        commit_unread="the source is a git worktree, whose HEAD is outside the build context"
        return
    fi
    if [[ ! -f "$git_dir/HEAD" ]]; then
        commit_unread="the build context has no .git/HEAD"
        return
    fi
    head="$(cat "$git_dir/HEAD")"
    if [[ "$head" == "ref: "* ]]; then
        ref="${head#ref: }"
        # A loose ref is newer than its packed copy.
        if [[ -f "$git_dir/$ref" ]]; then
            id="$(cat "$git_dir/$ref")"
        elif [[ -f "$git_dir/packed-refs" ]]; then
            id="$(awk -v ref="$ref" '$2 == ref { print $1; exit }' "$git_dir/packed-refs")"
        fi
    else
        id="$head"
    fi
    if [[ "$id" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]]; then
        source_commit="$id"
    else
        commit_unread="HEAD's branch has no commit in the build context's .git"
    fi
}

# Passed on as the environment variable, whose value cargo tracks: file times
# would not tell two checkouts sharing a target cache apart.
if [[ -z "${QUIL_BUILD_COMMIT:-}" && -n "${QUIL_SOURCE_GIT:-}" ]]; then
    read_source_commit "$QUIL_SOURCE_GIT"
    if [[ -n "$source_commit" ]]; then
        export QUIL_BUILD_COMMIT="$source_commit+unchecked"
    fi
fi

# ---------------------------------------------------------------
# Build
# ---------------------------------------------------------------
pushd "$ROOT_DIR" > /dev/null

# --locked: build exactly the dependency versions Cargo.lock records.
cargo_args=(build --locked --bin "$BIN_NAME" -p "$CRATE_NAME")
if [[ "${CARGO_TIMINGS:-0}" == 1 ]]; then
    cargo_args+=(--timings)
fi

case "$CARGO_PROFILE" in
    release) cargo_args+=(--release) ;;
    dev|debug) ;; # default profile
    *) cargo_args+=(--profile "$CARGO_PROFILE") ;;
esac

if [[ -n "${CARGO_FEATURES:-}" ]]; then
    cargo_args+=(--features "$CARGO_FEATURES")
fi

if [[ -n "$TARGET_TRIPLE" ]]; then
    cargo_args+=(--target "$TARGET_TRIPLE")
fi

cargo "${cargo_args[@]}"

# ---------------------------------------------------------------
# Locate the built binary
# ---------------------------------------------------------------
if [[ -n "$TARGET_TRIPLE" ]]; then
    BUILD_ROOT="$ROOT_DIR/target/$TARGET_TRIPLE"
else
    BUILD_ROOT="$ROOT_DIR/target"
fi

case "$CARGO_PROFILE" in
    release) PROFILE_DIR="release" ;;
    dev|debug) PROFILE_DIR="debug" ;;
    *) PROFILE_DIR="$CARGO_PROFILE" ;;
esac

BIN_SRC="$BUILD_ROOT/$PROFILE_DIR/$BIN_NAME"
if [[ ! -f "$BIN_SRC" ]]; then
    echo "error: built binary not found at $BIN_SRC" >&2
    exit 1
fi

# ---------------------------------------------------------------
# Publish to <OUT_BASE_DIR>/<platform>/<OUT_BIN_NAME>
# ---------------------------------------------------------------
# Resolve a relative OUT_BASE_DIR against the repo root.
case "$OUT_BASE_DIR" in
    /*) ;;
    *) OUT_BASE_DIR="$ROOT_DIR/$OUT_BASE_DIR" ;;
esac
OUT_DIR="$OUT_BASE_DIR/$PLATFORM"
mkdir -p "$OUT_DIR"
# Install under the fixed output name (default `node`, so Docker/systemd
# scripts expecting the Go output path keep working unchanged).
cp "$BIN_SRC" "$OUT_DIR/$OUT_BIN_NAME"
chmod +x "$OUT_DIR/$OUT_BIN_NAME"

popd > /dev/null

echo "built $OUT_DIR/$OUT_BIN_NAME ($(du -h "$OUT_DIR/$OUT_BIN_NAME" | cut -f1))"

# Last, so that it ends the build's output.
if [[ -n "$commit_unread" ]]; then
    cat >&2 <<EOF

WARNING: SOURCE COMMIT UNKNOWN: $commit_unread.
This node will report "commit unknown". To name the commit, build again with
  --build-arg QUIL_BUILD_COMMIT=\$(git rev-parse HEAD)
EOF
fi

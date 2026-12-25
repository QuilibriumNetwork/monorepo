#!/bin/bash

# Install script for Quilibrium client

# This is intended to be run via url:
# curl -sSL https://raw.githubusercontent.com/QuilibriumNetwork/monorepo/refs/heads/v2.1.0.26/install-qclient.sh | bash
#
# It needs no root: qclient and what it installs go into your own account.
# Run by root (| sudo bash) it makes the host's install instead.
#
# The release is verified before anything is installed: the binary must
# match its SHA3-256 digest file, a quorum of the release signatories (the
# keys qclient and the node check) must have signed that file with Ed448,
# and its signed label must name the file this script asked for, so a
# release signed for another version or platform is refused. File names
# are built here from a validated version; no name from the release server
# becomes a path. Needs curl and OpenSSL 1.1.1 or later. On Linux with
# apt-get, dnf or pacman it also installs the shared libraries the node
# needs (MPFR, GMP, the C++ runtime) where missing; without root it prints
# the command that does.
#
# Installs to <root>/bin/qclient/<version> and links qclient to it, as
# qclient itself decides: your account's root is ~/.local/share/quilibrium
# and its link ~/.local/bin/qclient. The host's root is /var/quilibrium on
# Linux and /opt/quilibrium on macOS, where an earlier install under
# /var/quilibrium keeps its place while /opt/quilibrium does not exist, and
# its link /usr/local/bin/qclient. A host that has an install keeps to it
# unless your account has its own or --user makes one.
#
# Options:
#   --user             install into your own account though the host has an
#                      install
#   --release-source URL, --release-key HEX, --release-quorum N
#                      install from this https:// source, trusting only the
#                      given Ed448 signers (one --release-key each, in the
#                      order of its .dgst.sig.N files), N of which must
#                      sign (default 1), and store it as the source of
#                      later installs
#   --dry-run          download and verify the release in a temporary
#                      directory and report what would be installed;
#                      installs nothing and needs no root
#   --allow-downgrade  install even when the qclient link names a newer
#                      release

set -euo pipefail
umask 022

BASE_URL="https://releases.quilibrium.com"

# The host's install root for the OS named by `uname -s` ($1).
install_root() {
    if [ "$1" = Darwin ] && { [ -e /opt/quilibrium ] || [ ! -e /var/quilibrium ]; }; then
        echo /opt/quilibrium
    else
        echo /var/quilibrium
    fi
}

# The home of the account $1 as the user database names it, which is where
# qclient looks; $HOME may say otherwise.
home_of() {
    [[ "$1" =~ ^[A-Za-z0-9_][A-Za-z0-9_.@-]*$ ]] || return 1
    eval "printf '%s' ~$1"
}

# Choose the install for user id $1 on the kernel $2, with the account home
# $3 (empty or / for none of its own, which leaves the host's); $4 is true
# to give the account its own beside the host's. Sets ROOT and INSTALL_ROOT,
# SYMLINK, and ACCOUNT_HOME, empty for the host's.
choose_install() {
    local uid=$1 host own="$3/.local/share/quilibrium" user=$4
    host=$(install_root "$2")
    ACCOUNT_HOME=""
    ROOT=$host
    SYMLINK="/usr/local/bin/qclient"
    if [ "$uid" -ne 0 ] && [ -n "${3%/}" ] && { [ "$user" = true ] || [ -e "$own" ] || [ ! -e "$host" ]; }; then
        ACCOUNT_HOME=$3
        ROOT=$own
        SYMLINK="$3/.local/bin/qclient"
    fi
    INSTALL_ROOT="$ROOT/bin/qclient"
}
choose_install "$EUID" "$(uname -s)" "$(home_of "$(id -un)" || true)" false

# Create the link directory $1, which a fresh macOS host may lack: mode
# 0755 and, for the host's install, owner root, group 0 (wheel on macOS);
# new parents get the 022 umask. An existing directory is left as it is.
ensure_link_dir() {
    [ -d "$1" ] && return 0
    mkdir -p -- "$1" || return 1
    if [ -z "$ACCOUNT_HOME" ]; then chown 0:0 -- "$1" || return 1; fi
    chmod 0755 -- "$1"
}

# Ed448 public keys (hex) of the release signatories: .dgst.sig.N is signed
# by key N. Keep in sync with crates/quil-config/src/signatories.rs.
SIGNATORIES=(
    b1214da7f355f5a9edb7bcc23d403bdf789f070cca10db2b4cadc22f2d837afb650944853e35d5f42ef3c4105b802b144b4077d5d3253e4100
    de4cfe7083104bfe32f0d4082fa0200464d8b10804a811653eedda376efcad64dd222f0f0ceb0b8ae58abe830d7a7e3f3b2d79d691318daa00
    540237a35e124882d6b64e7bb5718273fa338e553f772b77fe90570e45303762b34131bdcb6c0b9f2cf9e393d9c7e0f546eeab0bcbbd881680
    fbe4166e37f93f90d2ebf06305315ae11b37e501d09596f8bde11ba9d343034fbca80f252205aa2f582a512a72ad293df371baa582da072900
    4160572e493e1bf15c44e055b11bf75230c76c7d2c67b48066770ab03dfd5ed34c97b9a431ec18578c83a0df9250b8362c38068650e8b01400
    45170b626884b85d61ae109f2aa9b0e1ecc18b181508431ea6308f3869f2adae49da9799a0a594eaa4ef3ad492518fb1729decd44169d40d00
    92cd8ee5362f3ae274a75ab9471024dbc144bff441ed8af7d19750ac512ff51e40e7f7b01e4f96b6345dd58878565948c3eb52c53f250b5080
    001a4cbfce5d9aeb7e20665b0d236721b228a32f0baee62ffa77f45b82ecaf577e8a38b7ef91fcf7d2d2d2b504f085461398d30b24abb1d700
    65b835071731c6e785bb2d107c7d85d8a537d79c435c3f42bb2f87027f93f858d7b37c598cef267a5db46e345f7a6f81969b465686657d1e00
    b6df0ebab6ea20cc2eb718db5873c07bb50cf239a16bb6306bbe0f24280664f99f732c4049b8eda1226067e70ffb81958834d486942a122100
    3e087771c36098cb2d371711fd882d309b4caebbd06ded3077a975231344f027ad31c7069e76ba5070451d8eb5abf29bfeb34fcdf9ba906480
    57be2861faf0fffcbfd122c85c77010dce8f213030905781b85b6f345d912c7b5ace17797d9810899dfb8d13e7c8369595740725ab3dd5bd00
    61628beef8f6964466fd078d6a2b90a397ab0777a14b9728227fd19f36752f9451b1a8d780740a0b9a8ce3df5f89ca7b9ff17de9274a270980
    9ab76d775487c85c8e5aa0c5b3f961772967899a14644651031ae5f98ac197bee3f8880492c4fdba268716fc4b7c38ffcac370b663ac10b600
    c0d2d47d6309572a055abf593de26a8c980be04df9672ed40939f93b51806be53f6e58f330ff348592350783d24109fa7db8bf7e61c9a8b780
    6e2872f73c4868c4286bef7bfe2f5479a41c42f4e07505efa4883c7950c740252e0eea78eef10c584b19b1dcda01f7767d3135d07c33244100
    0ca6f5a9d7f86c1111be5edf31e26979918aa4fa3daae6de1120e05c2a09bdb8d2feeb084286a3347e06ced25530358cbc74c204d2a1753a00
)
# Valid signatures a release needs: ((n - 4) / 2) + ((n - 4) % 2), 7 of 17.
QUORUM=$(((${#SIGNATORIES[@]} - 4) / 2 + (${#SIGNATORIES[@]} - 4) % 2))
# DER prefix of an Ed448 SubjectPublicKeyInfo (RFC 8410); the key follows.
ED448_SPKI_PREFIX="3043300506032b6571033a00"

# Take $1 as the release source instead, with the quorum $2 (empty: 1) of
# the signer keys that follow.
use_release_source() {
    local url=${1%/} quorum=${2:-1} key
    shift 2
    [[ "$url" =~ ^https://[A-Za-z0-9.:/_~%-]+$ ]] ||
        die "--release-source takes an https:// URL"
    [ "$#" -gt 0 ] || die "--release-source needs its signers: give each with --release-key"
    [[ "$quorum" =~ ^[1-9][0-9]{0,3}$ ]] && [ "$quorum" -le "$#" ] ||
        die "--release-quorum must be between 1 and the $# key(s) given"
    SIGNATORIES=()
    for key in "$@"; do
        [[ "$key" =~ ^[0-9a-fA-F]{114}$ ]] ||
            die "--release-key takes an Ed448 public key: 114 hex digits"
        key=$(printf '%s' "$key" | tr 'A-F' 'a-f')
        [[ " ${SIGNATORIES[*]-} " != *" $key "* ]] || die "--release-key repeats a key"
        SIGNATORIES+=("$key")
    done
    BASE_URL=$url
    QUORUM=$quorum
    CUSTOM_SOURCE=true
}
CUSTOM_SOURCE=false

# The release source file, as qclient stores it: qclient and the node start
# a release of another source than the official one only with it in place.
release_source_text() {
    local key
    printf 'url: %s\nkeys:\n' "$BASE_URL"
    for key in "${SIGNATORIES[@]}"; do printf -- "- '%s'\n" "$key"; done
    printf 'quorum: %s\n' "$QUORUM"
}

# Fail when another source is stored than the one asked for: a release
# linked now may start only under it, which qclient checks and this script
# cannot.
check_stored_source() {
    local file="$ROOT/release-source.yaml"
    [ "$CUSTOM_SOURCE" = true ] && [ -e "$file" ] || return 0
    [ "$(tr -d "'\"" <"$file")" = "$(release_source_text | tr -d "'")" ] ||
        die "$file names another release source; change it with 'qclient node auto-update enable --release-source', then run this again"
}

# Store the custom source, before the link that needs it.
store_release_source() {
    local file="$ROOT/release-source.yaml"
    [ "$CUSTOM_SOURCE" = true ] && [ ! -e "$file" ] || return 0
    release_source_text >"$STAGE/release-source.yaml"
    chmod 0644 "$STAGE/release-source.yaml"
    mv -f -- "$STAGE/release-source.yaml" "$file"
}

# Private download directory, removed on exit.
STAGE=""

die() {
    echo "Error: $*" >&2
    exit 1
}

cleanup() {
    if [ -n "$STAGE" ]; then
        rm -rf -- "${STAGE:?}"
    fi
}

# A download fails when the server does not connect within 30 s, sends
# nothing for 60 s or takes over 30 min in all, so a stalled server never
# holds the install.
fetch() {
    curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
        --connect-timeout 30 --speed-limit 1 --speed-time 60 --max-time 1800 "$@"
}

# The release platform `<os>-<arch>` of kernel name $1 and machine $2, as
# `uname -s` and `uname -m` print them; the release files are named
# qclient-<version>-<os>-<arch>.
os_arch_of() {
    local os arch
    os=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')
    arch=$2
    case $os in
        linux | darwin) ;;
        *) die "Unsupported OS: $os" ;;
    esac
    case $arch in
        x86_64) arch="amd64" ;;
        aarch64 | arm64) arch="arm64" ;;
        *) die "Unsupported architecture: $arch" ;;
    esac
    echo "$os-$arch"
}

# Function to detect OS and architecture
detect_os_arch() {
    os_arch_of "$(uname -s)" "$(uname -m)"
}

# Point $SYMLINK.dgst and $SYMLINK.dgst.sig.N at the files of the release
# $2 installed in directory $1, dropping links to signatures it lacks.
# qclient 2.1.0.23 and older, still the released client, look for these
# files beside the path they were started by; on macOS that is the link,
# not the release file, so without them every command stops at the
# signature check. $3 names another link to give them to.
link_release_files() {
    local dir=$1 base=$2 link=${3:-$SYMLINK} i
    ln -sfn -- "$dir/$base.dgst" "$link.dgst"
    for ((i = 1; i <= ${#SIGNATORIES[@]}; i++)); do
        if [ -f "$dir/$base.dgst.sig.$i" ]; then
            ln -sfn -- "$dir/$base.dgst.sig.$i" "$link.dgst.sig.$i"
        elif [ -L "$link.dgst.sig.$i" ]; then
            rm -f -- "$link.dgst.sig.$i"
        fi
    done
}

# Point $INSTALL_ROOT/current at the release $2 installed in directory $1,
# on the platform $3. Auto-update runs this link: for root's cron entry it
# sits in the root-only install root, never $SYMLINK, whose directory
# another user may own (Homebrew gives it to the admin user on Intel macOS).
link_root_current() {
    local dir=$1 base=$2 os_arch=$3 link="$INSTALL_ROOT/current"
    if [ -d "$link" ] && [ ! -L "$link" ]; then
        die "$link is a directory"
    fi
    ln -sfn -- "$dir/$base" "$link"
    case $os_arch in
        darwin-*) link_release_files "$dir" "$base" "$link" ;;
    esac
}

# A release version: two to five dot-separated decimal parts, such as
# 2.1.0.25.
is_release_version() {
    [[ "$1" =~ ^[0-9]{1,18}(\.[0-9]{1,18}){1,4}$ ]]
}

# Compare two release versions numerically; prints -1, 0 or 1.
compare_versions() {
    local IFS=.
    local -a a b
    read -r -a a <<<"$1"
    read -r -a b <<<"$2"
    local i x y n=${#a[@]}
    if [ ${#b[@]} -gt "$n" ]; then n=${#b[@]}; fi
    for ((i = 0; i < n; i++)); do
        x=$((10#${a[i]:-0}))
        y=$((10#${b[i]:-0}))
        if [ "$x" -lt "$y" ]; then
            echo -1
            return
        elif [ "$x" -gt "$y" ]; then
            echo 1
            return
        fi
    done
    echo 0
}

# The version of the first qclient-<version>-<os>-<arch> entry of the
# release list.
latest_version() {
    local os_arch=$1 list line version
    list=$(fetch "$BASE_URL/qclient-release") || die "Failed to fetch the release list"
    while IFS= read -r line; do
        line=${line%$'\r'}
        [[ "$line" == qclient-*-"$os_arch" ]] || continue
        version=${line#qclient-}
        version=${version%-"$os_arch"}
        is_release_version "$version" ||
            die "Invalid release version in the release list: $(printf '%q' "$version")"
        echo "$version"
        return
    done <<<"$list"
    die "No qclient release for $os_arch in the release list"
}

# The version of the qclient release that $SYMLINK links, if any.
linked_version() {
    local target name version
    target=$(readlink "$SYMLINK" 2>/dev/null) || return 0
    name=${target##*/}
    [[ "$name" == qclient-* ]] || return 0
    version=${name#qclient-}
    version=${version%%-*}
    if is_release_version "$version"; then
        echo "$version"
    fi
}

hex_to_file() {
    printf '%b' "$(printf '%s' "$1" | sed 's/../\\x&/g')" >"$2"
}

# Whether $3 is a valid Ed448 signature of file $2 by hex public key $1.
ed448_verify() {
    local key="$STAGE/.signatory.der"
    hex_to_file "$ED448_SPKI_PREFIX$1" "$key"
    openssl pkeyutl -verify -pubin -keyform DER -inkey "$key" -rawin \
        -in "$2" -sigfile "$3" >/dev/null 2>&1
}

# The checksum a .dgst file states, as qclient reads it: the first 64
# characters of its second field, in lowercase hex.
dgst_checksum() {
    local hex=""
    read -r _ hex _ <"$1" || true
    hex=${hex:0:64}
    [[ "$hex" =~ ^[0-9a-fA-F]{64}$ ]] || return 1
    printf '%s\n' "$hex" | tr 'A-F' 'a-f'
}

# Whether .dgst file $1 is the digest of release file $2: its signed label,
# as `openssl sha3-256` writes it, is "SHA3-256($2)=".
dgst_names() {
    local label=""
    read -r label _ <"$1" || true
    [ "$label" = "SHA3-256($2)=" ]
}

check_tools() {
    command -v curl >/dev/null || die "curl is required"
    command -v openssl >/dev/null || die "OpenSSL 1.1.1 or later is required"
    openssl dgst -sha3-256 -r /dev/null >/dev/null 2>&1 ||
        die "OpenSSL 1.1.1 or later is required (SHA3-256)"
    hex_to_file "$ED448_SPKI_PREFIX${SIGNATORIES[0]}" "$STAGE/.signatory.der"
    openssl pkey -pubin -inform DER -in "$STAGE/.signatory.der" -noout >/dev/null 2>&1 ||
        die "OpenSSL 1.1.1 or later is required (Ed448)"
}

# Download release file $1 and its digest and signature files into $STAGE
# under locally built names. Absent signature files are skipped; present
# ones must verify.
download_release() {
    local base=$1 i
    echo "Downloading $base..."
    fetch -o "$STAGE/$base" "$BASE_URL/$base" || die "Failed to download $BASE_URL/$base"
    fetch -o "$STAGE/$base.dgst" "$BASE_URL/$base.dgst" ||
        die "Failed to download $BASE_URL/$base.dgst"
    for ((i = 1; i <= ${#SIGNATORIES[@]}; i++)); do
        if ! fetch -o "$STAGE/$base.dgst.sig.$i" "$BASE_URL/$base.dgst.sig.$i" 2>/dev/null; then
            rm -f -- "${STAGE:?}/${base:?}.dgst.sig.${i:?}"
        fi
    done
}

# Verify the downloaded release $1 in $STAGE: the binary matches the
# digest file, every present signature is valid, they reach the quorum, and
# the signed label names $1.
verify_release() {
    local base=$1 claimed actual i valid=0
    claimed=$(dgst_checksum "$STAGE/$base.dgst") || {
        echo "Error: invalid digest file $base.dgst" >&2
        return 1
    }
    actual=$(openssl dgst -sha3-256 -r "$STAGE/$base" | cut -d' ' -f1 | tr 'A-F' 'a-f')
    if [ -z "$actual" ] || [ "$claimed" != "$actual" ]; then
        echo "Error: $base does not match its digest" >&2
        return 1
    fi
    for ((i = 1; i <= ${#SIGNATORIES[@]}; i++)); do
        [ -f "$STAGE/$base.dgst.sig.$i" ] || continue
        if ! ed448_verify "${SIGNATORIES[i - 1]}" "$STAGE/$base.dgst" \
            "$STAGE/$base.dgst.sig.$i"; then
            echo "Error: signature $i of $base.dgst failed verification" >&2
            return 1
        fi
        valid=$((valid + 1))
    done
    if [ "$valid" -lt "$QUORUM" ]; then
        echo "Error: signature quorum not met ($valid/$QUORUM)" >&2
        return 1
    fi
    if ! dgst_names "$STAGE/$base.dgst" "$base"; then
        echo "Error: $base.dgst is signed for another release file" >&2
        return 1
    fi
    echo "Signature quorum met ($valid valid)"
}

# The packages providing the shared libraries a node release links beyond
# the C library (MPFR, GMP, the C++ runtime) under package manager $1, as
# qclient names them when it refuses a release lacking one.
runtime_packages() {
    case $1 in
        apt-get) echo "libmpfr6 libgmp10 libstdc++6 libgcc-s1" ;;
        dnf) echo "mpfr gmp libstdc++ libgcc" ;;
        pacman) echo "mpfr gmp gcc-libs" ;;
        *) return 1 ;;
    esac
}

# Whether package $2 is installed under package manager $1.
package_installed() {
    case $1 in
        apt-get) [ "$(dpkg-query -W -f='${Status}' "$2" 2>/dev/null)" = "install ok installed" ] ;;
        dnf) rpm -q "$2" >/dev/null 2>&1 ;;
        pacman) pacman -Q "$2" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac
}

# Install the node's runtime packages this host lacks with apt-get, dnf or
# pacman, so the node qclient installs starts; only report them when $1 is
# true, and without root name the command that installs them. A failed install warns: qclient itself does not need them, and
# 'qclient node install' refuses a release whose libraries are missing.
install_runtime_packages() {
    local dry_run=$1 manager="" pkg
    local missing=()
    for manager in apt-get dnf pacman; do
        if command -v "$manager" >/dev/null; then
            break
        fi
        manager=""
    done
    if [ -z "$manager" ]; then
        echo "Note: the node needs MPFR (libmpfr.so.6), GMP (libgmp.so.10) and the C++ runtime; install them with this system's package manager"
        return 0
    fi
    for pkg in $(runtime_packages "$manager"); do
        package_installed "$manager" "$pkg" || missing+=("$pkg")
    done
    if [ "${#missing[@]}" -eq 0 ]; then
        return 0
    fi
    if [ "$dry_run" = true ]; then
        echo "[DRY RUN] Would install the node's runtime packages: ${missing[*]}"
        return 0
    fi
    if [ -n "$ACCOUNT_HOME" ]; then
        local install="$manager install"
        if [ "$manager" = pacman ]; then install="pacman -S"; fi
        echo "The node needs this host's runtime packages: ${missing[*]}"
        echo "Before 'qclient node install' run once: sudo $install ${missing[*]}"
        return 0
    fi
    echo "Installing the node's runtime packages: ${missing[*]}"
    local rc=0
    case $manager in
        apt-get)
            { apt-get update -qq &&
                DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends "${missing[@]}"; } || rc=$?
            ;;
        dnf) dnf install -y -q "${missing[@]}" || rc=$? ;;
        pacman) pacman -S --needed --noconfirm "${missing[@]}" || rc=$? ;;
    esac
    if [ "$rc" -ne 0 ]; then
        echo "Warning: could not install ${missing[*]}; 'qclient node install' refuses a node release until they are installed" >&2
    fi
}

# Rename $1 to $2 (same file system). $2 must not be a directory; a symlink
# there is replaced, not followed.
place() {
    if [ -L "$2" ]; then
        rm -f -- "${2:?}"
    elif [ -d "$2" ]; then
        die "$2 is a directory"
    fi
    mv -f -- "$1" "$2"
}

# Move the verified release file $2 and its digest and signature files from
# $STAGE into directory $1: signatures and digest file first, then the
# binary.
install_release() {
    local dir=$1 base=$2 i
    if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -d "$dir" ]; }; then
        die "$dir is not a directory"
    fi
    mkdir -p -- "$dir"
    for ((i = 1; i <= ${#SIGNATORIES[@]}; i++)); do
        if [ -f "$STAGE/$base.dgst.sig.$i" ]; then
            place "$STAGE/$base.dgst.sig.$i" "$dir/$base.dgst.sig.$i"
        else
            # Keep only the signature set that verified.
            rm -f -- "${dir:?}/${base:?}.dgst.sig.${i:?}"
        fi
    done
    place "$STAGE/$base.dgst" "$dir/$base.dgst"
    chmod 0755 "$STAGE/$base"
    place "$STAGE/$base" "$dir/$base"
}

main() {
    local dry_run=false allow_downgrade=false user=false os_arch version base dir linked
    local source="" quorum="" sudo_own=""
    local keys=()
    while [[ "$#" -gt 0 ]]; do
        case $1 in
            --dry-run)
                dry_run=true
                echo "[DRY RUN] enabled"
                ;;
            --allow-downgrade) allow_downgrade=true ;;
            --user) user=true ;;
            --release-source | --release-key | --release-quorum)
                [ "$#" -ge 2 ] || die "$1 needs a value"
                case $1 in
                    --release-source) source=$2 ;;
                    --release-key) keys+=("$2") ;;
                    --release-quorum) quorum=$2 ;;
                esac
                shift
                ;;
            *) die "Unknown option: $1" ;;
        esac
        shift
    done

    if [ -n "$source" ]; then
        use_release_source "$source" "$quorum" ${keys[@]+"${keys[@]}"}
    elif [ -n "$quorum" ] || [ "${#keys[@]}" -gt 0 ]; then
        die "--release-key and --release-quorum need --release-source"
    fi
    if [ "$EUID" -ne 0 ] && { [ "$dry_run" = false ] || [ "$user" = true ]; } &&
        [[ "$(home_of "$(id -un)" || true)" != /?* ]]; then
        die "The user database names no home directory for your account"
    fi
    if [ "$user" = true ]; then
        [ "$EUID" -ne 0 ] || die "--user installs into your own account: run it without sudo"
        choose_install "$EUID" "$(uname -s)" "$(home_of "$(id -un)" || true)" true
    fi
    if [ "$dry_run" = false ] && [ -z "$ACCOUNT_HOME" ] && [ "$EUID" -ne 0 ]; then
        die "This host has an install in $ROOT, which root updates: use sudo, or --user for one in your own account"
    fi
    if [ "$EUID" -eq 0 ] && [ ! -e "$ROOT" ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
        sudo_own="$(home_of "$SUDO_USER" || true)/.local/share/quilibrium"
        [ ! -e "$sudo_own" ] || die "The install is your own account's, in $sudo_own: run this without sudo"
    fi
    check_stored_source
    echo "Install root: $ROOT"

    trap cleanup EXIT
    if [ "$dry_run" = true ]; then
        STAGE=$(mktemp -d)
    else
        mkdir -p -- "$INSTALL_ROOT"
        # Beside the install directory, so verified files move by rename.
        STAGE=$(mktemp -d "$INSTALL_ROOT/.install-XXXXXX")
    fi
    check_tools

    echo "Detecting OS and architecture..."
    os_arch=$(detect_os_arch)
    echo "Detected OS and architecture: $os_arch"

    version=$(latest_version "$os_arch")
    echo "Latest release version: $version"

    linked=$(linked_version)
    if [ -n "$linked" ] && [ "$(compare_versions "$version" "$linked")" -lt 0 ]; then
        if [ "$allow_downgrade" = false ]; then
            die "Refusing to downgrade from $linked to $version; pass --allow-downgrade to install an older release on purpose"
        fi
        echo "Downgrading from $linked to $version (--allow-downgrade)"
    fi

    base="qclient-$version-$os_arch"
    dir="$INSTALL_ROOT/$version"
    download_release "$base"
    verify_release "$base" || die "Release verification failed; nothing was installed"
    case $os_arch in
        linux-*) install_runtime_packages "$dry_run" ;;
    esac

    if [ "$dry_run" = true ]; then
        echo "[DRY RUN] Verified $base; would install it to $dir"
        echo "[DRY RUN] Symlink to be created: $SYMLINK -> $dir/$base"
        if [ ! -d "$(dirname "$SYMLINK")" ]; then
            echo "[DRY RUN] Would create $(dirname "$SYMLINK") (mode 0755)"
        fi
        return
    fi

    install_release "$dir" "$base"
    store_release_source
    ensure_link_dir "$(dirname "$SYMLINK")" || die "could not create $(dirname "$SYMLINK")"
    if [ -d "$SYMLINK" ] && [ ! -L "$SYMLINK" ]; then
        die "$SYMLINK is a directory"
    fi
    ln -sfn -- "$dir/$base" "$SYMLINK"
    echo "Symlink created to the latest version: $SYMLINK -> $dir/$base"
    case $os_arch in
        darwin-*)
            link_release_files "$dir" "$base"
            echo "Linked $SYMLINK.dgst and its signatures to the release's files"
            ;;
    esac
    link_root_current "$dir" "$base" "$os_arch"

    if [ -n "$ACCOUNT_HOME" ]; then
        case ":$PATH:" in
            *":${SYMLINK%/*}:"*) ;;
            *) echo "${SYMLINK%/*} is not on PATH; add it: export PATH=\"\$HOME/.local/bin:\$PATH\" (in ~/.profile, to keep it)" ;;
        esac
    fi
    echo "Installation complete. You can now start the Quilibrium client with the following command:"
    echo "qclient --version"
}

# INSTALL_QCLIENT_LIB=1 defines the functions only, for tests.
[ -n "${INSTALL_QCLIENT_LIB:-}" ] || main "$@"

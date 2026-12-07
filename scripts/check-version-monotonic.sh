#!/usr/bin/env bash
# Fails when the release version at HEAD_REV is lower than at BASE_REV.
# The version is the tuple (VERSION, PATCH_NUMBER, subpatch), read from
# crates/quil-config/src/version.rs and the `subpatch` file; nothing is
# built. A missing or non-numeric `subpatch` reads as 0, as build.rs
# embeds an empty value. A version.rs that cannot be parsed is an error.
# Also fails when VERSION_STRING at HEAD_REV is not VERSION.PATCH_NUMBER,
# and, with --branch on a release branch vA.B.C.P, when VERSION and
# PATCH_NUMBER at HEAD_REV are not A.B.C and P. Other branches skip that
# rule. A BASE_REV without version.rs skips the order check only.
# Usage: check-version-monotonic.sh [--branch NAME] BASE_REV [HEAD_REV]
#        (HEAD_REV defaults to HEAD)
set -euo pipefail

VERSION_FILE=crates/quil-config/src/version.rs
SUBPATCH_FILE=subpatch

die() { echo "check-version-monotonic: error: $*" >&2; exit 2; }

num() { # normalise a decimal or 0x literal to decimal, or fail
  [[ $1 =~ ^(0[xX][0-9a-fA-F]{1,4}|[0-9]{1,6})$ ]] || return 1
  local v=$1
  [[ $v =~ ^0[xX] ]] || v=$((10#$v))
  echo $((v))
}

# read_version REV -> "a b c patch subpatch version_string" (decimal)
read_version() {
  local rev=$1 src ver patch sub a b c str
  src=$(git show "$rev:$VERSION_FILE" 2>/dev/null) ||
    die "cannot read $VERSION_FILE at $rev"
  ver=$(sed -n -E 's/^pub const VERSION: \[u8; 3\] = \[([^],]+), *([^],]+), *([^],]+)\];.*/\1 \2 \3/p' <<<"$src")
  [ "$(wc -l <<<"$ver")" -eq 1 ] && [ -n "$ver" ] ||
    die "no single VERSION constant in $VERSION_FILE at $rev"
  patch=$(sed -n -E 's/^pub const PATCH_NUMBER: u8 = ([^;]+);.*/\1/p' <<<"$src")
  [ "$(wc -l <<<"$patch")" -eq 1 ] && [ -n "$patch" ] ||
    die "no single PATCH_NUMBER constant in $VERSION_FILE at $rev"
  read -r a b c <<<"$ver"
  if ! { a=$(num "$a") && b=$(num "$b") && c=$(num "$c") && patch=$(num "$patch"); }; then
    die "malformed version numbers in $VERSION_FILE at $rev"
  fi
  str=$(sed -n -E 's/^pub const VERSION_STRING: &str = "([^"]*)";.*/\1/p' <<<"$src")
  [ "$(wc -l <<<"$str")" -eq 1 ] && [[ $str =~ ^[^[:space:]]+$ ]] ||
    die "no single VERSION_STRING constant in $VERSION_FILE at $rev"
  sub=$(git show "$rev:$SUBPATCH_FILE" 2>/dev/null | tr -d ' \t\r\n' || true)
  [[ $sub =~ ^[0-9]{1,9}$ ]] && sub=$((10#$sub)) || sub=0
  echo "$a $b $c $patch $sub $str"
}

branch=
if [ "${1:-}" = --branch ]; then
  [ $# -ge 2 ] || die "usage: $0 [--branch NAME] BASE_REV [HEAD_REV]"
  branch=$2
  shift 2
fi
[ $# -ge 1 ] && [ $# -le 2 ] || die "usage: $0 [--branch NAME] BASE_REV [HEAD_REV]"
# A base that predates version.rs (an old branch such as main) has no
# order to keep; the head rules still apply.
if git cat-file -e "$1^{commit}" 2>/dev/null &&
  ! git cat-file -e "$1:$VERSION_FILE" 2>/dev/null; then
  base=
  echo "base $1 has no $VERSION_FILE: order check skipped"
else
  base=$(read_version "$1")
fi
head=$(read_version "${2:-HEAD}")

fmt() { read -r a b c p s _ <<<"$1"; echo "$a.$b.$c.$p.$s"; }
read -ra bt <<<"$base"
read -ra ht <<<"$head"
failed=0
order=unchanged
[ -n "$base" ] || order=skipped
for i in 0 1 2 3 4; do
  [ -n "$base" ] || break
  if [ "${ht[$i]}" -gt "${bt[$i]}" ]; then
    order=raised
    break
  elif [ "${ht[$i]}" -lt "${bt[$i]}" ]; then
    echo "version went backwards: head $(fmt "$head") is below base $(fmt "$base")" >&2
    failed=1
    break
  fi
done

release="${ht[0]}.${ht[1]}.${ht[2]}.${ht[3]}"
if [ "${ht[5]}" != "$release" ]; then
  echo "VERSION_STRING \"${ht[5]}\" at head does not match VERSION and PATCH_NUMBER $release" >&2
  failed=1
fi

if [[ $branch =~ ^v([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})$ ]]; then
  named="$((10#${BASH_REMATCH[1]})).$((10#${BASH_REMATCH[2]})).$((10#${BASH_REMATCH[3]})).$((10#${BASH_REMATCH[4]}))"
  if [ "$release" != "$named" ]; then
    echo "version $release at head does not match release branch $branch" >&2
    failed=1
  else
    echo "release branch $branch ok"
  fi
elif [ -n "$branch" ]; then
  echo "branch $branch is not a release branch vA.B.C.P: branch rule skipped"
fi

[ "$failed" -eq 0 ] || exit 1
case $order in
  raised) echo "version ok: $(fmt "$base") -> $(fmt "$head")" ;;
  skipped) echo "version ok: head $(fmt "$head")" ;;
  *) echo "version ok: unchanged $(fmt "$head")" ;;
esac

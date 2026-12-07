#!/usr/bin/env bash
# Fixture tests for scripts/check-version-monotonic.sh, run in a
# throwaway repository. Usage: scripts/tests/check-version-monotonic.test.sh
set -uo pipefail
script=$(cd "$(dirname "$0")/.." && pwd)/check-version-monotonic.sh
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp" && git init -q . &&
  git config user.email t@example.invalid && git config user.name t
mkdir -p crates/quil-config/src
fails=0

# commit PATCH SUBPATCH|none [VERSION_LINE] [VERSION_STRING] -> prints sha
# VERSION_STRING defaults to 2.1.0.PATCH; "none" leaves it out.
commit() {
  local patch=$1 sub=$2 ver=${3:-'pub const VERSION: [u8; 3] = [0x02, 0x01, 0x00];'}
  local str=${4:-}
  if [ -z "$str" ]; then
    if [[ $patch =~ ^0[xX][0-9a-fA-F]+$ ]]; then str=2.1.0.$((patch)); else str=2.1.0.x; fi
  fi
  {
    echo "$ver"
    echo "pub const PATCH_NUMBER: u8 = $patch;"
    [ "$str" = none ] || echo "pub const VERSION_STRING: &str = \"$str\";"
  } >crates/quil-config/src/version.rs
  if [ "$sub" = none ]; then rm -f subpatch; else echo "$sub" >subpatch; fi
  git add -A && git commit -q --allow-empty -m c && git rev-parse HEAD
}

expect() { # name want_status base head [branch [output_substring]]
  if [ $# -ge 5 ]; then
    "$script" --branch "$5" "$3" "$4" >out 2>&1
  else
    "$script" "$3" "$4" >out 2>&1
  fi
  local got=$?
  if [ "$got" -ne "$2" ]; then
    echo "FAIL $1: want $2 got $got: $(cat out)"; fails=$((fails + 1))
  elif [ -n "${6:-}" ] && ! grep -qF -- "$6" out; then
    echo "FAIL $1: output lacks \"$6\": $(cat out)"; fails=$((fails + 1))
  else
    echo "ok   $1"
  fi
}

b25_122=$(commit 0x19 122)
b25_0=$(commit 0x19 0)
b25_123=$(commit 0x19 123)
b26_0=$(commit 0x1a 0)
b26_nosub=$(commit 0x1a none)
b25_nosub=$(commit 0x19 none)
bad=$(commit 0x19 5 'pub const VERSION: [u8; 3] = [0x02, 0x01];')
badnum=$(commit 0xzz 5)
b26_5=$(commit 0x1a 5)
bnewline=$(commit 0x01 0 'pub const VERSION: [u8; 3] = [0x02, 0x02, 0x00];' 2.2.0.1)
# The release branch tip after the 26 bump: patch and string still 25.
tip26=$(commit 0x19 0)
fixed26=$(commit 0x1A 0)
strbad=$(commit 0x1a 0 '' 2.1.0.25)
strnone=$(commit 0x1a 0 '' none)
# A commit without version.rs, as on the old main branch.
nover=$(rm -f crates/quil-config/src/version.rs subpatch &&
  git add -A && git commit -q --allow-empty -m c && git rev-parse HEAD)

expect "26 bump (122 -> 0, patch unchanged) fails" 1 "$b25_122" "$b25_0"
expect "new line (patch 25 -> 26, subpatch 0) passes" 0 "$b25_122" "$b26_0"
expect "subpatch +1 passes" 0 "$b25_122" "$b25_123"
expect "equal tuple passes" 0 "$b25_122" "$b25_122"
expect "missing subpatch on head after 122 fails" 1 "$b25_122" "$b25_nosub"
expect "missing subpatch on base reads empty" 0 "$b25_nosub" "$b25_0"
expect "missing on both passes" 0 "$b26_nosub" "$b26_nosub"
expect "patch down fails" 1 "$b26_5" "$b25_123"
expect "malformed version.rs on head errors" 2 "$b25_122" "$bad"
expect "malformed version.rs on base errors" 2 "$bad" "$b25_122"
expect "malformed patch number errors" 2 "$b25_122" "$badnum"
expect "unknown revision errors" 2 "$b25_122" 0000000000000000000000000000000000000000
expect "minor raised passes despite lower patch" 0 "$b26_5" "$bnewline"

# VERSION_STRING must spell VERSION.PATCH_NUMBER, on every branch.
expect "VERSION_STRING behind PATCH_NUMBER fails" 1 "$b25_122" "$strbad" \
  develop 'VERSION_STRING "2.1.0.25" at head does not match VERSION and PATCH_NUMBER 2.1.0.26'
expect "VERSION_STRING mismatch fails without a branch" 1 "$b25_122" "$strbad"
expect "missing VERSION_STRING errors" 2 "$b25_122" "$strnone"

# A base without version.rs skips only the order check.
expect "base without version.rs passes" 0 "$nover" "$b26_0" "" \
  "has no crates/quil-config/src/version.rs: order check skipped"
expect "base without version.rs still checks VERSION_STRING" 1 "$nover" "$strbad"
expect "base without version.rs still checks the release branch" 1 "$nover" "$tip26" \
  v2.1.0.26 'does not match release branch v2.1.0.26'
expect "head without version.rs errors" 2 "$b26_0" "$nover"

# On a release branch vA.B.C.P the head must be release A.B.C.P.
expect "planted patch below the release branch fails" 1 "$b26_0" "$b25_123" \
  v2.1.0.26 'version 2.1.0.25 at head does not match release branch v2.1.0.26'
expect "planted patch above the release branch fails" 1 "$b25_122" "$b26_0" \
  v2.1.0.25 'version 2.1.0.26 at head does not match release branch v2.1.0.25'
expect "release branch tip after the 26 bump fails" 1 "$b25_122" "$tip26" \
  v2.1.0.26 'version 2.1.0.25 at head does not match release branch v2.1.0.26'
expect "fixed release branch head passes" 0 "$tip26" "$fixed26" \
  v2.1.0.26 'release branch v2.1.0.26 ok'
expect "release branch name with leading zeros matches" 0 "$tip26" "$fixed26" \
  v2.1.0.026 'release branch v2.1.0.026 ok'
expect "develop skips the branch rule" 0 "$b25_122" "$b25_123" \
  develop 'branch develop is not a release branch vA.B.C.P: branch rule skipped'
expect "milestone branch skips the branch rule" 0 "$b25_122" "$b25_123" \
  v2.1.0.26-m1 'branch rule skipped'
"$script" --branch >out 2>&1
got=$?
if [ "$got" -ne 2 ]; then
  echo "FAIL missing --branch value errors: want 2 got $got"; fails=$((fails + 1))
else
  echo "ok   missing --branch value errors"
fi

if [ "$fails" -ne 0 ]; then echo "$fails failed"; exit 1; fi
echo "all passed"

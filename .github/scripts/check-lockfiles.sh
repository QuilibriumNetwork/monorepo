#!/bin/bash
# Every Cargo.lock that cargo reads outside the workspace root must
# satisfy its manifest: a stale lock (a dependency added to a path crate
# after the lock was written) fails here, not in a later --locked build.
# A member's own lock is skipped: cargo resolves the root Cargo.lock for
# it, so checking it would report a stale root lock under its name.
# Resolves only; nothing is compiled. Run from the repository root.
set -u
rc=0
found=0
n=0
skipped=0
while IFS= read -r lock; do
  dir=$(dirname "$lock")
  found=$((found + 1))
  if ! meta=$(cargo metadata --format-version 1 --no-deps --color never \
      --manifest-path "$dir/Cargo.toml" 2>&1); then
    echo "::error file=$dir/Cargo.toml::no metadata for $lock: $(grep -m1 error <<<"$meta")"
    rc=1
    continue
  fi
  root=$(sed -n 's/.*"workspace_root":"\([^"]*\)".*/\1/p' <<<"$meta")
  if [ -z "$root" ]; then
    echo "::error file=$dir/Cargo.toml::no workspace_root for $lock"
    rc=1
    continue
  fi
  if [ "$root" != "$(cd "$dir" && pwd -P)" ]; then
    skipped=$((skipped + 1))
    continue
  fi
  n=$((n + 1))
  if ! err=$(cargo metadata --format-version 1 --locked --color never \
      --manifest-path "$dir/Cargo.toml" 2>&1 >/dev/null); then
    echo "::error file=$dir/Cargo.toml::stale $lock: $(grep -m1 error <<<"$err")"
    rc=1
  fi
done < <(find crates -name Cargo.lock -not -path '*/target/*' | sort)
# A listing that found nothing, or left nothing after the skip, checked
# nothing: fail rather than pass.
if [ "$found" -eq 0 ]; then
  echo "::error::no Cargo.lock found under crates/"
  rc=1
elif [ "$n" -eq 0 ]; then
  echo "::error::every Cargo.lock under crates/ belongs to a workspace member"
  rc=1
fi
echo "checked $n nested lockfiles, skipped $skipped workspace members"
exit $rc

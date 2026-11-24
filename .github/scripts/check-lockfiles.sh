#!/bin/bash
# Every Cargo.lock outside the workspace root must satisfy its
# manifest: a stale lock (a dependency added to a path crate after the
# lock was written) fails here, not in a later --locked build.
# Resolves only; nothing is compiled. Run from the repository root.
set -u
rc=0
n=0
while IFS= read -r lock; do
  dir=$(dirname "$lock")
  n=$((n + 1))
  if ! err=$(cargo metadata --format-version 1 --locked \
      --manifest-path "$dir/Cargo.toml" 2>&1 >/dev/null); then
    echo "::error file=$dir/Cargo.toml::stale $lock: $(grep -m1 error <<<"$err")"
    rc=1
  fi
done < <(find crates -name Cargo.lock -not -path '*/target/*' | sort)
# A listing that found nothing checked nothing: fail rather than pass.
if [ "$n" -eq 0 ]; then
  echo "::error::no Cargo.lock found under crates/"
  rc=1
fi
echo "checked $n nested lockfiles"
exit $rc

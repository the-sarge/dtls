#!/usr/bin/env bash
set -euo pipefail

fuzztime="${FUZZTIME:-5s}"
count=0

packages="$(GOTOOLCHAIN=local go list ./...)"
while IFS= read -r pkg; do
  [[ -n "$pkg" ]] || continue
  list_output="$(GOTOOLCHAIN=local go test "$pkg" -list '^Fuzz')"
  while IFS= read -r target; do
    [[ "$target" == Fuzz* ]] || continue
    count=$((count + 1))
    printf '=== Fuzzing %s %s (%s) ===\n' "$pkg" "$target" "$fuzztime"
    GOTOOLCHAIN=local go test "$pkg" -run '^$' -fuzz "^${target}$" -fuzztime "$fuzztime"
  done <<< "$list_output"
done <<< "$packages"

if [[ "$count" -eq 0 ]]; then
  printf 'error: no fuzz targets discovered\n' >&2
  exit 1
fi

printf 'fuzz lane: %d target(s) passed (%s each)\n' "$count" "$fuzztime"

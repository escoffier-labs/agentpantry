#!/bin/bash
# Runs every fuzz target in the module for 30 seconds each. A crashing input is
# written by Go to testdata/fuzz/<Target>/ in the target's package directory.
set -euo pipefail
cd "$(dirname "$0")/.."

# Collect first so a failed or empty search stops the run instead of passing
# with nothing fuzzed.
targets="$(grep -rn '^func Fuzz' --include='*_test.go' .)"
if [ -z "$targets" ]; then
  echo "no fuzz targets found" >&2
  exit 1
fi

count=0
while IFS=: read -r file _ declaration; do
  target=${declaration#func }
  target=${target%%(*}
  package="$(dirname "$file")"
  printf 'Fuzzing %s %s for 30s\n' "$package" "$target"
  go test "$package" -run '^$' -fuzz "^${target}$" -fuzztime 30s
  count=$((count + 1))
done <<< "$targets"
printf 'Fuzzed %d target(s)\n' "$count"

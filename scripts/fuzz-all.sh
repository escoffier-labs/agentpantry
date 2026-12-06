#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."

while IFS=: read -r file _ declaration; do
  target=${declaration#func }
  target=${target%%(*}
  package="$(dirname "$file")"
  printf 'Fuzzing %s %s for 30s\n' "$package" "$target"
  go test "$package" -run '^$' -fuzz "^${target}$" -fuzztime 30s
done < <(grep -rn '^func Fuzz' --include='*_test.go' .)

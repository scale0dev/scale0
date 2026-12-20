#!/usr/bin/env bash
# Every Rust source file must start with an SPDX header equal to its crate's `license`.
set -uo pipefail
cd "$(dirname "$0")/.."
status=0
for manifest in crates/*/Cargo.toml; do
  dir=$(dirname "$manifest")
  lic=$(grep -E '^license *= *"' "$manifest" | head -1 | sed -E 's/^license *= *"([^"]+)".*/\1/')
  if [ -z "$lic" ]; then echo "license-headers: $manifest has no license field" >&2; status=1; continue; fi
  while IFS= read -r f; do
    first=$(head -1 "$f" | tr -d '\r')
    if [ "$first" != "// SPDX-License-Identifier: $lic" ]; then
      echo "license-headers: $f must start with '// SPDX-License-Identifier: $lic'" >&2; status=1
    fi
  done < <(find "$dir" -name '*.rs' -not -path '*/target/*')
done
[ "$status" -eq 0 ] && echo "license-headers: ok"
exit "$status"

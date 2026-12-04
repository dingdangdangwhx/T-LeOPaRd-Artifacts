#!/usr/bin/env bash
set -eu
cd "$(dirname "$0")"
if [ "$#" -eq 0 ]; then set -- qp200 qf200 partial200 plain1024; fi
for p in "$@"; do
  file="../third_party/nizk2/profile_${p}.h"
  sage aggregate.sage "$p" --sampler > "$file.tmp"
  mv "$file.tmp" "$file"
  file="../third_party/nizk2/aggregate_${p}.h"
  sage aggregate.sage "$p" > "$file.tmp"
  mv "$file.tmp" "$file"
done

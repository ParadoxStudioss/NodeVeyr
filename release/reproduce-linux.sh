#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "Usage: $0 <first clean source export> <second clean source export>" >&2
  exit 2
fi
first=$(cd "$1" && pwd -P)
second=$(cd "$2" && pwd -P)
if [ "$first" = "$second" ]; then
  echo "Use distinct clean source exports" >&2
  exit 2
fi
payloads=$(mktemp -d)
trap 'rm -rf -- "$payloads"' EXIT
build_export() {
  local source=$1
  local output=$2
  docker buildx build --no-cache --platform linux/amd64 --file "$source/images/runtime/Dockerfile" \
    --target payload --output "type=local,dest=$output" "$source"
  (cd "$output/tree" && sha256sum --check ../SHA256SUMS)
}
build_export "$first" "$payloads/a"
build_export "$second" "$payloads/b"
diff -u "$payloads/a/SHA256SUMS" "$payloads/b/SHA256SUMS"
cmp "$payloads/a/nodeveyr-linux-amd64.tar" "$payloads/b/nodeveyr-linux-amd64.tar"
sha256sum "$payloads/a/nodeveyr-linux-amd64.tar"

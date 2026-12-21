#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ] && [ "$#" -ne 4 ]; then
  echo "Usage: $0 <first clean source export> <second clean source export> [<first builder> <second builder>]" >&2
  exit 2
fi
first=$(cd "$1" && pwd -P)
second=$(cd "$2" && pwd -P)
if [ "$first" = "$second" ]; then
  echo "Use distinct clean source exports" >&2
  exit 2
fi
builder_a=${3:-}
builder_b=${4:-}
if [ "$#" -eq 4 ] && { [ -z "$builder_a" ] || [ -z "$builder_b" ] || [ "$builder_a" = "$builder_b" ]; }; then
  echo "Independent builder names must be distinct and nonempty" >&2
  exit 2
fi
payloads=$(mktemp -d)
trap 'rm -rf -- "$payloads"' EXIT
audit=$(cd "$(dirname "$0")" && pwd -P)/candidate-audit.mjs
node "$audit" snapshot "$first" "$payloads/source-a.json" >/dev/null
node "$audit" snapshot "$second" "$payloads/source-b.json" >/dev/null
if ! cmp -s "$payloads/source-a.json" "$payloads/source-b.json"; then
  echo "Source exports differ; refusing reproducibility comparison" >&2
  exit 2
fi
if [ -z "$builder_a" ]; then
  echo "Local reproducibility only: independent builders not specified" >&2
fi
build_export() {
  local source=$1
  local output=$2
  local builder=$3
  local -a options=()
  if [ -n "$builder" ]; then options=(--builder "$builder"); fi
  docker buildx build "${options[@]}" --no-cache --platform linux/amd64 --file "$source/images/runtime/Dockerfile" \
    --target payload --output "type=local,dest=$output" "$source"
  (cd "$output/tree" && sha256sum --check ../SHA256SUMS)
}
build_export "$first" "$payloads/a" "$builder_a"
build_export "$second" "$payloads/b" "$builder_b"
diff -u "$payloads/a/SHA256SUMS" "$payloads/b/SHA256SUMS"
cmp "$payloads/a/nodeveyr-linux-amd64.tar" "$payloads/b/nodeveyr-linux-amd64.tar"
sha256sum "$payloads/a/nodeveyr-linux-amd64.tar"

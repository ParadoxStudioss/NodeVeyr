#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
docker buildx build --platform linux/amd64 --file images/runtime/Dockerfile \
  --target payload --output "type=local,dest=$root/out/stage-01" .
docker buildx build --platform linux/amd64 --file images/runtime/Dockerfile \
  --target runtime --load --tag nodeveyr:stage-01 .
(
  cd out/stage-01/tree
  sha256sum --check ../SHA256SUMS
)
sha256sum out/stage-01/nodeveyr-linux-amd64.tar

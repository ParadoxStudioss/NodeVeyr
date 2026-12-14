#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

runner=$(uname -sm)
if [ "$runner" != "Linux aarch64" ] || [ "$(GOTOOLCHAIN=local go env GOHOSTARCH)" != arm64 ]; then
  echo 'Run the wrong-architecture doctor check on a native Linux arm64 runner.' >&2
  exit 2
fi

toolchain=$(GOTOOLCHAIN=local go env GOVERSION)
if [ "$toolchain" != go1.26.12 ]; then
  echo "Expected go1.26.12, got $toolchain." >&2
  exit 2
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 GOTOOLCHAIN=local go build \
  -mod=readonly -trimpath -buildvcs=false -ldflags=-buildid= -o "$work/nodeveyr" ./cmd/nodeveyr

status=0
"$work/nodeveyr" doctor >"$work/doctor.stdout" 2>"$work/doctor.stderr" || status=$?
printf 'Runner: %s\nGo: %s\nDoctor exit: %s\n' "$runner" "$toolchain" "$status"
(cd "$work" && sha256sum nodeveyr)
cat "$work/doctor.stderr"

if [ "$status" -ne 1 ] || [ -s "$work/doctor.stdout" ] ||
  ! grep -Fq '"code":"WRONG_ARCHITECTURE"' "$work/doctor.stderr" ||
  ! grep -Fq '"ready":false' "$work/doctor.stderr"; then
  echo 'Expected the doctor to exit 1 and report WRONG_ARCHITECTURE on stderr.' >&2
  exit 1
fi

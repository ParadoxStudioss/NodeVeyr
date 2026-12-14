#!/usr/bin/env bash
set -euo pipefail

image=nodeveyr:stage-01
port=${NODEVEYR_TEST_PORT:-0}
work=$(mktemp -d)
volume="nodeveyr-stage01-${work##*/}"
container=''
docker volume create "$volume" >/dev/null
cleanup() {
  if [ -n "$container" ]; then
    docker rm -f "$container" >/dev/null 2>&1 || true
  fi
  docker volume rm "$volume" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT
args=(--read-only --cap-drop ALL --security-opt no-new-privileges)
doctor() {
  docker run --rm "${args[@]}" --network none -v "$volume:/var/lib/nodeveyr:$1" "$image" doctor "${@:2}"
}
expect_code() {
  local code=$1
  shift
  if "$@" >"$work/output" 2>&1; then
    echo "Expected failure $code" >&2
    exit 1
  fi
  grep -F "\"code\":\"$code\"" "$work/output" >/dev/null
}
first=$(doctor rw)
second=$(doctor rw)
test "$first" = "$second"
printf '%s' "$first" | node -e '
  const d = JSON.parse(require("fs").readFileSync(0, "utf8"))
  if (!d.ready || !/^[0-9a-f]{8}-[0-9a-f-]{27}$/.test(d.instanceId)) process.exit(1)
'
expect_code DATA_READ_ONLY doctor ro
expect_code DATA_SPACE_LOW doctor rw --min-free-bytes 18446744073709551615
expect_code ROOT_USER docker run --rm "${args[@]}" --network none --user 0:0 "$image" doctor

base=''
wait_listener() {
  local logs line
  for _ in {1..40}; do
    logs=$(docker logs "$container" 2>&1) || break
    while IFS= read -r line; do
      if [[ $line =~ ^NodeVeyr\ listening\ on\ (127\.0\.0\.1:[1-9][0-9]{0,4})$ ]]; then
        base="http://${BASH_REMATCH[1]}"
        return 0
      fi
    done <<< "$logs"
    [ "$(docker inspect --type container --format '{{.State.Running}}' "$container")" = true ] || break
    sleep .25
  done
  echo "The test container did not report a loopback listener." >&2
  docker logs "$container" >&2 || true
  return 1
}
wait_health() {
  local expected=$1
  local code=''
  for _ in {1..40}; do
    code=$(curl --silent --max-time 2 --output "$work/response" --write-out '%{http_code}' "$base/health/ready") || code=''
    if [ "$code" = "$expected" ] &&
      [ "$(docker inspect --type container --format '{{.State.Running}}' "$container")" = true ]; then
      return 0
    fi
    sleep .25
  done
  docker logs "$container" >&2 || true
  return 1
}
start_runtime() {
  base=''
  container=$(docker run "${args[@]}" --detach --network host \
    -v "$volume:/var/lib/nodeveyr" "$image" serve --listen "127.0.0.1:$port")
  wait_listener
  wait_health 200
}
stop_runtime() {
  local exit_code
  docker stop --time 10 "$container" >/dev/null
  exit_code=$(docker wait "$container")
  if [ "$exit_code" != 0 ]; then
    echo "Expected clean runtime shutdown, got container exit code $exit_code" >&2
    docker logs "$container" >&2 || true
    return 1
  fi
  docker rm "$container" >/dev/null
  container=''
}

start_runtime
expect_code INSTANCE_LOCKED doctor rw
NODEVEYR_BROWSER_URL="$base" NODEVEYR_BROWSER_EXPECT=online node tests/shell-browser.mjs --live
stop_runtime
start_runtime

# Stop the disposable runtime's own Panel and leave its Core listening.
docker exec "$container" node -e '
  const fs = require("node:fs")
  const panel = fs.readdirSync("/proc").find(pid => {
    if (!/^[0-9]+$/.test(pid) || Number(pid) === process.pid) return false
    try { return fs.readFileSync("/proc/" + pid + "/cmdline", "utf8").split("\0").includes("/opt/nodeveyr/panel.cjs") } catch { return false }
  })
  if (!panel) process.exit(1)
  process.kill(Number(panel), "SIGTERM")
'
wait_health 503
curl --fail --silent "$base/health/live" >/dev/null
NODEVEYR_BROWSER_URL="$base" NODEVEYR_BROWSER_EXPECT=offline node tests/shell-browser.mjs --live
stop_runtime
third=$(doctor rw)
test "$first" = "$third"
echo 'Verified non-root package, read-only filesystem, recreated identity, child IPC and shutdown.'
echo 'Run bash tests/stage-01-wrong-architecture.sh on an approved Linux arm64 runner for wrong-architecture evidence.'

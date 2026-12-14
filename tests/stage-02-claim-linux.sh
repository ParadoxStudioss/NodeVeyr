#!/usr/bin/env bash
set -euo pipefail
umask 077

if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
  echo 'Run on the approved disposable Linux amd64 Docker host.' >&2
  exit 1
fi

image=${NODEVEYR_STAGE02_IMAGE:-nodeveyr:stage-02-claim}
work=$(mktemp -d)
volume="nodeveyr-stage02-${work##*/}"
container=''
cleanup() {
  if [[ -n $container ]]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi
  docker volume rm "$volume" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT
docker volume create "$volume" >/dev/null
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=NodeVeyr isolated test' \
  -addext 'subjectAltName=IP:127.0.0.1' -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null
mkdir "$work/tls"
cp "$work/cert.pem" "$work/key.pem" "$work/tls/"
# This short-lived synthetic key is mounted within the isolated test container.
chmod 755 "$work/tls"
chmod 644 "$work/tls/"*.pem

status() {
  local expected=$1
  shift
  local observed
  observed=$(curl --silent --show-error --max-time 4 --cacert "$work/cert.pem" \
    -o "$work/response" -w '%{http_code}' "$@")
  if [[ $observed != "$expected" ]]; then
    printf 'Expected HTTP %s, got %s\n' "$expected" "$observed" >&2
    return 1
  fi
}

start() {
  container=$(docker run --detach --read-only --cap-drop ALL --security-opt no-new-privileges \
    --network host -v "$volume:/var/lib/nodeveyr" -v "$work/tls:/fixture-tls:ro" "$image" \
    serve --listen 127.0.0.1:0 --tls-cert /fixture-tls/cert.pem --tls-key /fixture-tls/key.pem)
  local logs
  for _ in {1..40}; do
    logs=$(docker logs "$container" 2>&1)
    if [[ $logs =~ NodeVeyr\ listening\ on\ (https://127\.0\.0\.1:[0-9]+) ]]; then
      base=${BASH_REMATCH[1]}
      if status 200 "$base/health/ready" 2>/dev/null; then return; fi
    fi
    sleep .25
  done
  echo 'The disposable TLS listener did not become ready.' >&2
  return 1
}

stop() {
  docker stop --time 10 "$container" >/dev/null
  test "$(docker wait "$container")" = 0
  docker rm "$container" >/dev/null
  container=''
}

issue() {
  docker exec "$container" /opt/nodeveyr/nodeveyr setup-claim > "$1"
}

submit() {
  local expected=$1 claim=$2
  shift 2
  node -e '
    const { token } = JSON.parse(require("node:fs").readFileSync(0, "utf8"))
    process.stdout.write(JSON.stringify({
      token, username: "fixture.owner", timezone: "Europe/Budapest",
      password: "Disposable fixture passphrase 17"
    }))
  ' < "$claim" | status "$expected" -H 'Content-Type: application/json' --data-binary @- "$@" "$base/api/setup/claim"
}

start
if curl --silent --max-time 4 "$base/health/ready" >/dev/null; then
  echo 'Expected the default trust store to reject the fixture certificate.' >&2
  exit 1
fi
status 200 "$base/api/setup"
test "$(cat "$work/response")" = '{"phase":"owner_claim"}'
if docker exec --user 65534:65534 "$container" /opt/nodeveyr/nodeveyr setup-claim > "$work/denied" 2>/dev/null; then
  echo 'A different UID unexpectedly issued a claim.' >&2
  exit 1
fi
test ! -s "$work/denied"
issue "$work/old"
issue "$work/current"
submit 403 "$work/old" -H "Origin: $base"
submit 403 "$work/current" -H 'Origin: https://untrusted.invalid'
submit 403 "$work/current"
submit 403 "$work/current" -H "Origin: $base" -H "Origin: $base"
status 415 -H "Origin: $base" --data-binary '{}' "$base/api/setup/claim"
status 400 -H "Origin: $base" -H 'Content-Type: application/json' --data-binary '{"token":42}' "$base/api/setup/claim"

stop
start
if [[ -n ${NODEVEYR_STAGE02_BROWSER_NODE:-} ]]; then
  pin=$(openssl x509 -in "$work/cert.pem" -pubkey -noout | openssl pkey -pubin -outform DER |
    openssl dgst -sha256 -binary | openssl base64 -A)
  "$NODEVEYR_STAGE02_BROWSER_NODE" tests/stage-02-claim-browser.mjs "$base" "$pin" \
    "${NODEVEYR_BROWSER_EXECUTABLE:-}" < "$work/current"
else
  submit 201 "$work/current" -H "Origin: $base"
  test "$(cat "$work/response")" = '{"phase":"mfa_enrollment"}'
fi
submit 403 "$work/current" -H "Origin: $base"
if issue "$work/claimed" 2>/dev/null; then
  echo 'Setup issuance unexpectedly succeeded after owner creation.' >&2
  exit 1
fi
test ! -s "$work/claimed"
stop
start
status 200 "$base/api/setup"
test "$(cat "$work/response")" = '{"phase":"mfa_enrollment"}'
stop
echo 'Passed trusted loopback TLS, workload-UID issuance, reissue, origin checks, replay rejection and persistence across two container recreations.'

container=$(docker run --detach --read-only --cap-drop ALL --security-opt no-new-privileges \
  --network host -v "$volume:/var/lib/nodeveyr" "$image" serve --listen 127.0.0.1:0)
base=''
for _ in {1..40}; do
  logs=$(docker logs "$container" 2>&1)
  if [[ $logs =~ NodeVeyr\ listening\ on\ (127\.0\.0\.1:[0-9]+) ]]; then
    address=http://${BASH_REMATCH[1]}
    if status 200 "$address/health/ready" 2>/dev/null; then base=$address; break; fi
  fi
  sleep .25
done
test -n "$base"
status 404 "$base/api/setup"
if issue "$work/plain-http" 2>/dev/null; then
  echo 'The plaintext listener unexpectedly enabled local setup issuance.' >&2
  exit 1
fi
stop
echo 'Passed legacy loopback HTTP readiness with setup disabled.'

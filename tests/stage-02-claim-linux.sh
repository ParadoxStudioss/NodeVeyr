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
openssl rand -out "$work/tls/app.key" 32
chmod 600 "$work/tls/app.key"
docker run --rm --network none --user 0:0 -v "$work/tls:/fixture-tls" --entrypoint chown "$image" 1000:1000 /fixture-tls/app.key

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
    serve --listen 127.0.0.1:0 --tls-cert /fixture-tls/cert.pem --tls-key /fixture-tls/key.pem --app-key-file /fixture-tls/app.key)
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
  submit 201 "$work/current" -H "Origin: $base" --cookie-jar "$work/session"
  test "$(cat "$work/response")" = '{"phase":"mfa_enrollment"}'
  status 200 --cookie "$work/session" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"mfa_enrollment","canResume":true}'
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
expected_phase=mfa_enrollment
if [[ -n ${NODEVEYR_STAGE02_BROWSER_NODE:-} ]]; then expected_phase=game_deferred; fi
test "$(cat "$work/response")" = "{\"phase\":\"$expected_phase\"}"
status 200 -H "X-NodeVeyr-Setup-Session: $(printf '%064d' 0)" "$base/api/setup"
test "$(cat "$work/response")" = "{\"phase\":\"$expected_phase\"}"
if [[ -f $work/session ]]; then
  status 200 --cookie "$work/session" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"mfa_enrollment","canResume":true}'
  status 403 -H 'Origin: https://untrusted.invalid' -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/resume"
  status 403 -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"username":"fixture.owner","password":"Wrong fixture passphrase"}' "$base/api/setup/resume"
  status 403 -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/mfa/begin"
  status 200 --cookie "$work/session" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/mfa/begin"
  mv "$work/response" "$work/enrollment"
  stop
  start
  status 200 --cookie "$work/session" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/mfa/begin"
  cmp -s "$work/enrollment" "$work/response"
  node --input-type=module -e '
    import { readFileSync } from "node:fs"
    import { TOTP } from "otpauth"
    const {secret} = JSON.parse(readFileSync(0, "utf8"))
    const totp = new TOTP({secret})
    const timestamp = Date.now()
    process.stdout.write(JSON.stringify({
      code: totp.generate({timestamp: timestamp - 30_000}),
      current: totp.generate({timestamp}), next: totp.generate({timestamp: timestamp + 30_000}),
    }))
  ' < "$work/enrollment" > "$work/confirmation.json"
  node -e 'const {code} = require(process.argv[1] + "/confirmation.json"); process.stdout.write(JSON.stringify({code}))' "$work" > "$work/code"
  status 201 --cookie "$work/session" --cookie-jar "$work/verified" -H "Origin: $base" \
    -H 'Content-Type: application/json' --data-binary @"$work/code" "$base/api/setup/mfa/confirm"
  test "$(cat "$work/response")" = '{"phase":"secret_staging"}'
  status 403 --cookie "$work/session" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary @"$work/code" "$base/api/setup/mfa/confirm"
  status 403 --cookie "$work/session" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"license":"fixture-cli_license-2026"}' "$base/api/setup/license"
  status 200 --cookie "$work/verified" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"secret_staging","canResume":true,"licenseConfigured":false}'
  node -e 'const {current: code} = require(process.argv[1] + "/confirmation.json"); process.stdout.write(JSON.stringify({code}))' "$work" > "$work/issue-recovery"
  status 403 --cookie "$work/session" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary @"$work/issue-recovery" "$base/api/setup/recovery-codes"
  status 403 --cookie "$work/verified" -H 'Origin: https://untrusted.invalid' -H 'Content-Type: application/json' \
    --data-binary @"$work/issue-recovery" "$base/api/setup/recovery-codes"
  sleep 1
  status 201 --cookie "$work/verified" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary @"$work/issue-recovery" "$base/api/setup/recovery-codes"
  node -e '
    const {codes} = JSON.parse(require("node:fs").readFileSync(0, "utf8"))
    if (codes.length !== 8 || new Set(codes).size !== 8) process.exit(1)
    process.stdout.write(JSON.stringify({
      username: "fixture.owner", password: "Disposable fixture passphrase 17", recoveryCode: codes[0],
    }))
  ' < "$work/response" > "$work/recovery-resume"
  resume() {
    local step=$1 expected=$2
    shift 2
    node -e '
      const {readFileSync} = require("node:fs")
      const [path, step] = process.argv.slice(1)
      const codes = JSON.parse(readFileSync(path, "utf8"))
      process.stdout.write(JSON.stringify({
        username: "fixture.owner", password: "Disposable fixture passphrase 17", code: codes[step],
      }))
    ' "$work/confirmation.json" "$step" | status "$expected" -H "Origin: $base" \
      -H 'Content-Type: application/json' --data-binary @- "$@" "$base/api/setup/resume"
  }
  resume missing 403
  sleep 1
  resume code 403
  sleep 1
  resume next 201 --cookie-jar "$work/resumed"
  status 200 --cookie "$work/verified" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"secret_staging"}'
  status 403 --cookie "$work/resumed" -H 'Origin: https://untrusted.invalid' -H 'Content-Type: application/json' \
    --data-binary '{"license":"fixture-cli_license-2026"}' "$base/api/setup/license"
  status 400 --cookie "$work/resumed" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: stage-key-1' -H 'Idempotency-Key: stage-key-2' \
    --data-binary '{"license":"fixture-cli_license-2026"}' "$base/api/setup/license"
  status 200 --cookie "$work/resumed" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: stage-key-1' --data-binary '{"license":"fixture-cli_license-2026"}' "$base/api/setup/license"
  test "$(cat "$work/response")" = '{"phase":"allocation_readiness","licenseConfigured":true}'
  status 200 --cookie "$work/resumed" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: stage-key-1' --data-binary '{"license":"fixture-cli_license-2026"}' "$base/api/setup/license"
  status 409 --cookie "$work/resumed" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: stage-key-1' --data-binary '{"license":"fixture-overwrite"}' "$base/api/setup/license"
  test "$(cat "$work/response")" = '{"code":"operation_conflict"}'
  status 409 --cookie "$work/resumed" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"license":"fixture-overwrite"}' "$base/api/setup/license"
  stop
  start
  status 200 "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"allocation_readiness"}'
  status 200 --cookie "$work/resumed" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"allocation_readiness","canResume":true,"licenseConfigured":true}'
  status 403 --cookie "$work/resumed" -H 'Origin: https://untrusted.invalid' -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/logout"
  status 200 --cookie "$work/verified" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/logout"
  status 200 --cookie "$work/resumed" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"allocation_readiness","canResume":true,"licenseConfigured":true}'
  status 403 "$base/api/setup/events"
  status 403 --cookie "$work/resumed" -H 'Origin: https://untrusted.invalid' "$base/api/setup/events"
  curl --silent --show-error --fail --no-buffer --max-time 5 --cacert "$work/cert.pem" \
    --cookie "$work/resumed" "$base/api/setup/events" > "$work/events" &
  stream=$!
  for _ in {1..20}; do
    if test -s "$work/events"; then break; fi
    sleep .1
  done
  test -s "$work/events"
  kill -0 "$stream"
  test "$(sed -n '1p' "$work/events")" = 'event: setup'
  test "$(sed -n '2p' "$work/events")" = 'data: {"phase":"allocation_readiness","licenseConfigured":true,"canResume":true}'
  status 200 --cookie "$work/resumed" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/logout"
  test "$(cat "$work/response")" = '{"signedOut":true}'
  wait "$stream"
  test "$(wc -l < "$work/events")" -eq 3
  status 403 --cookie "$work/resumed" "$base/api/setup/events"
  echo 'Passed logout revocation of an open authenticated event stream and denied stale reconnect.'
  status 200 --cookie "$work/resumed" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"allocation_readiness"}'
  status 201 --cookie-jar "$work/recovered" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary @"$work/recovery-resume" "$base/api/setup/resume"
  sleep 1
  status 403 -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary @"$work/recovery-resume" "$base/api/setup/resume"
  status 200 --cookie "$work/recovered" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"allocation_readiness","canResume":true,"licenseConfigured":true}'
  for attempt in 1 2 3 4; do
    sleep 1
    status 403 -H "Origin: $base" -H 'Content-Type: application/json' \
      --data-binary "{\"username\":\"alternate-$attempt\",\"password\":\"Wrong fixture passphrase\"}" "$base/api/setup/resume"
  done
  sleep 1
  status 429 -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"username":"fixture.owner","password":"Wrong fixture passphrase"}' "$base/api/setup/resume"
  echo 'Passed the owner login failure budget across alternate submitted usernames.'
  status 405 --cookie "$work/recovered" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/operator/setup-recover-owner"
  if docker exec --user 65534:65534 "$container" /opt/nodeveyr/nodeveyr setup-recover-owner --confirm > "$work/denied" 2>/dev/null; then
    echo 'A different UID unexpectedly recovered the owner.' >&2
    exit 1
  fi
  test ! -s "$work/denied"
  if docker exec "$container" /opt/nodeveyr/nodeveyr setup-recover-owner > "$work/unconfirmed" 2>/dev/null; then
    echo 'Owner recovery succeeded without explicit confirmation.' >&2
    exit 1
  fi
  test ! -s "$work/unconfirmed"
  status 200 --cookie "$work/recovered" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"allocation_readiness","canResume":true,"licenseConfigured":true}'
  docker exec "$container" /opt/nodeveyr/nodeveyr setup-recover-owner --confirm > "$work/local-owner"
  status 403 --cookie "$work/recovered" "$base/api/setup/events"
  status 403 -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary @"$work/recovery-resume" "$base/api/setup/resume"
  stop
  start
  status 201 --cookie-jar "$work/reenroll" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary @"$work/local-owner" "$base/api/setup/resume"
  test "$(cat "$work/response")" = '{"phase":"mfa_enrollment"}'
  status 403 --cookie "$work/reenroll" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/defer"
  status 200 --cookie "$work/reenroll" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/mfa/begin"
  if cmp -s "$work/enrollment" "$work/response"; then
    echo 'Recovery retained the old authenticator.' >&2
    exit 1
  fi
  node --input-type=module -e '
    import { readFileSync } from "node:fs"
    import { TOTP } from "otpauth"
    const {secret} = JSON.parse(readFileSync(0, "utf8"))
    process.stdout.write(JSON.stringify({code: new TOTP({secret}).generate()}))
  ' < "$work/response" > "$work/new-code"
  status 201 --cookie "$work/reenroll" --cookie-jar "$work/restored" -H "Origin: $base" \
    -H 'Content-Type: application/json' --data-binary @"$work/new-code" "$base/api/setup/mfa/confirm"
  test "$(cat "$work/response")" = '{"phase":"allocation_readiness"}'
  status 200 --cookie "$work/restored" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"allocation_readiness","canResume":true,"licenseConfigured":true}'
  echo 'Passed private local recovery, previous credential revocation and license preservation after fresh MFA.'
  status 400 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: defer-key-1' -H 'Idempotency-Key: defer-key-2' --data-binary '{}' "$base/api/setup/defer"
  status 403 --cookie "$work/recovered" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: defer-key-1' --data-binary '{}' "$base/api/setup/defer"
  status 200 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: defer-key-1' --data-binary '{}' "$base/api/setup/defer"
  mv "$work/response" "$work/deferred"
  status 200 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: defer-key-1' --data-binary '{}' "$base/api/setup/defer"
  cmp -s "$work/deferred" "$work/response"
  echo 'Passed authenticated game deferral and same-key HTTPS replay.'
  status 403 --cookie "$work/recovered" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/audit"
  status 403 --cookie "$work/restored" -H 'Origin: https://untrusted.invalid' -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/audit"
  status 400 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"tenant":"other-node"}' "$base/api/setup/audit"
  status 200 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"after":2}' "$base/api/setup/audit"
  node --input-type=module -e '
    import assert from "node:assert/strict"
    import { readFileSync } from "node:fs"
    const page = JSON.parse(readFileSync(0, "utf8"))
    assert.equal(page.nextAfter, null)
    assert.deepEqual(page.events.map(event => [event.sequence, event.action, event.outcome]), [
      [3, "setup.defer", "ACCEPTED"], [4, "setup.defer", "CONFIRMED"],
    ])
    assert.deepEqual(Object.keys(page.events[0]),
      ["sequence", "operationId", "occurredAt", "outcome", "action", "result", "policyRevision"])
  ' < "$work/response"
  status 403 --cookie "$work/recovered" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/audit/verify"
  status 200 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/audit/verify"
  node --input-type=module -e '
    import assert from "node:assert/strict"
    import { readFileSync } from "node:fs"
    const anchor = JSON.parse(readFileSync(0, "utf8"))
    assert.equal(anchor.format, "nodeveyr:guard-head:v1")
    assert.equal(anchor.sequence, 4)
    assert.match(anchor.digest, /^[0-9a-f]{64}$/)
    assert.match(anchor.authenticator, /^[0-9a-f]{64}$/)
  ' < "$work/response"
  echo 'Passed scoped audit reads and protected head verification. Rejected stale sessions, wrong origins and caller-supplied scope.'
  mv "$work/response" "$work/audit-head"
  status 403 --cookie "$work/recovered" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/audit/export"
  status 403 --cookie "$work/restored" -H 'Origin: https://untrusted.invalid' -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/audit/export"
  status 400 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"after":2}' "$base/api/setup/audit/export"
  status 200 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/audit/export"
  node --input-type=module -e '
    import assert from "node:assert/strict"
    import { readFileSync, writeFileSync } from "node:fs"
    const [directory] = process.argv.slice(1)
    const page = JSON.parse(readFileSync(directory + "/response", "utf8"))
    const head = JSON.parse(readFileSync(directory + "/audit-head", "utf8"))
    assert.equal(page.format, "nodeveyr:guard-export:v1")
    assert.deepEqual(page.head, head)
    assert.deepEqual(page.events.map(event => event.sequence), [1, 2, 3, 4])
    assert.deepEqual(Object.keys(page.events[0]),
      ["sequence", "operationId", "occurredAt", "outcome", "action", "result", "policyRevision"])
    writeFileSync(directory + "/audit-input", JSON.stringify({ after: 2, head }))
    writeFileSync(directory + "/audit-bad-input", JSON.stringify({ head: { ...head, authenticator: "0".repeat(64) } }))
  ' "$work"
  status 200 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary "@$work/audit-input" "$base/api/setup/audit/export"
  node --input-type=module -e '
    import assert from "node:assert/strict"
    import { readFileSync } from "node:fs"
    const page = JSON.parse(readFileSync(0, "utf8"))
    assert.equal(page.after, 2)
    assert.deepEqual(page.events.map(event => event.sequence), [3, 4])
  ' < "$work/response"
  status 409 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary "@$work/audit-bad-input" "$base/api/setup/audit/export"
  echo 'Passed owner-scoped redacted audit export and checkpoint replay over trusted TLS.'
  status 403 -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"reason":"setup_support"}' "$base/api/setup/staff/invite"
  status 400 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/staff/invite"
  status 201 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: staff-invite-key' --data-binary '{"reason":"setup_support"}' "$base/api/setup/staff/invite"
  node --input-type=module -e '
    import { readFileSync } from "node:fs"
    const { invitation } = JSON.parse(readFileSync(0, "utf8"))
    process.stdout.write(JSON.stringify({ invitation }))
  ' < "$work/response" > "$work/staff-invitation"
  status 409 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    -H 'Idempotency-Key: staff-invite-key' --data-binary '{"reason":"configuration_review"}' "$base/api/setup/staff/invite"
  status 201 --cookie-jar "$work/staff" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary "@$work/staff-invitation" "$base/api/setup/staff/accept"
  status 403 -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary "@$work/staff-invitation" "$base/api/setup/staff/accept"
  status 403 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/staff/snapshot"
  status 403 --cookie "$work/staff" -H 'Origin: https://untrusted.invalid' -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/staff/snapshot"
  status 400 --cookie "$work/staff" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"node":"other"}' "$base/api/setup/staff/snapshot"
  status 200 --cookie "$work/staff" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/staff/snapshot"
  test "$(cat "$work/response")" = '{"phase":"game_deferred","licenseConfigured":true}'
  for forbidden in defer audit/export staff/revoke; do
    status 403 --cookie "$work/staff" -H "Origin: $base" -H 'Content-Type: application/json' \
      --data-binary '{}' "$base/api/setup/$forbidden"
  done
  status 403 --cookie "$work/staff" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{"reason":"setup_support"}' "$base/api/setup/staff/invite"
  status 200 --cookie "$work/restored" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/audit/verify"
  node --input-type=module -e '
    import assert from "node:assert/strict"
    import { readFileSync } from "node:fs"
    assert.equal(JSON.parse(readFileSync(0, "utf8")).sequence, 6)
  ' < "$work/response"
  NODE_EXTRA_CA_CERTS="$work/cert.pem" node --input-type=module - "$base" "$work" <<'NODE'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import WebSocket from 'ws'

const [, , base, directory] = process.argv
const url = base.replace('https://', 'wss://') + '/api/setup/staff/events'
const readCookie = name => readFileSync(directory + '/' + name, 'utf8').trim().split('\n')
  .filter(line => line.startsWith('#HttpOnly_'))
  .map(line => line.split('\t').slice(-2).join('=')).join('; ')
const staff = readCookie('staff')
const owner = readCookie('restored')
const connect = (cookie, origin = base, endpoint = url) =>
  new WebSocket(endpoint, { origin, headers: { Cookie: cookie }, handshakeTimeout: 2500 })
async function denied(cookie, origin, endpoint) {
  const ws = connect(cookie, origin, endpoint)
  const [, response] = await once(ws, 'unexpected-response', { signal: AbortSignal.timeout(3000) })
  ws.on('error', () => {})
  response.resume()
  ws.terminate()
  assert.equal(response.statusCode, 403)
}
async function snapshot(ws) {
  const [message] = await once(ws, 'message', { signal: AbortSignal.timeout(3000) })
  assert.deepEqual(JSON.parse(message), { phase: 'game_deferred', licenseConfigured: true })
}

await denied(owner)
await denied(staff, 'https://untrusted.invalid')
await denied(staff, base, url + '?node=other')
const live = connect(staff)
try {
  await snapshot(live)
  const readOnly = connect(staff)
  try {
    await snapshot(readOnly)
    const closed = once(readOnly, 'close', { signal: AbortSignal.timeout(3000) })
    readOnly.send(JSON.stringify({ action: 'setup.defer', node: 'other' }))
    assert.equal((await closed)[0], 1008)
  } finally {
    readOnly.terminate()
  }
  const current = await fetch(base + '/api/setup/audit/verify', {
    method: 'POST', headers: { Origin: base, Cookie: owner, 'Content-Type': 'application/json' },
    body: '{}', signal: AbortSignal.timeout(3000),
  })
  assert.equal(current.status, 200)
  assert.equal((await current.json()).sequence, 6)
  const closed = once(live, 'close', { signal: AbortSignal.timeout(3000) })
  const revoked = await fetch(base + '/api/setup/staff/revoke', {
    method: 'POST', headers: { Origin: base, Cookie: owner, 'Content-Type': 'application/json' },
    body: '{}', signal: AbortSignal.timeout(3000),
  })
  assert.equal(revoked.status, 200)
  await revoked.body.cancel()
  assert.equal((await closed)[0], 1008)
  await denied(staff)
} finally {
  live.terminate()
}
NODE
  status 403 --cookie "$work/staff" -H "Origin: $base" -H 'Content-Type: application/json' \
    --data-binary '{}' "$base/api/setup/staff/snapshot"
  echo 'Passed scoped staff REST and WebSocket reads, replay denial, denied writes and live revocation.'
  docker exec "$container" test -f /var/lib/nodeveyr/data/app/app.sqlite-wal
  privacy() {
    local expected=$1 data=$2
    shift 2
    status "$expected" -H "Origin: $base" -H 'Content-Type: application/json' \
      --data-binary "$data" "$@" "$base/api/setup/privacy"
  }
  privacy 403 '{"operation":"export","domain":"setup"}' --cookie "$work/staff"
  privacy 400 '{"operation":"export","domain":"setup","tenant":"other"}' --cookie "$work/restored"
  privacy 200 '{"operation":"hold","enabled":true}' --cookie "$work/restored"
  privacy 409 '{"operation":"delete","domain":"credentials"}' --cookie "$work/restored"
  privacy 200 '{"operation":"export","domain":"credentials"}' --cookie "$work/restored"
  node --input-type=module -e '
    import assert from "node:assert/strict"
    import { readFileSync } from "node:fs"
    const page = JSON.parse(readFileSync(0, "utf8"))
    assert.equal(page.legalHold, true)
    assert.equal(page.retentionDays, 30)
    assert.ok(page.activities.some(event => event.kind === "local_recovery"))
    assert.deepEqual(Object.keys(page.profile), ["username", "created_at", "timezone"])
  ' < "$work/response"
  privacy 200 '{"operation":"hold","enabled":false}' --cookie "$work/restored"
  privacy 200 '{"operation":"retention","domain":"credentials"}' --cookie "$work/restored"
  privacy 200 '{"operation":"delete","domain":"credentials"}' --cookie "$work/restored" -H 'Idempotency-Key: privacy-delete'
  privacy 200 '{"operation":"delete","domain":"credentials"}' --cookie "$work/restored" -H 'Idempotency-Key: privacy-delete'
  privacy 200 '{"operation":"export","domain":"credentials"}' --cookie "$work/restored"
  node --input-type=module -e '
    import assert from "node:assert/strict"
    import { readFileSync } from "node:fs"
    const page = JSON.parse(readFileSync(0, "utf8"))
    assert.deepEqual(page.activities, [])
    assert.equal(page.legalHold, false)
  ' < "$work/response"
  status 200 --cookie "$work/restored" "$base/api/setup"
  test "$(cat "$work/response")" = '{"phase":"game_deferred","canResume":true,"licenseConfigured":true}'
  echo 'Passed owner-scoped privacy export, legal hold, retention, deletion and local volume WAL.'
  echo 'Passed origin-protected recovery code issuance, redemption after recreation and replay denial.'
  echo 'Passed origin-bound logout and server-side revocation, with the current session protected against stale logout.'
  echo 'Passed enrollment and post-enrollment replay denial, session rotation and masked license persistence.'
  echo 'Passed protected setup session resumption after container recreation.'
fi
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

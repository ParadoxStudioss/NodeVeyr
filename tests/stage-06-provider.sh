#!/usr/bin/env bash
set -euo pipefail
umask 077
# Run only against an expressly authorized disposable Docker runner and signed
# fixture/approved release repository. Never reuse an existing volume.
: "${NODEVEYR_STAGE06_IMAGE:?built provider image with independently pinned trust root required}"
: "${NODEVEYR_STAGE06_REPO:?signed seed repository owner/repo required}"
: "${NODEVEYR_STAGE06_FX_BUILD:?approved official FXServer build required}"
: "${NODEVEYR_STAGE06_FX_SHA256:?independently approved artifact digest required}"
[[ ${NODEVEYR_STAGE06_DISPOSABLE:-} == yes ]] || { echo 'Set NODEVEYR_STAGE06_DISPOSABLE=yes only for an authorized disposable test.' >&2; exit 1; }
image=$NODEVEYR_STAGE06_IMAGE
installer_image=$(node -p 'require("./release/toolchain.json").nodeImage')
work=$(mktemp -d); volume=nodeveyr-stage06-${work##*/}; container=''
cleanup(){ if [[ -n "$container" ]]; then docker rm -f "$container" >/dev/null 2>&1 || true; fi; docker volume rm "$volume" >/dev/null 2>&1 || true; rm -rf -- "$work"; };trap cleanup EXIT
docker volume create "$volume" >/dev/null
install_egg(){ docker run --rm --interactive --network none --user 0:0 -v "$volume:/mnt/server" --entrypoint bash "$installer_image" -s < installer/install.sh; }
install_egg
mkdir "$work/tls"
openssl req -x509 -newkey rsa:2048 -noenc -days 1 -subj '/CN=panel.fixture.invalid' -addext 'subjectAltName=DNS:panel.fixture.invalid' -keyout "$work/tls/key.pem" -out "$work/tls/cert.pem" 2>/dev/null
# Disposable fixture only: model Wings' ownership handoff with the test UID.
docker run --rm --network none --user 0:0 -v "$volume:/home/container" -v "$work/tls:/fixture-tls:ro" --entrypoint bash "$image" -c 'install -d -m 0700 /home/container/nodeveyr/tls; cp /fixture-tls/*.pem /home/container/nodeveyr/tls/; chmod 0600 /home/container/nodeveyr/tls/key.pem; chown -R 1000:1000 /home/container/nodeveyr'
start(){
 local network=$1
 container=$(docker run --detach --interactive --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=128m --network "$network" -v "$volume:/home/container" \
   -e NODEVEYR_RELEASE_REPO="$NODEVEYR_STAGE06_REPO" -e NODEVEYR_PUBLIC_AUTHORITY=panel.fixture.invalid:40120 -e SERVER_PORT=30120 -e NODEVEYR_PORT=40120 -e TZ=Europe/Prague -e FXSERVER_CHANNEL="${NODEVEYR_STAGE06_FX_CHANNEL:-recommended}" -e FXSERVER_BUILD="$NODEVEYR_STAGE06_FX_BUILD" -e FXSERVER_SHA256="$NODEVEYR_STAGE06_FX_SHA256" "$image")
 for _ in {1..360}; do
   if docker logs "$container" 2>&1 | grep -Fx 'NODEVEYR_PROVIDER_READY' >/dev/null; then break; fi
   [[ $(docker inspect -f '{{.State.Running}}' "$container") == true ]] || { echo 'Provider startup failed' >&2; return 1; }; sleep 2
 done
 docker logs "$container" 2>&1 | grep -Fx 'NODEVEYR_PROVIDER_READY' >/dev/null
 docker exec "$container" node -e 'const fs=require("node:fs"),https=require("node:https"); const ca=fs.readFileSync("/home/container/nodeveyr/tls/cert.pem");function get(host,expected){return new Promise((ok,fail)=>{https.get({host:"127.0.0.1",port:40120,servername:"panel.fixture.invalid",headers:{host},path:"/health/ready",ca},r=>{r.resume();r.on("end",()=>r.statusCode===expected?ok():fail(Error("Unexpected health response")))}).on("error",fail)})}(async()=>{await get("panel.fixture.invalid:40120",200);await get("untrusted.fixture.invalid:40120",421)})().catch(()=>process.exit(1));'
 docker exec "$container" test -f /home/container/nodeveyr/state/updates/provider-seed.json
 docker exec "$container" test -f /home/container/nodeveyr/runtime/fxserver/active.json
 docker exec "$container" test -f /home/container/nodeveyr/server-data/.nodeveyr-allocation.json
}
identity(){ docker exec "$container" sha256sum /home/container/nodeveyr/state/instance-id /home/container/nodeveyr/state/provider-app.key /home/container/nodeveyr/state/updates/provider-seed.json; }
remove_stopped(){ docker rm "$container" >/dev/null; container=''; }
start bridge; identity > "$work/identity"
# Stdin command must exit normally. The trusted local operator claim is a
# private file, and no secret is printed to the provider console.
(printf 'nodeveyr-claim\nnodeveyr-stop\n' | timeout 30 docker attach --sig-proxy=false "$container" > "$work/attach.log") || true
[[ $(timeout 45 docker wait "$container") == 0 ]]
remove_stopped
install_egg
start none; identity > "$work/identity2"; cmp "$work/identity" "$work/identity2"
docker stop --time 30 "$container" >/dev/null; [[ $(timeout 45 docker wait "$container") == 0 ]];remove_stopped
start none; docker kill --signal KILL "$container" >/dev/null; [[ $(timeout 45 docker wait "$container") == 137 ]];remove_stopped
start none; identity > "$work/identity3";cmp "$work/identity" "$work/identity3";docker stop --time 30 "$container" >/dev/null;remove_stopped
printf '%s\n' 'PASS: signed seed, real FXServer install/config, TLS authority, preserved reinstall, offline repeat startup, stdin stop, SIGTERM and forced-exit persistence. No human FiveM client used. Licensed game process/actual Wings tests are separate.'

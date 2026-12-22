#!/bin/bash
set -euo pipefail
umask 077

root=/mnt/server
if [[ ! -d "$root" || -L "$root" ]] || ! mountpoint -q -- "$root"; then
    echo 'NodeVeyr installation requires the Wings server volume at /mnt/server.' >&2
    exit 1
fi

if [[ $(id -u) != 0 ]]; then
    exec /opt/nodeveyr/nodeveyr provider-preload
fi

# Wings owns the mounted directory. Drop before accessing any workload files.
read -r uid gid < <(stat -c '%u %g' -- "$root")
if [[ $uid == 0 || ! $uid =~ ^[0-9]+$ || ! $gid =~ ^[0-9]+$ ]]; then
    echo 'The server volume must be owned by the Wings workload user before installation.' >&2
    exit 1
fi
exec setpriv --reuid "$uid" --regid "$gid" --clear-groups --no-new-privs /opt/nodeveyr/nodeveyr provider-preload

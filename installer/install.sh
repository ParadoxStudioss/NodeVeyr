#!/bin/bash
# Pterodactyl runs installation in a separate container. Wings owns volume UID
# handoff; do not recursively chmod/chown, fetch untrusted scripts or erase data.
set -euo pipefail
umask 077
root=/mnt/server
if [[ ! -d "$root" || -L "$root" ]]; then echo 'NODEVEYR_INSTALL_ERROR: missing provider volume' >&2; exit 1; fi
mounted=false
while read -r mount_id parent device mount_root mount_point rest; do
  if [[ "$mount_point" == "$root" ]]; then mounted=true; break; fi
done < /proc/self/mountinfo
if [[ "$mounted" != true ]]; then echo 'NODEVEYR_INSTALL_ERROR: /mnt/server is not a mounted provider volume' >&2; exit 1; fi
state="$root/nodeveyr"
if [[ -L "$state" || ( -e "$state" && ! -d "$state" ) ]]; then echo 'NODEVEYR_INSTALL_ERROR: unsafe NodeVeyr data path' >&2; exit 1; fi
if [[ ! -e "$state" ]]; then mkdir -m 0700 -- "$state"; fi
# A preserved reinstall leaves existing state, resources and credentials intact.
# Runtime verifies the immutable image against the signed release, then installs
# the approved official FXServer artifact using the actual workload UID.
echo 'NODEVEYR_INSTALL_PREPARED: persistent volume ready; trusted seed and FXServer installation occur on first start'

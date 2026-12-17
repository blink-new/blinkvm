#!/bin/bash
# Builds a sandbox template's root filesystem from a container image: the image's files, a small init that mounts the
# basics and runs the guest agent, and the VPC's DNS resolver. Hosts fetch the result as templates/<name>.ext4.zst
# from their artifacts and install the guest agent in it at boot (host-bootstrap.sh), so agent fixes need no rebuild.
#
#   template-from-image.sh <image directory with a Dockerfile and image.json> <output .ext4.zst>
#
# The default template: template-from-image.sh sandbox/agent/internal/host/sandbox-image default.ext4.zst
#
# TEMPLATE_FREE_MIB is the free space the disk gives its sandboxes (default 20480, E2B's 20 GB). Without it, an image.json
# that names diskMiB gets a disk of exactly that size (the default image keeps version 2's 22,803 MiB). The file is sparse,
# and so is its archive's output: zstd keeps the holes (hosts unpack with --sparse), so the disk's free space costs no
# host disk until a guest writes into it.
#
# It also writes <name>.ext4.version (the image's name:version). Upload both to the artifacts: templates/<name>.ext4.zst
# and templates/<name>.ext4.version for x86, arm64/templates/... for arm64. A host without the .version file loses the
# template in any cell where another host reports a version (the controller logs template_version_behind).
# Needs Docker, e2fsprogs (mkfs.ext4 -d) and zstd, and root for the file ownership in the image. Never run it on a pool
# host: installing Docker sets the host's FORWARD policy to DROP, which cuts every VM slot off the network.
set -euo pipefail
src=${1:?image directory}
out=${2:?output .ext4.zst}
ref=$(python3 -c 'import json,sys; m=json.load(open(sys.argv[1])); print(m["name"]+":"+m["version"])' "$src/image.json")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

docker build -q -t "$ref" "$src" >/dev/null
here=$(cd "$(dirname "$0")" && pwd)
# An image.json that names diskMiB (the default image) gets a disk of exactly that size, whatever its files take, unless
# TEMPLATE_FREE_MIB asks for a free space; one with tmpOnDisk keeps /tmp on that disk instead of the init's tmpfs.
disk=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("diskMiB", ""))' "$src/image.json")
tmp_on_disk=$(python3 -c 'import json,sys; print(1 if json.load(open(sys.argv[1])).get("tmpOnDisk") is True else "")' "$src/image.json")
export ODR_ROOTFS_TMP_ON_DISK=$tmp_on_disk
if [ -n "$disk" ] && [ -z "${TEMPLATE_FREE_MIB:-}" ]; then
  ODR_ROOTFS_DISK_MIB=$disk bash "$here/../../sandbox/agent/internal/host/template-rootfs.sh" "$ref" "$work/root.ext4"
else
  ODR_ROOTFS_FREE_MIB=${TEMPLATE_FREE_MIB:-20480} bash "$here/../../sandbox/agent/internal/host/template-rootfs.sh" \
    "$ref" "$work/root.ext4"
fi
size=$(( $(stat -c %s "$work/root.ext4") >> 20 ))
held=$(( $(stat -c %b "$work/root.ext4") * $(stat -c %B "$work/root.ext4") >> 20 ))
zstd -q -T0 -19 -f "$work/root.ext4" -o "$out"
echo "$ref" > "${out%.zst}.version"
echo "template $ref: a ${size} MiB disk holding ${held} MiB (sparse), $(du -h "$out" | cut -f1) compressed, in $out"

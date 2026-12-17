#!/bin/bash
# Builds the microVM guest kernel: Firecracker's CI config for Linux 6.18 plus kernel-docker.config (Docker, VMGenID,
# vsock), everything built in. About a minute on 32 vCPUs. On an arm64 build host it builds the arm64 guest: Firecracker
# loads the uncompressed Image there (arch/arm64/boot/Image), not the ELF vmlinux, and the output keeps the same name.
#
#   build-kernel.sh [output vmlinux, default ./vmlinux]
set -euo pipefail
LINUX=${LINUX_VERSION:-6.18.67}
FC_TAG=${FIRECRACKER_VERSION:-v1.18.0}
out=$(realpath -m "${1:-vmlinux}")
here="$(cd "$(dirname "$0")" && pwd)"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
curl -fsSL "https://cdn.kernel.org/pub/linux/kernel/v${LINUX%%.*}.x/linux-${LINUX}.tar.xz" | tar -xJ
base="https://raw.githubusercontent.com/firecracker-microvm/firecracker/${FC_TAG}/resources/guest_configs"
arch=$(uname -m)
[ "$arch" = aarch64 ] && target=Image || target=vmlinux
curl -fsSL -o fc.config "$base/microvm-kernel-ci-$arch-6.18.config"
curl -fsSL -o ci.config "$base/ci.config"
cd "linux-${LINUX}"
cp ../fc.config .config
scripts/kconfig/merge_config.sh -m .config ../ci.config "$here/kernel-docker.config"
make olddefconfig
make -j"$(nproc)" "$target"
if [ "$target" = Image ]; then cp arch/arm64/boot/Image "$out"; else cp vmlinux "$out"; fi
cp .config "$out.config"
echo "kernel: $out"

#!/bin/bash
# Builds Firecracker at the pinned release with the engine's patch series applied, on a Linux build host (never on a
# laptop). Output: the firecracker binary at the given path.
#
#   build.sh [output path, default ./firecracker]
#
# TARGET defaults to the musl target, which is what Firecracker releases ship and the only target that compiles in its
# seccomp filters (resources/seccomp/<target>.json, with the engine's rules from patch 0003). TARGET=gnu builds the
# host-libc binary with an empty filter, for experiments only: it must never run a customer's job.
set -euo pipefail
FC=${FIRECRACKER_VERSION:-v1.18.0}
arch=$(uname -m)
TARGET=${TARGET:-$arch-unknown-linux-musl}
[ "$TARGET" = gnu ] && TARGET=$arch-unknown-linux-gnu
here="$(cd "$(dirname "$0")" && pwd)"
out=$(realpath -m "${1:-firecracker}")
work=${WORK:-/srv/fc-build}
if [ ! -d "$work/.git" ]; then
  git clone -q --depth 1 --branch "$FC" https://github.com/firecracker-microvm/firecracker "$work"
fi
cd "$work"
git checkout -q -- .
for p in "$here"/patches/*.patch; do
  patch -p1 -s < "$p"
done
command -v cargo >/dev/null || { curl -fsSL https://sh.rustup.rs | sh -s -- -y -q --profile minimal; }
# shellcheck disable=SC1091
. "$HOME/.cargo/env"
case "$TARGET" in
*musl*)
  command -v musl-gcc >/dev/null || { apt-get install -y -q musl-tools linux-libc-dev >/dev/null; }
  rustup target add "$TARGET" >/dev/null
  # Ubuntu's musl compiler is musl-gcc; C build scripts look for <arch>-linux-musl-gcc. Kernel headers (linux/, asm/)
  # come after musl's own, so a crate that needs only kernel constants (userfaultfd) still builds.
  t=$(tr - _ <<<"$TARGET")
  export "CC_$t=musl-gcc"
  export "CFLAGS_$t=-idirafter /usr/include -idirafter /usr/include/$arch-linux-gnu"
  ;;
esac
# Reproducible: the toolchain is the one Firecracker pins (rust-toolchain.toml), the lock file is used as is, and the
# build's own paths (source tree, cargo home) are mapped to fixed names in the Rust and C code, so the same patches give
# the same bytes on any build host with the same Ubuntu release (engine/vmm/firecracker-odr.sha256 pins them).
cargo_home=${CARGO_HOME:-$HOME/.cargo}
t=$(tr - _ <<<"$TARGET")
cflags_var="CFLAGS_$t"
export "$cflags_var=${!cflags_var:-} -ffile-prefix-map=$work=/fc -ffile-prefix-map=$cargo_home=/cargo"
cargo build -q --locked --release --bin firecracker --target "$TARGET" \
  --config "target.$TARGET.rustflags=[\"--remap-path-prefix=$work=/fc\", \"--remap-path-prefix=$cargo_home=/cargo\"]"
install -m 0755 "build/cargo_target/$TARGET/release/firecracker" "$out"
echo "built $("$out" --version | head -1) for $TARGET with $(ls "$here"/patches/*.patch | wc -l) patch(es): $out"
echo "sha256 $(sha256sum "$out" | cut -d' ' -f1)"

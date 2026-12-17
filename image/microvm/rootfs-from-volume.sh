#!/bin/bash
# Builds the microVM root filesystem from the runner image (AMI), so jobs in a microVM see exactly the tools, paths and
# environment the per-job EC2 runner has.
#
#   rootfs-from-volume.sh <block device holding the AMI root volume> <output ext4 file> [size, default 64G]
#   rootfs-from-volume.sh <directory holding a root file system> <output ext4 file> [size, default 64G]
#
# Attach a volume created from the AMI's snapshot to the build host first, or pass a directory: a bind mount of a build
# host's own root after the image's provisioning scripts ran on it (how the arm64 image is made without an AMI). The output is a sparse ext4 file; hosts copy
# it with reflinks (instant, copy-on-write), so its logical size is the disk size every job sees.
set -euo pipefail

src_dev=${1:?block device of the runner AMI volume}
out=${2:?output ext4 file}
size=${3:-64G}
here="$(cd "$(dirname "$0")" && pwd)"

src=$(mktemp -d) dst=$(mktemp -d)
cleanup() { umount "$dst" 2>/dev/null || true; umount "$src" 2>/dev/null || true; rmdir "$src" "$dst" 2>/dev/null || true; }
trap cleanup EXIT

if [ -d "$src_dev" ]; then
  mount --bind -o ro "$src_dev" "$src"
else
  # The AMI's root partition is the ext4 one labelled cloudimg-rootfs (Ubuntu cloud images).
  part=$(lsblk -lnpo NAME,LABEL "$src_dev" | awk '$2=="cloudimg-rootfs"{print $1; exit}')
  [ -n "$part" ] || part=$(lsblk -lnpo NAME,FSTYPE "$src_dev" | awk '$2=="ext4"{print $1; exit}')
  [ -n "$part" ] || { echo "no ext4 root partition on $src_dev" >&2; exit 1; }
  mount -o ro,noload "$part" "$src"
fi
rm -f "$out"
truncate -s "$size" "$out"
# No journal-less tricks: the guest uses ordinary ext4 so Docker's overlay2 and every CI tool behave as on EC2.
mkfs.ext4 -q -F -L odr-root -E lazy_itable_init=0,lazy_journal_init=0 "$out"
mount -o loop,noatime "$out" "$dst"
rsync -aHAX --numeric-ids --info=stats1 "$src"/ "$dst"/
# Nothing of the build host's access: its SSH host keys and the keys allowed to log in.
rm -f "$dst"/etc/ssh/ssh_host_* "$dst"/home/*/.ssh/authorized_keys "$dst"/root/.ssh/authorized_keys

# --- Turn the EC2 image into a microVM guest -------------------------------------------------------------------------
cat > "$dst/etc/fstab" <<'FSTAB'
/dev/vda / ext4 defaults,noatime,errors=remount-ro 0 1
FSTAB
# Nothing in the guest talks to EC2: no cloud-init, no instance metadata, no SSM or instance-connect.
touch "$dst/etc/cloud/cloud-init.disabled"
chroot "$dst" systemctl disable ondemand-runner.service cloud-init.service cloud-init-local.service \
  cloud-config.service cloud-final.service ssh.service ssh.socket 2>/dev/null || true
for unit in serial-getty@ttyS0.service getty@tty1.service systemd-networkd-wait-online.service \
  systemd-timesyncd.service chrony.service systemd-resolved.service ec2-instance-connect.service \
  snap.amazon-ssm-agent.amazon-ssm-agent.service amazon-ssm-agent.service multipathd.service \
  multipathd.socket lvm2-monitor.service apport.service ModemManager.service udisks2.service \
  e2scrub_reap.service fwupd.service polkit.service; do
  chroot "$dst" systemctl mask "$unit" >/dev/null 2>&1 || true
done
# The runner image's own boot units: the guest's disk has no partitions to grow, no /boot to mount and no SSH server.
# Their files are in /etc/systemd/system, where `systemctl mask` cannot go, so they are disabled and removed.
for unit in odr-growroot.service odr-ramdisk.service odr-ssh-host-keys.service odr-boot-efi.service; do
  chroot "$dst" systemctl disable "$unit" >/dev/null 2>&1 || true
  rm -f "$dst/etc/systemd/system/$unit" "$dst"/etc/systemd/system/*.wants/"$unit"
done
# The kernel configures eth0 from the command line (ip=...); DNS comes from the host at restore time.
rm -f "$dst"/etc/netplan/*.yaml
chroot "$dst" systemctl mask systemd-networkd.service systemd-networkd.socket >/dev/null 2>&1 || true
rm -f "$dst/etc/resolv.conf"
printf 'nameserver 169.254.169.253\noptions timeout:1 attempts:2\n' > "$dst/etc/resolv.conf"
echo runner > "$dst/etc/hostname"
printf '127.0.0.1 localhost\n127.0.1.1 runner\n::1 localhost ip6-localhost ip6-loopback\n' > "$dst/etc/hosts"
# A fresh machine id is written by the guest agent after each restore.
: > "$dst/etc/machine-id"
# No service watchdog (issue 549). A wake moves the guest's clocks forward by the time the VM was paused, so a service
# watchdog shorter than the pause fires on the wake: journald, udevd and logind set 3 minutes, and a 5-minute pause
# killed all three. One type-wide drop-in turns it off for every service; a unit's own drop-in can turn it back on.
# Job VMs get it too; they never pause, so for them these services only lose their watchdog.
install -d "$dst/etc/systemd/system/service.d"
printf '[Service]\nWatchdogSec=0\n' > "$dst/etc/systemd/system/service.d/10-no-watchdog.conf"
"$here/check-watchdog.sh" "$dst" || { echo "the pool root filesystem would keep a service watchdog" >&2; exit 1; }

# The guest agent, when this checkout has a build of it. Hosts install their own build into the root file system at
# boot (host-bootstrap.sh), so the image's release (image.yml) leaves it out.
if [ -f "$here/../../host/bin/odr-guest" ]; then
  install -m 0755 "$here/../../host/bin/odr-guest" "$dst/usr/local/bin/odr-guest"
fi
# Guest CA trust hook for the host secret egress proxy (issue 59): installs only a public PEM CA
# certificate into /run/blink/ and the system trust store without ever accepting private key bytes.
cat > "$dst/usr/local/bin/blink-trust-ca" <<'TRUSTCA'
#!/bin/sh
set -eu
mkdir -p /run/blink
tmp=""
bundle=""
sys_tmp=""
prof_tmp=""
cleanup() {
  rm -f "$tmp" "$bundle" "$sys_tmp" "$prof_tmp"
}
trap cleanup EXIT
tmp=$(mktemp /run/blink/.egress-ca.crt.XXXXXX)
cat > "$tmp"
if grep -qi 'PRIVATE KEY' "$tmp" || ! grep -q '^-----BEGIN CERTIFICATE-----$' "$tmp"; then
  echo "blink-trust-ca: input must be a public PEM CERTIFICATE without private key material" >&2
  exit 1
fi
chmod 0644 "$tmp"
mv -f "$tmp" /run/blink/egress-ca.crt
tmp=""
if [ -d /usr/local/share/ca-certificates ]; then
  sys_tmp=$(mktemp /usr/local/share/ca-certificates/.blink-egress-ca.crt.XXXXXX)
  cat /run/blink/egress-ca.crt > "$sys_tmp"
  chmod 0644 "$sys_tmp"
  mv -f "$sys_tmp" /usr/local/share/ca-certificates/blink-egress-ca.crt
  sys_tmp=""
  if command -v update-ca-certificates >/dev/null 2>&1; then
    update-ca-certificates >/dev/null 2>&1 || true
  fi
fi
bundle=$(mktemp /run/blink/.ca-bundle.crt.XXXXXX)
if [ -f /etc/ssl/certs/ca-certificates.crt ]; then
  cat /etc/ssl/certs/ca-certificates.crt > "$bundle"
  printf '\n' >> "$bundle"
else
  : > "$bundle"
fi
cat /run/blink/egress-ca.crt >> "$bundle"
chmod 0644 "$bundle"
mv -f "$bundle" /run/blink/ca-bundle.crt
bundle=""
if [ -d /etc/profile.d ]; then
  prof_tmp=$(mktemp /etc/profile.d/.blink-egress-ca.sh.XXXXXX)
  cat > "$prof_tmp" <<'PROF'
export SSL_CERT_FILE=/run/blink/ca-bundle.crt
export REQUESTS_CA_BUNDLE=/run/blink/ca-bundle.crt
export CURL_CA_BUNDLE=/run/blink/ca-bundle.crt
export GIT_SSL_CAINFO=/run/blink/ca-bundle.crt
export NODE_EXTRA_CA_CERTS=/run/blink/egress-ca.crt
export DENO_CERT=/run/blink/egress-ca.crt
PROF
  chmod 0644 "$prof_tmp"
  mv -f "$prof_tmp" /etc/profile.d/blink-egress-ca.sh
  prof_tmp=""
fi
TRUSTCA
chmod 0755 "$dst/usr/local/bin/blink-trust-ca"
cat > "$dst/etc/systemd/system/odr-guest.service" <<'UNIT'
[Unit]
Description=ondemand-runners guest agent (receives the single-use runner config over vsock)
After=docker.service local-fs.target
Wants=docker.service

[Service]
Type=simple
ExecStart=/usr/local/bin/odr-guest
Restart=no
KillMode=process

[Install]
WantedBy=multi-user.target
UNIT
chroot "$dst" systemctl enable odr-guest.service >/dev/null
# The fan-out agent (engine/guest's blink-guest, mux v1 on vsock 10790), for `blink-guest fanout` inside a job
# (engine/mux/SPEC.md section 5.6). Its unit is always here, and starts only when the binary is present and the VM was
# booted with blink.fanout, which odr-hostd adds only on a host that lets jobs fan out: elsewhere nothing listens on
# its port. The host's bootstrap installs the binary from the artifacts (after the file system's checksum), as it does
# odr-guest; a build with a checkout installs its own build too.
blink_guest=${BLINK_GUEST:-$here/../../engine/guest/target/$(uname -m)-unknown-linux-musl/release/blink-guest}
if [ -x "$blink_guest" ]; then
  install -m 0755 "$blink_guest" "$dst/usr/local/bin/blink-guest"
fi
cat > "$dst/etc/systemd/system/blink-guest.service" <<'UNIT'
[Unit]
Description=blink guest agent (mux v1 on vsock 10790: fan-out inside a job)
ConditionKernelCommandLine=blink.fanout
ConditionPathExists=/usr/local/bin/blink-guest
After=local-fs.target

[Service]
Type=simple
ExecStart=/usr/local/bin/blink-guest
Restart=always
KillMode=process

[Install]
WantedBy=multi-user.target
UNIT
chroot "$dst" systemctl enable blink-guest.service >/dev/null
# Docker's default bridge must not collide with the guest's own link (172.16.0.0/30).
mkdir -p "$dst/etc/docker"
cat > "$dst/etc/docker/daemon.json" <<'JSON'
{ "bip": "172.17.0.1/16", "default-address-pools": [{ "base": "172.18.0.0/15", "size": 24 }] }
JSON

# A job must find every tool it finds on the per-job machine: a root filesystem from an older or smaller image fails
# here instead of failing jobs that start fast on the warm host.
"$here/check-tools.sh" "$dst" || { echo "the pool root filesystem lacks tools of the per-job machine" >&2; exit 1; }

sync
umount "$dst"
e2fsck -fy "$out" >/dev/null || true
echo "rootfs: $out ($(du -h --apparent-size "$out" | cut -f1) logical, $(du -h "$out" | cut -f1) used)"

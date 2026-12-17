#!/bin/bash
# Turns a fresh Ubuntu 24.04 instance into a pool host: x86 with nested virtualization (c8i, m8i, r8i), or bare metal,
# x86 or arm64 (Graviton). Runs as the instance's user data (or by hand). Everything comes from one artifact prefix;
# the host config comes from /etc/odr/hostd.json, which the launcher writes before this runs (user data can embed it).
#
#   ARTIFACTS=s3://bucket/prefix FIRECRACKER_VERSION=v1.18.0 [FIRECRACKER_BUILD=odr] [ROOTFS_IMAGE=<image name>] host-bootstrap.sh
#
# ROOTFS_IMAGE (the controller sets it with FAST_ROOTFS_RELEASED) names the runner image whose release published the
# pool's root file system (image/rootfs-release.sh): rootfs/<name>/rootfs.ext4.zst and its sha256. The archive must match
# the published sum, or the host serves no pool sizes: the daemon config gets goldenImage with verified false and why,
# and the root file system is never installed. Without ROOTFS_IMAGE, rootfs/rootfs.ext4.zst (uploaded by hand) is used.
# ROOTFS_ARCH (x64 or arm64, the image's architecture, which the controller names with it) must be this host's: a root
# file system of the other architecture is refused the same way, and so is one whose /usr/bin/bash is built for it.
#
# Artifacts, for x86: kernel/vmlinux, rootfs/rootfs.ext4.zst, bin/odr-hostd, bin/odr-guest, bin/blink-guest (optional:
# without it jobs do not fan out and templates have no data-plane agent), bin/blink-store (optional: without it a
# paused sandbox's state stays on this host's disk only), templates/<name>.ext4.zst for each sandbox
# template the host config names, and with FIRECRACKER_BUILD=odr bin/firecracker-odr (the engine's patched VMM from the
# engine workflow, checked against the pin below). For arm64 the same under arm64/, with the kernel as
# arm64/kernel/Image. BOOTSTRAP_DRY_RUN=1 prints what this host would fetch and install, and does nothing.
#
# RELEASE_IMAGE (the controller sets it to the runner image's name; ROOTFS_IMAGE when unset) names the image whose
# release published the hosts' files under its own prefix (image/host-artifacts.sh): images/<name>/bin/blink-guest,
# images/<name>/bin/blink-store, images/<name>/bin/firecracker-odr and images/<name>/templates/<template>.ext4.zst,
# each with its sha256. A file published there is used only when it matches its sha256. Otherwise it is refused: the
# host goes on without it (no fan-out agent and no templates, no stored state, the stock VMM, or no such template),
# and the refusal goes into the daemon config as release.problems, which the daemon reports in hello, so the
# controller fails /health?deep=1, alerts once per image and holds launches for that image. Only a sha256 that is not there means the release did not publish that file; the
# host then takes the fixed path above, as uploaded by hand. Any other failure to read it is a refusal.
set -euo pipefail

# Where refusals collect ("<file><TAB><problem><TAB><transient>" per line) until the daemon config is written;
# template downloads run in subshells, so a file rather than a variable.
RELEASE_PROBLEMS_FILE=${RELEASE_PROBLEMS_FILE:-/srv/release-problems}

# release_refused <key> <problem> [transient]: records that the image's release's file <key> was refused, and says so.
# "transient" marks a read that failed (a 5xx, throttling, a timeout): another boot may read it, so the controller
# reports and alerts it but does not hold launches for the image, as it does for a file every host would refuse.
release_refused() {
  # An optional file (fetch_optional) is only logged: its refusal never goes into release.problems, so it can never
  # hold launches.
  if [ -n "${RELEASE_OPTIONAL:-}" ]; then
    echo "bootstrap: error: $ARTIFACTS/images/$RELEASE_IMAGE/$1 refused: $2 (optional: this host starts without it)"
    return 0
  fi
  printf '%s\t%s\t%s\n' "$1" "${2//$'\t'/ }" "${3:+1}" >> "$RELEASE_PROBLEMS_FILE"
  echo "bootstrap: error: $ARTIFACTS/images/$RELEASE_IMAGE/$1 refused: $2"
}

# Whether a 403 means "not published" (probe_listing sets it): only on a host whose role cannot list the bucket, where
# S3 answers a missing key with 403. RELEASE_DEGRADED says why, for the log and hello.
MISSING_403=${MISSING_403:-0}
RELEASE_DEGRADED=${RELEASE_DEGRADED:-}

# probe_listing: asks for a key that can never exist under images/ ("~" is in no image name). A 404 means the role can
# list, so from then on only a 404 means "not published" and a 403 is a failure of that file. A 403 means the host
# cannot tell a missing file from a denied one: it treats 403 as "not published" and reports that as a degraded state.
# Any other answer (a 5xx, throttling, a timeout) is asked again with backoff (PROBE_TRIES, 1 s, 2 s, 4 s ...); when the
# tries run out, it is a transient problem in hello, and a 403 stays a failure of its file. Terraform's
# TellMissingReleasedFiles statement gives the host role the listing.
probe_listing() {
  local err="${RELEASE_PROBLEMS_FILE}.probe" try wait=1
  MISSING_403=0 RELEASE_DEGRADED=""
  for ((try = 1; try <= ${PROBE_TRIES:-4}; try++)); do
    if aws s3 cp --only-show-errors "$ARTIFACTS/images/~listing-probe" - > /dev/null 2> "$err" ||
      grep -qE '\(404\)|NoSuchKey|Not Found' "$err"; then
      rm -f "$err"
      return 0 # the role can list ("~" is in no image name, so the key is never there)
    fi
    if grep -qE '\(403\)|Forbidden|AccessDenied' "$err"; then
      MISSING_403=1
      RELEASE_DEGRADED="the host role cannot list the artifacts bucket, so a denied released file counts as not published ($(tail -n 1 "$err" | cut -c1-160))"
      echo "bootstrap: warning: $RELEASE_DEGRADED"
      rm -f "$err"
      return 0
    fi
    [ "$try" -ge "${PROBE_TRIES:-4}" ] || { sleep "$wait"; wait=$((wait * 2)); }
  done
  release_refused probe "the listing probe got no answer after ${PROBE_TRIES:-4} tries: $(tail -n 1 "$err" | cut -c1-160)" transient
  rm -f "$err"
}

# not_found <aws error file>: whether S3 said the object is not there: a 404, or a 403 on a host that cannot list (see
# probe_listing). Anything else (a 5xx, throttling, a timeout) does not.
not_found() {
  grep -qE '\(404\)|NoSuchKey|Not Found' "$1" 2> /dev/null && return 0
  [ "$MISSING_403" = 1 ] && grep -qE '\(403\)|Forbidden|AccessDenied' "$1" 2> /dev/null
}

# fetch_artifact <key under images/<RELEASE_IMAGE>/> <fixed key> <destination>: the file of the image's release when it
# published one, checked against the sha256 published beside it, or else the fixed path. Each download goes to
# <destination>.part and is renamed only once it is whole (and, from the release, matches its sum), so a cut-off
# download is never installed. Sets FETCHED_FROM to the prefix it came from (for the files that travel with it). Fails
# when neither gives a usable file; a release's file that is refused is never replaced by the fixed path's.
fetch_artifact() {
  local key=$1 fixed=$2 dest=$3 base want got
  local part="$dest.part" err="$dest.err"
  FETCHED_FROM=$ARTIFACTS
  rm -f "$part" "$err"
  if [ -n "${RELEASE_IMAGE:-}" ]; then
    base="$ARTIFACTS/images/$RELEASE_IMAGE"
    if want=$(aws s3 cp --only-show-errors "$base/$key.sha256" - 2> "$err"); then
      want=$(tr -d '[:space:]' <<< "$want")
      got=""
      if [[ ! $want =~ ^[0-9a-f]{64}$ ]]; then
        release_refused "$key" "its published sha256 is not a sha256"
      elif ! aws s3 cp --only-show-errors "$base/$key" "$part" 2> "$err"; then
        release_refused "$key" "it could not be read: $(tail -n 1 "$err" | cut -c1-200)" transient
      else
        got=$(sha256sum "$part" | cut -d' ' -f1)
        [ "$got" = "$want" ] || release_refused "$key" "sha256 $got does not match the published $want"
      fi
      rm -f "$err"
      if [ -n "$got" ] && [ "$got" = "$want" ]; then
        mv -f "$part" "$dest"
        FETCHED_FROM=$base
        echo "bootstrap: $key of $RELEASE_IMAGE, sha256 $got"
        return 0
      fi
      rm -f "$part"
      return 1
    fi
    if ! not_found "$err"; then
      release_refused "$key" "its sha256 could not be read: $(tail -n 1 "$err" | cut -c1-200)" transient
      rm -f "$err"
      return 1
    fi
    rm -f "$err"
  fi
  if aws s3 cp --only-show-errors "$ARTIFACTS/$fixed" "$part"; then
    mv -f "$part" "$dest"
    return 0
  fi
  rm -f "$part"
  return 1
}

# fetch_optional <key> <fixed key> <destination>: fetch_artifact for a file a host can start without (bin/blink-store):
# a refusal is logged and never recorded in release.problems, so it can never hold launches for the image.
fetch_optional() {
  local RELEASE_OPTIONAL=1
  fetch_artifact "$@"
}

# templates_need_agent <agent path> <template disk>...: removes the template disks when the data-plane agent is not
# there. A template's init starts blink-guest for files, processes and terminals; without it every sandbox of the
# template would come up without them while the host still offered it. The daemon leaves out a template whose disk is
# missing, so the host offers none and creates go to another host or the relay.
templates_need_agent() {
  local agent=$1 disk
  shift
  [ ! -f "$agent" ] || return 0
  [ "$#" -gt 0 ] || return 0
  echo "bootstrap: templates off: no blink-guest, so no template would have its data-plane agent ($*)"
  for disk in "$@"; do rm -f "$disk" "$disk.version"; done
}

# template_disks <templates>: each template disk ("name path" lines, the path second) once, in the order first named.
# Two configured templates may share one root file system (a second size of the default image): the disk is fetched,
# unpacked and given its agents once, and both templates boot their goldens from it.
template_disks() {
  awk 'NF >= 2 && !seen[$2]++ { print $2 }' <<< "$1"
}

# template_key <path>: the artifact name of a template disk, from its path (/srv/templates/<key>.ext4): the disk's own
# name, not a template's, so templates that share a disk share its artifact and its version.
template_key() {
  local key
  key=$(basename "$1")
  printf '%s\n' "${key%.ext4}"
}

# release_config <hostd.json>: writes release (the image and every refusal) into the daemon config, for hello.
release_config() {
  python3 - "$1" "$RELEASE_IMAGE" "$RELEASE_PROBLEMS_FILE" "$RELEASE_DEGRADED" << 'PY'
import json, os, sys
path, image, problems, degraded = sys.argv[1:5]
found = []
if os.path.exists(problems):
    for line in open(problems):
        f, why, transient = (line.rstrip("\n").split("\t") + ["", ""])[:3]
        if f:
            found.append({"file": f, "problem": why[:300], **({"transient": True} if transient else {})})
c = json.load(open(path))
c["release"] = {"image": image, "problems": found, **({"degraded": degraded[:300]} if degraded else {})}
json.dump(c, open(path, "w"))
PY
}
# session_user: the user every Session Manager session runs as (infra/terraform/host_logs.tf). The image's
# amazon-ssm-agent makes ssm-user a passwordless sudoer, but only when it creates the user itself, so this creates it
# first. The user gets no password and no sudo, has the journal's group as its own (journalctl then reads every unit's
# log), and has no network: the odr-ssm table rejects every packet it sends, so it never reaches the metadata service
# (the host's credentials) or a guest. A session can read the host's logs and change nothing. Returns non-zero when
# any step fails; the caller then turns the agent off rather than let it make a sudoer. SESSION_USER and SUDOERS_DIR
# are for tests.
session_user() {
  local user=${SESSION_USER:-ssm-user} uid
  if ! id -u "$user" > /dev/null 2>&1; then
    useradd --create-home --shell /bin/bash --gid systemd-journal --comment "Session Manager, read-only" "$user" || return 1
  fi
  usermod --gid systemd-journal "$user" || return 1
  # A sudoers file the agent wrote before this ran (a session in the host's first seconds), or a run by hand.
  rm -f "${SUDOERS_DIR:-/etc/sudoers.d}/ssm-agent-users" || return 1
  uid=$(id -u "$user") || return 1
  nft -f - << NFT || return 1
table inet odr-ssm
delete table inet odr-ssm
table inet odr-ssm {
  chain output {
    type filter hook output priority 0; policy accept;
    meta skuid $uid counter reject
  }
}
NFT
}

# upload_host_logs <s3 prefix> [state dir]: ships what odr-hostd and the kernel logged since the last run, one zstd file
# each named <UTC time>-<run>-<log>.log.zst, and the bootstrap log as bootstrap.log whenever it has grown, under the prefix
# (host-logs/<role session id>/ in the artifacts bucket, kept pool_host_log_retention_days: host_logs.tf). Lines a run
# did not upload go with the next run. The odr-host-logs timer runs it every minute; systemd stops timers as shutdown
# begins, so a host that stops loses its last minute's lines and whatever odr-hostd logs while it stops (up to 150 s).
upload_host_logs() {
  local dest=${1:?s3 prefix} state=${2:-/var/lib/odr-host-logs} ts run log boot=${BOOT_LOG:-/var/log/odr-host-bootstrap.log} size
  local -a sel
  install -d -m 0700 "$state" || return 1
  exec 9> "$state/lock"
  flock -w 120 9 || return 1
  # The run's number keeps two runs in the same second (a timer run and one by hand) apart.
  run=$(($(cat "$state/runs" 2> /dev/null || echo 0) + 1))
  echo "$run" > "$state/runs"
  ts=$(date -u +%Y%m%dT%H%M%SZ)-$(printf %06d "$run")
  for log in hostd kernel; do
    case $log in
      hostd) sel=(--unit=odr-hostd.service) ;;
      kernel) sel=(--dmesg) ;;
    esac
    # journalctl reads with a copy of the cursor, which replaces the cursor only once the upload is done: a run that
    # fails, or is killed, leaves the cursor where it was.
    rm -f "$state/$log.next"
    [ ! -f "$state/$log.cursor" ] || cp -f "$state/$log.cursor" "$state/$log.next"
    if journalctl --quiet --no-pager --utc --output=short-iso-precise --cursor-file="$state/$log.next" "${sel[@]}" \
      > "$state/$log.log" && { [ ! -s "$state/$log.log" ] ||
      { zstd -q -f "$state/$log.log" -o "$state/$log.log.zst" &&
        aws s3 cp --only-show-errors "$state/$log.log.zst" "$dest/$ts-$log.log.zst"; }; }; then
      [ ! -f "$state/$log.next" ] || mv -f "$state/$log.next" "$state/$log.cursor"
    else
      echo "odr-host-logs: $log: not uploaded; the next run sends it again"
    fi
    rm -f "$state/$log.log" "$state/$log.log.zst" "$state/$log.next"
  done
  size=0
  [ ! -s "$boot" ] || size=$(wc -c < "$boot" | tr -d ' ')
  if [ "$size" != 0 ] && [ "$size" != "$(cat "$state/bootstrap.size" 2> /dev/null)" ] &&
    aws s3 cp --only-show-errors "$boot" "$dest/bootstrap.log"; then
    echo "$size" > "$state/bootstrap.size"
  fi
  return 0
}

# host_logs_service <s3 prefix>: installs upload_host_logs as /usr/local/sbin/odr-host-logs, run every minute by
# odr-host-logs.timer. UNIT_DIR and BIN_DIR are for tests.
host_logs_service() {
  local dest=$1 units=${UNIT_DIR:-/etc/systemd/system} bin=${BIN_DIR:-/usr/local/sbin}
  { printf '#!/bin/bash\n# Installed by host-bootstrap.sh (upload_host_logs).\nset -uo pipefail\n'
    declare -f upload_host_logs
    printf 'upload_host_logs "$@"\n'; } > "$bin/odr-host-logs"
  chmod 0755 "$bin/odr-host-logs"
  cat > "$units/odr-host-logs.service" << UNIT
[Unit]
Description=Upload this pool host's logs
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin
ExecStart=$bin/odr-host-logs '$dest'
Nice=10
UNIT
  cat > "$units/odr-host-logs.timer" << UNIT
[Unit]
Description=Upload this pool host's logs every minute

[Timer]
OnActiveSec=60
OnUnitActiveSec=60
AccuracySec=5s

[Install]
WantedBy=timers.target
UNIT
}

# host_logs <artifacts>: starts the uploads when this host may write its logs: under host-logs/ at the artifacts
# bucket's root, in a folder named for its role session (the only one the host role may write). The first upload is
# the bootstrap log so far, which also proves the permission; it is tried LOG_TRIES times (2 s, 4 s, 8 s ... apart),
# and without it (pool_host_log_retention_days 0, an older role, or no answer) the host runs without uploads.
host_logs() {
  local bucket=${1#s3://} id="" dest="" try wait=2 tries=${LOG_TRIES:-5}
  bucket=${bucket%%/*}
  for ((try = 1; try <= tries; try++)); do
    [[ $id =~ ^[A-Z0-9]+:i-[0-9a-f]+$ ]] || id=$(aws sts get-caller-identity --query UserId --output text 2> /dev/null) || id=""
    if [[ $id =~ ^[A-Z0-9]+:i-[0-9a-f]+$ ]]; then
      dest="s3://$bucket/host-logs/$id"
      aws s3 cp --only-show-errors "${BOOT_LOG:-/var/log/odr-host-bootstrap.log}" "$dest/bootstrap.log" 2> /dev/null && break
    fi
    [ "$try" -ge "$tries" ] || { sleep "$wait"; wait=$((wait * 2)); }
  done
  if [ "$try" -gt "$tries" ]; then
    if [ -z "$dest" ]; then
      echo "bootstrap: no log uploads: this host's role session is unknown"
    else
      echo "bootstrap: no log uploads: the host role may not write $dest/"
    fi
    return 0
  fi
  host_logs_service "$dest" && systemctl daemon-reload && systemctl enable --now odr-host-logs.timer > /dev/null 2>&1 &&
    echo "bootstrap: logs upload to $dest/ every minute"
}

# Tests load the functions above without running the bootstrap.
# shellcheck disable=SC2317 # exit is reached when the script is run rather than sourced
if [ "${BOOTSTRAP_FUNCTIONS_ONLY:-}" = 1 ]; then return 0 2> /dev/null || exit 0; fi

ARTIFACTS=${ARTIFACTS:?s3 prefix of the artifacts}
FC=${FIRECRACKER_VERSION:-v1.18.0}
FC_SHA256=${FIRECRACKER_SHA256:-}
# Which VMM runs the VMs: "stock" (the release) or "odr" (engine/vmm: pre-population, lean images; the musl build with
# its seccomp filter). The stock release is always installed, as firecracker-stock, and stays the fallback.
FC_BUILD=${FIRECRACKER_BUILD:-stock}
# engine/vmm/firecracker-odr.sha256; the engine workflow checks that the two agree.
ODR_VMM_SHA256=${FIRECRACKER_ODR_SHA256:-f1798b25fcd59cf2f1762c729ac52f6d36a4ef3b18346e89b7bd6767e0dc7c02}
ROOTFS_IMAGE=${ROOTFS_IMAGE:-}
[ -z "$ROOTFS_IMAGE" ] || [[ $ROOTFS_IMAGE =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { echo "bad ROOTFS_IMAGE"; exit 1; }
ROOTFS_ARCH=${ROOTFS_ARCH:-}
[ -z "$ROOTFS_ARCH" ] || [[ $ROOTFS_ARCH =~ ^(x64|arm64)$ ]] || { echo "bad ROOTFS_ARCH"; exit 1; }
# The arm64 build's pin: none until the engine workflow reproduces that build, so arm64 hosts keep the stock VMM.
ODR_VMM_SHA256_ARM64=${FIRECRACKER_ODR_SHA256_ARM64:-}
# The architecture picks Firecracker's release, the patched VMM's pin and the artifacts: x86 at the prefix's top,
# arm64 under arm64/ (as its templates already are).
MACHINE=${BOOTSTRAP_ARCH:-$(uname -m)}
case "$MACHINE" in
  x86_64) ART="" KERNEL_NAME=vmlinux ODR_PIN=$ODR_VMM_SHA256 HOST_ARCH=x64 ;;
  aarch64) ART="arm64/" KERNEL_NAME=Image ODR_PIN=$ODR_VMM_SHA256_ARM64 HOST_ARCH=arm64 ;;
  *) echo "bootstrap: no pool host build for $MACHINE"; exit 1 ;;
esac
RELEASE_IMAGE=${RELEASE_IMAGE:-$ROOTFS_IMAGE}
# Releases publish these files for x64 images only (image.yml): an arm64 host keeps its fixed paths (arm64/bin/,
# arm64/templates/) until they publish its architecture's too.
[ "$HOST_ARCH" = x64 ] || RELEASE_IMAGE=""
[ -z "$RELEASE_IMAGE" ] || [[ $RELEASE_IMAGE =~ ^[A-Za-z0-9._-]{1,128}$ ]] || { echo "bad RELEASE_IMAGE"; exit 1; }
KERNEL=${KERNEL_KEY:-${ART}kernel/$KERNEL_NAME}
ROOTFS=${ROOTFS_KEY:-${ART}rootfs/rootfs.ext4.zst}
BIN=${ART}bin
TEMPLATES=${TEMPLATES_PREFIX:-${ART}templates}
# A released root file system built for the other architecture would boot nothing here: the pool is refused before it
# is downloaded.
arch_problem=""
[ -z "$ROOTFS_IMAGE" ] || [ -z "$ROOTFS_ARCH" ] || [ "$ROOTFS_ARCH" = "$HOST_ARCH" ] ||
  arch_problem="the root file system of $ROOTFS_IMAGE is for $ROOTFS_ARCH; this host is $HOST_ARCH"
FC_URL="https://github.com/firecracker-microvm/firecracker/releases/download/$FC/firecracker-$FC-$MACHINE.tgz"
if [ "${BOOTSTRAP_DRY_RUN:-}" = 1 ]; then
  echo "machine=$MACHINE"
  echo "firecracker=$FC_URL"
  echo "vmm=$([ "$FC_BUILD" = odr ] && [ -n "$ODR_PIN" ] && echo "odr $ARTIFACTS/$BIN/firecracker-odr $ODR_PIN" || echo stock)"
  echo "kernel=$ARTIFACTS/$KERNEL"
  if [ -n "$arch_problem" ]; then echo "rootfs=refused: $arch_problem"
  elif [ -n "$ROOTFS_IMAGE" ]; then echo "rootfs=$ARTIFACTS/rootfs/$ROOTFS_IMAGE/rootfs.ext4.zst"
  else echo "rootfs=$ARTIFACTS/$ROOTFS"; fi
  echo "hostd=$ARTIFACTS/$BIN/odr-hostd"
  echo "guest=$ARTIFACTS/$BIN/odr-guest"
  echo "agent=$ARTIFACTS/$BIN/blink-guest"
  echo "store=$ARTIFACTS/$BIN/blink-store"
  echo "templates=$ARTIFACTS/$TEMPLATES"
  echo "release=${RELEASE_IMAGE:-none}"
  exit 0
fi
# Also to the serial console, readable with "aws ec2 get-console-output" without logging in.
exec > >(tee -a /var/log/odr-host-bootstrap.log /dev/console) 2>&1
trap 'echo "bootstrap: FAILED at line $LINENO"' ERR
t0=$EPOCHREALTIME
mark() { awk -v a="$EPOCHREALTIME" -v b="$t0" -v s="$1" 'BEGIN { printf "bootstrap: %s at +%.1fs\n", s, a - b }'; }

# Session Manager's read-only user first, before the agent can make its own sudoer; a host where that fails runs no
# agent.
if ! session_user; then
  echo "bootstrap: error: no read-only Session Manager user: turning the SSM agent off"
  snap stop --disable amazon-ssm-agent > /dev/null 2>&1 || true
fi
[ -e /dev/kvm ] || {
  echo "no /dev/kvm: launch a bare-metal type (c7i.metal-24xl, c8g.metal-24xl), or c8i/m8i/r8i with CpuOptions.NestedVirtualization=enabled"
  exit 1
}
export DEBIAN_FRONTEND=noninteractive
command -v aws >/dev/null || snap install aws-cli --classic >/dev/null
command -v mkfs.xfs >/dev/null || apt-get install -y -q xfsprogs >/dev/null
command -v conntrack >/dev/null || apt-get install -y -q conntrack >/dev/null
command -v zstd >/dev/null || apt-get install -y -q zstd >/dev/null
mark packages
# Log uploads, off the boot's path: nothing waits for them, and a host without them still serves.
host_logs "$ARTIFACTS" &

# Read the AWS Nitro NVMe Identify Controller vendor-specific EC2 block device name (bytes 3072..3103) without
# requiring external ebsnvme-id or nvme-cli packages (falls back cleanly to ebsnvme-id / nvme when installed).
nitro_ebs_bdev() {
  local dev="$1"
  local bdev=""
  if command -v ebsnvme-id >/dev/null 2>&1; then
    bdev=$(ebsnvme-id -b "$dev" 2>/dev/null | tr -d '[:space:]')
  elif command -v nvme >/dev/null 2>&1; then
    bdev=$(nvme id-ctrl --raw-binary "$dev" 2>/dev/null | dd bs=1 skip=3072 count=32 2>/dev/null | tr -d '\0[:space:]')
  elif command -v python3 >/dev/null 2>&1; then
    bdev=$(python3 - "$dev" 2>/dev/null <<'PY'
import ctypes, fcntl, os, struct, sys
# NVME_IOCTL_ADMIN_CMD = _IOWR('N', 0x41, struct nvme_admin_cmd [72 bytes]) = 0xC0484E41
# struct nvme_passthru_cmd: B(opcode) B(flags) H(rsvd1) I(nsid) I(cdw2) I(cdw3)
# Q(metadata) Q(addr) I(metadata_len) I(data_len) 6*I(cdw10..15) I(timeout_ms) I(result) = 72 bytes.
buf = ctypes.create_string_buffer(4096)
cmd = bytearray(struct.pack("=BBHIIIQQIIIIIIIIII",
    0x06, 0, 0, 0, 0, 0, 0, ctypes.addressof(buf), 0, 4096, 1, 0, 0, 0, 0, 0, 0, 0))
fd = os.open(sys.argv[1], os.O_RDONLY)
try:
    fcntl.ioctl(fd, 0xC0484E41, cmd, True)
finally:
    os.close(fd)
print(buf.raw[3072:3104].split(b"\x00", 1)[0].decode("ascii", "ignore").strip())
PY
    )
  fi
  printf '%s' "$bdev"
}

# Positively identify the host's own infrastructure EBS data disk (/dev/sdf from the launch template), with bounded
# early-boot readiness retries, never touching attached customer microVM EBS volumes (/dev/sdg+).
find_host_ebs_data_disk() {
  local root_disk="$1"
  local attempt candidate dev bdev
  for attempt in $(seq 1 10); do
    candidate=""
    for link in /dev/sdf /dev/xvdf; do
      if [ -b "$link" ]; then
        candidate=$(readlink -f "$link")
        break
      fi
    done
    if [ -z "$candidate" ]; then
      while read -r dev; do
        [ -n "$dev" ] || continue
        [ "$dev" != "/dev/$root_disk" ] || continue
        bdev=$(nitro_ebs_bdev "$dev")
        if [ "$bdev" = "sdf" ] || [ "$bdev" = "/dev/sdf" ] || [ "$bdev" = "xvdf" ] || [ "$bdev" = "/dev/xvdf" ]; then
          candidate="$dev"
          break
        fi
      done < <(lsblk -dpno NAME,MODEL,TYPE | awk '/Elastic Block Store/ && $NF == "disk" {print $1}')
    fi
    if [ -n "$candidate" ] && [ "$candidate" != "/dev/$root_disk" ]; then
      if lsblk -dpno NAME,MODEL "$candidate" 2>/dev/null | grep -q 'Elastic Block Store'; then
        printf '%s\n' "$candidate"
        return 0
      fi
    fi
    [ "$attempt" -lt 10 ] && sleep 1
  done
  return 1
}

# Local NVMe, striped when there are several, as XFS with reflinks (clone disks are copy-on-write copies). Types
# without instance storage (c8i, m8i, r8i) use ONLY the launch template's positively identified /dev/sdf EBS data
# volume, never scanning arbitrary non-root EBS volumes (which may be attached customer persistent volumes).
mapfile -t disks < <(lsblk -dpno NAME,MODEL | awk '/Instance Storage/{print $1}')
if [ "${#disks[@]}" -eq 0 ]; then
  root_disk=$(lsblk -no PKNAME "$(findmnt -no SOURCE /)")
  if host_ebs_disk=$(find_host_ebs_data_disk "$root_disk"); then
    disks=("$host_ebs_disk")
  fi
fi
if ! mountpoint -q /srv; then
  if [ "${#disks[@]}" -gt 1 ]; then
    mdadm --create /dev/md0 --level=0 --raid-devices="${#disks[@]}" "${disks[@]}" --run >/dev/null
    dev=/dev/md0
  elif [ "${#disks[@]}" -eq 1 ]; then
    dev=${disks[0]}
  else
    echo "no data disk: use a d instance type (c8id, m8id, r8id) or the launch template's data volume"; exit 1
  fi
  mkfs.xfs -q -f -m reflink=1 "$dev"
  # prjquota: on a host shared by teams each VM's jail is an XFS quota project, held to its disk quota.
  mkdir -p /srv && mount -o noatime,prjquota "$dev" /srv
fi
mark disk

# Refusals of the image's release's files, from this boot only, and whether a 403 can mean "not published" here.
rm -f "$RELEASE_PROBLEMS_FILE"
[ -z "$RELEASE_IMAGE" ] || probe_listing

# Firecracker, checksum-verified.
tmp=$(mktemp -d)
curl -fsSL -o "$tmp/fc.tgz" "$FC_URL"
curl -fsSL -o "$tmp/fc.sha" "$FC_URL.sha256.txt"
[ "$(sha256sum "$tmp/fc.tgz" | cut -d' ' -f1)" = "$(cut -d' ' -f1 "$tmp/fc.sha")" ] || { echo "firecracker checksum mismatch"; exit 1; }
[ -z "$FC_SHA256" ] || [ "$(sha256sum "$tmp/fc.tgz" | cut -d' ' -f1)" = "$FC_SHA256" ] || { echo "firecracker pin mismatch"; exit 1; }
tar -xzf "$tmp/fc.tgz" -C "$tmp"
install -m 0755 "$tmp/release-$FC-$MACHINE/firecracker-$FC-$MACHINE" /usr/local/bin/firecracker-stock
install -m 0755 /usr/local/bin/firecracker-stock /usr/local/bin/firecracker
if [ "$FC_BUILD" = odr ] && [ -z "$ODR_PIN" ]; then
  echo "bootstrap: no pinned patched VMM for $MACHINE yet: keeping the stock VMM"
elif [ "$FC_BUILD" = odr ]; then
  # The patched VMM replaces the stock one only if it is the pinned build, runs, and lists its features; otherwise the
  # host keeps the stock VMM (images that need the patch are then refused by the daemon, never mapped unsafely).
  if ! fetch_artifact bin/firecracker-odr "$BIN/firecracker-odr" "$tmp/firecracker-odr"; then
    echo "bootstrap: the patched VMM is missing or refused: keeping the stock VMM"
  elif [ "$(sha256sum "$tmp/firecracker-odr" | cut -d' ' -f1)" = "$ODR_PIN" ] &&
    chmod 0755 "$tmp/firecracker-odr" && grep -qx zero-runs <<< "$("$tmp/firecracker-odr" --odr-features)"; then
    install -m 0755 "$tmp/firecracker-odr" /usr/local/bin/firecracker
    echo "bootstrap: patched VMM $ODR_PIN"
  else
    # A release's VMM that matches its own sum but not this bootstrap's pin: the release and the bootstrap disagree.
    [ "$FETCHED_FROM" = "$ARTIFACTS" ] ||
      release_refused bin/firecracker-odr "it is not the pinned build $ODR_PIN, or it does not run"
    echo "bootstrap: the patched VMM is not the pinned build ($ODR_PIN): keeping the stock VMM"
  fi
fi
rm -rf "$tmp"
mark firecracker

# Agents, kernel and root filesystem, in parallel. Wait for each by pid: a bare `wait` would also wait for the console
# tee above, which never ends.
pids=()
aws s3 cp --only-show-errors "$ARTIFACTS/$BIN/odr-hostd" /usr/local/bin/odr-hostd & pids+=("$!")
aws s3 cp --only-show-errors "$ARTIFACTS/$BIN/odr-guest" /srv/odr-guest & pids+=("$!")
aws s3 cp --only-show-errors "$ARTIFACTS/$KERNEL" /srv/vmlinux & pids+=("$!")
if [ -z "$ROOTFS_IMAGE" ]; then
  (set -o pipefail; aws s3 cp --only-show-errors "$ARTIFACTS/$ROOTFS" - | zstd -d -q -T0 --sparse -o /srv/rootfs.ext4 -f) & pids+=("$!")
elif [ -z "$arch_problem" ]; then
  # The release's archive and its sum; a failure here refuses the pool below instead of failing the bootstrap.
  rfs="$ARTIFACTS/rootfs/$ROOTFS_IMAGE/rootfs.ext4.zst"
  (aws s3 cp --only-show-errors "$rfs" /srv/rootfs.ext4.zst || rm -f /srv/rootfs.ext4.zst) &
  rfs_pid=$!
  (aws s3 cp --only-show-errors "$rfs.sha256" /srv/rootfs.ext4.zst.sha256 2>/dev/null || rm -f /srv/rootfs.ext4.zst.sha256) &
  rfs_sha_pid=$!
fi
# Sandbox templates: "name path" per line, from the config's templates (none on most hosts).
templates=$(python3 -c 'import json,re,sys
for n,t in (json.load(open(sys.argv[1])).get("templates") or {}).items():
  assert re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}",n) and re.fullmatch(r"/srv/templates/[a-z0-9-]+\.ext4",t["rootfs"]), n
  print(n,t["rootfs"])' /etc/odr/hostd.json)
[ -z "$templates" ] || install -d /srv/templates
# A template's version names the base of its sandboxes' stored chains: a host with the store (sandboxApi.stored) uploads
# none of their checkpoints without it, so it tries the version again on a transient failure; any other host tries once.
vtries=1
python3 -c 'import json,sys
c=json.load(open(sys.argv[1]))
sys.exit(0 if ((c.get("sandboxApi") or {}).get("stored") or {}).get("bucket") else 1)' /etc/odr/hostd.json 2>/dev/null && vtries=4
# A template that cannot be downloaded is left out, not fatal: the daemon starts without it (and logs it), so one
# missing template never takes the host, and the CI pools on it, down. Each disk is fetched once, under its own name
# (template_key), however many templates boot from it.
tpids=() tnames=()
# The disks first, so a failure listing them stops the bootstrap (set -e) instead of silently fetching none.
template_paths=$(template_disks "$templates")
while read -r path; do
  [ -n "$path" ] || continue
  key=$(template_key "$path")
  # The image's release's template when it published one (checked against its sha256), else the fixed path; then its
  # content version from the same place, when there is one (hosts report it in hello).
  (
    set -o pipefail
    fetch_artifact "templates/$key.ext4.zst" "$TEMPLATES/$key.ext4.zst" "$path.zst"
    vkey="$TEMPLATES/$key.ext4.version"
    [ "$FETCHED_FROM" = "$ARTIFACTS" ] || vkey="templates/$key.ext4.version"
    # With the store, a transient failure is tried again (a release that published no version costs a few seconds).
    for try in $(seq 1 "$vtries"); do
      aws s3 cp --only-show-errors "$FETCHED_FROM/$vkey" "$path.version" 2>/dev/null && break
      rm -f "$path.version"
      [ "$try" = "$vtries" ] || sleep "$try"
    done
    zstd -d -q -T0 --sparse "$path.zst" -o "$path" -f
    rm -f "$path.zst"
  ) & tpids+=("$!"); tnames+=("$key $path")
done <<< "$template_paths"
for pid in "${pids[@]}"; do wait "$pid" || { echo "bootstrap: an artifact download failed"; exit 1; }; done
for i in "${!tpids[@]}"; do
  if ! wait "${tpids[$i]}"; then
    read -r key path <<< "${tnames[$i]}"
    names=$(awk -v p="$path" '$2 == p { printf "%s%s", s, $1; s = " " }' <<< "$templates")
    echo "bootstrap: error: template disk $key (templates: $names) could not be fetched (from the image's release or $ARTIFACTS/$TEMPLATES/$key.ext4.zst); the host starts without them"
    rm -f "$path" "$path.zst" "$path.zst.part" "$path.zst.err" "$path.version"
  fi
done
chmod 0755 /usr/local/bin/odr-hostd
# The architecture a root file system is built for, from its /usr/bin/bash (ELF e_machine): x64, arm64 or unknown.
rootfs_arch() {
  local m e
  m=$(mktemp -d)
  # noload: a read-only look never replays the file system's journal.
  mount -o loop,ro,noload "$1" "$m" 2>/dev/null || { rmdir "$m"; echo unknown; return; }
  # A symlink would be read through the host's own root, not the file system's: it says nothing.
  e=""
  [ -L "$m/usr/bin/bash" ] || e=$(od -An -tx1 -j18 -N2 "$m/usr/bin/bash" 2>/dev/null | tr -d ' \n')
  umount "$m" && rmdir "$m"
  case "$e" in 3e00) echo x64 ;; b700) echo arm64 ;; *) echo unknown ;; esac
}
if [ -n "$ROOTFS_IMAGE" ]; then
  [ -z "${rfs_pid:-}" ] || wait "$rfs_pid" || true
  [ -z "${rfs_sha_pid:-}" ] || wait "$rfs_sha_pid" || true
  want=$(tr -d '[:space:]' < /srv/rootfs.ext4.zst.sha256 2>/dev/null || true)
  got=""
  [ ! -s /srv/rootfs.ext4.zst ] || got=$(sha256sum /srv/rootfs.ext4.zst | cut -d' ' -f1)
  problem=""
  if [ -n "$arch_problem" ]; then
    problem=$arch_problem
  elif [ -z "$got" ]; then
    problem="no root file system published for $ROOTFS_IMAGE"
  elif [[ ! $want =~ ^[0-9a-f]{64}$ ]]; then
    problem="no sha256 published for $ROOTFS_IMAGE"
  elif [ "$got" != "$want" ]; then
    problem="sha256 $got does not match the published $want"
  elif ! zstd -d -q -T0 --sparse /srv/rootfs.ext4.zst -o /srv/rootfs.ext4 -f; then
    problem="the archive does not decompress"
  else
    built_for=$(rootfs_arch /srv/rootfs.ext4)
    [ "$built_for" = "$HOST_ARCH" ] || problem="the root file system of $ROOTFS_IMAGE is built for $built_for; this host is $HOST_ARCH"
  fi
  rm -f /srv/rootfs.ext4.zst /srv/rootfs.ext4.zst.sha256
  if [ -n "$problem" ]; then
    rm -f /srv/rootfs.ext4
    echo "bootstrap: pool refused: $problem"
  else
    echo "bootstrap: root file system of $ROOTFS_IMAGE, sha256 $got"
  fi
  # The daemon reports the check in hello and boots no size golden unless it passed.
  python3 - /etc/odr/hostd.json "$ROOTFS_IMAGE" "$got" "$problem" <<'PY'
import json, sys
path, image, sha, problem = sys.argv[1:5]
c = json.load(open(path))
c["goldenImage"] = {"image": image, "sha256": sha, "verified": not problem, **({"problem": problem} if problem else {})}
json.dump(c, open(path, "w"))
PY
fi
mark artifacts

# The guest agents ship separately from the image, so agent fixes need no image rebuild. blink-guest, when the
# artifacts carry it, is templates' data-plane agent (files, processes, ports and terminals over the mux; the template's
# init starts it) and job VMs' fan-out agent (its unit in the root file system starts it only in a VM booted with
# blink.fanout, which odr-hostd adds only where jobs may fan out).
if fetch_artifact bin/blink-guest "$BIN/blink-guest" /srv/blink-guest 2>/dev/null; then
  chmod 0755 /srv/blink-guest
fi
fanout_off=""
[ -f /srv/blink-guest ] || fanout_off="the artifacts have no usable bin/blink-guest"
# blink-store keeps a paused sandbox's state in the object store, so it survives this host (host/internal/stored,
# issue 70). Optional: a host that cannot fetch it, or whose checksum does not match, logs an error and starts without
# it; only a host with stored state turned on then refuses to serve stored state, and it still launches.
if fetch_optional bin/blink-store "$BIN/blink-store" /usr/local/bin/blink-store.new 2>/dev/null; then
  chmod 0755 /usr/local/bin/blink-store.new
  mv -f /usr/local/bin/blink-store.new /usr/local/bin/blink-store
else
  echo "bootstrap: error: no usable bin/blink-store; this host starts without stored state"
fi
# shellcheck disable=SC2086 # one template disk per word
templates_need_agent /srv/blink-guest $template_paths
# shellcheck disable=SC2086 # one template disk per word, each once
for disk in /srv/rootfs.ext4 $template_paths; do
  [ -f "$disk" ] || continue # a template the download left out, or a pool root file system refused above
  m=$(mktemp -d)
  mount -o loop "$disk" "$m"
  install -D -m 0755 /srv/odr-guest "$m/usr/local/bin/odr-guest"
  if [ -f /srv/blink-guest ]; then
    install -D -m 0755 /srv/blink-guest "$m/usr/local/bin/blink-guest"
  fi
  if [ "$disk" = /srv/rootfs.ext4 ] && [ -z "$fanout_off" ] && [ ! -f "$m/etc/systemd/system/blink-guest.service" ]; then
    fanout_off="the root file system has no blink-guest unit (an image built before it)"
  fi
  # A fan-out shard is a copy of the job VM. odr-guest starts the job's runner in its own cgroup, so the job VM's
  # agent freezes that cgroup before the snapshot and a shard kills it still frozen, then the named processes and
  # their descendants, and unmounts the runner's registration (its tmpfs), before its network opens (engine/mux/SPEC.md section 5.6); otherwise the shard's copy of the
  # runner goes on with the job and reports it to GitHub.
  if [ "$disk" = /srv/rootfs.ext4 ]; then
    install -d -m 0755 "$m/etc/odr"
    printf '%s\n' /system.slice/odr-guest.service odr-guest Runner.Listener Runner.Worker 'umount /run/odr-runner' > "$m/etc/odr/shard-stop"
  fi
  umount "$m" && rmdir "$m"
done
# Without the agent a job's `blink-guest fanout` has nothing to run it: the host keeps fan-out off and says why.
if [ -n "$fanout_off" ]; then
  echo "bootstrap: fan-out off: $fanout_off"
  python3 -c 'import json,sys
p=sys.argv[1]; c=json.load(open(p)); c["fanoutMax"]=-1; json.dump(c,open(p,"w"))' /etc/odr/hostd.json
fi
# What the image's release gave this host, refusals included: the daemon reports it in hello, and the controller fails
# /health?deep=1, alerts and holds launches for that image when any file was refused.
if [ -n "$RELEASE_IMAGE" ]; then
  release_config /etc/odr/hostd.json
  [ ! -s "$RELEASE_PROBLEMS_FILE" ] || echo "bootstrap: the release's refused files are reported in hello"
fi
rm -f "$RELEASE_PROBLEMS_FILE"
mark guest-agent

cat > /etc/systemd/system/odr-hostd.service <<'UNIT'
[Unit]
Description=ondemand-runners pool host
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/odr-hostd serve --config /etc/odr/hostd.json
# The VMs' cgroups are outside this unit's: a disk cap the daemon raised for a checkpoint or a wake must not outlive it,
# whatever stopped it (a no-op on a host that is not jailed).
ExecStopPost=/usr/local/bin/odr-hostd reset-caps --config /etc/odr/hostd.json
Restart=on-failure
RestartSec=2
LimitNOFILE=1048576
# The kernel's kill of one VM (in this unit's cgroup) must not stop the daemon and with it every sandbox and job.
OOMPolicy=continue
# A planned stop moves every sandbox it can to local first (sbx.DefaultStopBudget, 100 s, plus 30 s for moves under
# way) before the daemon exits. SIGTERM goes to the daemon only (KillMode=mixed): the VMs are its children in this
# unit's cgroup, and a VM that stopped with it could not be paused and saved; whatever is left gets SIGKILL at 150 s.
KillMode=mixed
TimeoutStopSec=150

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now odr-hostd.service
mark started

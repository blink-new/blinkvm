#!/bin/bash
# Turns a container image into a sandbox template's root filesystem: the image's files, a small init that mounts the
# basics and runs the guest agent, the egress proxy's CA hook, the VPC's DNS resolver and the runner user. Hosts install
# the guest agents in it before its first boot, so agent fixes need no rebuild. The one copy of these steps:
# image/microvm/template-from-image.sh (the default template) and the template builds of POST /v1/templates
# (sandbox/agent/internal/host/build.go, which embeds this file) both run it.
#
#   [ODR_ROOTFS_FREE_MIB=<MiB>] template-rootfs.sh <image reference> <output .ext4>
#
# ODR_ROOTFS_FREE_MIB sizes the disk for that much free space, as df shows it to a user who is not root (the default
# template asks for 20480: E2B's 20 GB); without it the disk is the files plus a third and 512 MiB (team templates).
# Either way the file is sparse: its free space is holes, which hosts keep (zstd --sparse, reflinks), so a bigger disk
# costs nothing until a guest writes into it.
# Needs Docker and e2fsprogs (mkfs.ext4 -d), as root.
set -euo pipefail
ref=${1:?image reference}
out=${2:?output .ext4}
work=$(mktemp -d)
cid=""
# Container names the caller can remove even if this script is killed first (build.go sets ODR_ROOTFS_CONTAINERS).
names=${ODR_ROOTFS_CONTAINERS:-odr-rootfs-$$-${RANDOM}}
asm="$names-assemble"
unpack="$names-unpack"
trap 'docker rm -f "$unpack" "$asm" >/dev/null 2>&1 || true; rm -rf "$work"; [ -z "$cid" ] || docker rm -f "$cid" >/dev/null' EXIT
cid=$(docker create --name "$names-export" "$ref")
# The image's environment and working directory (build.go writes them), for the init to start the agents with.
if [ -n "${ODR_IMAGE_ENV:-}" ] && [ -f "$ODR_IMAGE_ENV" ]; then
  cp "$ODR_IMAGE_ENV" "$work/image.env"
  for x in user workdir home; do
    if [ -f "${ODR_IMAGE_ENV%.env}.$x" ]; then cp "${ODR_IMAGE_ENV%.env}.$x" "$work/image.$x"; fi
  done
fi
# The default image keeps /tmp on its disk (ODR_ROOTFS_TMP_ON_DISK=1, template-from-image.sh): the assembly reads it here.
if [ "${ODR_ROOTFS_TMP_ON_DISK:-}" = 1 ]; then : > "$work/tmp-on-disk"; fi
# The image is unpacked and our files written inside throwaway containers with no network, never on this machine: an
# image may hold absolute symlinks (/etc -> /etc), which there resolve inside that container. mkfs.ext4 -d and du copy
# and count symlinks without following them. Its files stream from the export straight into the unpacking, so they are
# on the disk once, not also as an archive.
cat > "$work/assemble.sh" <<'ASSEMBLE'
set -eu
r=/w/root
nl='
'
rm -f "$r/.dockerenv"

# Every directory written into must lead inside the image, checked one component at a time before anything there
# changes: a link among them (a nested one, or one made relative below) must resolve inside it, and a dangling one is
# refused. The files written are replaced whole below (a link there, even a dangling one such as /etc/resolv.conf, is
# removed, and a hard link is broken).
inside() {
  p=""
  for c in $(echo "$1" | tr '/' ' '); do
    p="${p:+$p/}$c"
    if [ -L "$r/$p" ]; then
      [ -e "$r/$p" ] || { echo "the image's /$p is a dangling link" >&2; return 1; }
      case "$(realpath "$r/$p")" in "$r" | "$r"/*) ;; *) echo "the image's /$p leads outside it" >&2; return 1 ;; esac
    fi
  done
}
# The directories written into are the image's: an absolute link among them (/sbin -> /usr/sbin) is made relative,
# so it resolves inside the image here as it will in the VM, and anything but a directory or such a link is replaced.
for d in etc sbin usr usr/local usr/local/bin; do
  parent=$(dirname "$d")
  [ "$parent" = . ] || inside "$parent" || exit 1
  p="$r/$d"
  if [ -L "$p" ]; then
    t=$(readlink "$p"; echo .) # read exactly: a target with a line break is not taken in pieces
    t=${t%.}
    t=${t%"$nl"}
    case "$t" in *"$nl"*) echo "the image's /$d links to a name with a line break" >&2; exit 1 ;; esac
    case "$t" in
      /*)
        # Made relative from where the link sits; one under a parent that is itself a link would point elsewhere
        # once rewritten, so such an image stays on machines.
        q=""
        for c in $(dirname "$d" | tr '/' ' '); do
          [ "$c" = . ] && continue
          q="${q:+$q/}$c"
          if [ -L "$r/$q" ]; then echo "the image's /$d is a link under the link /$q: it runs on machines" >&2; exit 1; fi
        done
        up=$(dirname "$d" | sed -e 's|^\.$||' -e 's|[^/][^/]*|..|g')
        o=$(stat -c %u:%g "$p")
        ln -sfn "${up:+$up/}${t#/}" "$p"
        chown -h "$o" "$p" # the rewritten link keeps the image's owner
        ;;
    esac
  elif [ -e "$p" ] && [ ! -d "$p" ]; then
    rm -rf "$p"
  fi
done
# odr_init_tmp_on_disk <init>: takes the /tmp tmpfs out of a written init and opens /dev/fuse after /dev/pts is
# mounted (ODR_ROOTFS_TMP_ON_DISK, below). It fails, changing nothing, when the init lacks either line it edits.
odr_init_tmp_on_disk() {
  grep -qx '  mount -t tmpfs tmpfs /tmp' "$1" || return 1
  grep -qx 'mkdir -p /dev/pts && mount -t devpts devpts /dev/pts' "$1" || return 1
  awk '
    $0 == "  mount -t tmpfs tmpfs /tmp" { next }
    { print }
    $0 == "mkdir -p /dev/pts && mount -t devpts devpts /dev/pts" {
      print "[ ! -c /dev/fuse ] || chmod 0666 /dev/fuse 2>/dev/null || true"
    }
  ' "$1" > "$1.tmp" && cat "$1.tmp" > "$1" && rm -f "$1.tmp"
}
# The init mounts fresh file systems on these: one the image makes a link would be mounted where the link leads,
# hiding what the image keeps there, so such an image stays on machines. A team's image keeps its own /tmp and /run on
# its disk, as its container does (hard links and all), so only the built-in template gets fresh ones there.
for d in tmp run proc sys dev; do
  if [ -L "$r/$d" ]; then echo "the image's /$d is a link: it runs on machines" >&2; exit 1; fi
done
# /tmp and /run must be directories: the init mounts on them, or a team's agents write in them (/run/blink, the CA
# hook's), as its container's are.
for d in tmp run; do
  if [ -e "$r/$d" ] && [ ! -d "$r/$d" ]; then echo "the image's /$d is not a directory: it runs on machines" >&2; exit 1; fi
done
runner_home=home/runner
[ ! -f /w/image.user ] || runner_home="" # a team's image gets no runner (below)
for d in etc etc/odr sbin usr/local/bin root tmp run proc sys dev $runner_home; do
  inside "$d" || exit 1
done
# The files written below replace whatever the image has there, made anew: a link, a FIFO or a device would otherwise
# be followed or block the writes, and a hard link would carry one file's contents into another.
for f in sbin/odr-init usr/local/bin/blink-trust-ca etc/resolv.conf etc/odr/image.env etc/odr/groups etc/odr/no-golden-start; do rm -rf "$r/$f"; done
# in_image /path: the path inside the image that /path names when the VM boots, following links as it would (an
# absolute link from the image's root). It fails past 40 links, or on a link whose target holds a line break (it is
# not read in pieces). It sets masked=1 when the way there passes through a directory the init mounts empty.
in_image() {
  rest=${1#"${1%%[!/]*}"}
  cur=""
  hops=0
  masked=0
  while [ -n "$rest" ]; do
    c=${rest%%/*}
    case "$rest" in */*) rest=${rest#*/} ;; *) rest="" ;; esac
    case "$c" in "" | .) continue ;; ..) cur=${cur%/*}; continue ;; esac
    if [ -L "$r$cur/$c" ]; then
      hops=$((hops + 1))
      [ "$hops" -le 40 ] || return 1
      t=$(readlink "$r$cur/$c"; echo .)
      t=${t%.}
      t=${t%"$nl"}
      case "$t" in *"$nl"*) return 1 ;; esac
      case "$t" in /*) cur="" rest="${t#/}${rest:+/$rest}" ;; *) rest="$t${rest:+/$rest}" ;; esac
    else
      cur="$cur/$c"
      case "$cur" in /proc | /proc/* | /sys | /sys/* | /dev | /dev/*) masked=1 ;; esac
      if [ ! -f /w/image.env ]; then
        case "$cur" in /tmp | /tmp/* | /run | /run/*) masked=1 ;; esac
      fi
    fi
  done
  printf '%s\n' "${cur:-/}"
}
# The accounts: the image's own, read where its links lead inside it (a merged-/usr image links /etc/passwd), and
# written whole into a fresh file, so neither a link, a hard link nor a directory of the same name is followed. One
# whose link leads nowhere, or to anything but a file, cannot be read as the image means it: the image stays on
# machines.
for f in etc/passwd etc/group; do
  p=$(in_image "/$f") || { echo "the image's /$f cannot be followed (too many links, or one with a line break)" >&2; exit 1; }
  t=$(mktemp "$r/etc/.odr.XXXXXX")
  if [ -f "$r$p" ] && [ ! -L "$r$p" ]; then
    cat "$r$p" > "$t"
  elif [ -e "$r$p" ] || [ -L "$r/$f" ]; then
    echo "the image's /$f is not a file it can read" >&2
    exit 1
  fi
  rm -rf "$r/$f"
  mv -f "$t" "$r/$f"
  chmod 0644 "$r/$f"
done
# Commands run as uid 0 and gid 0 on a microVM: the image's user and group (USER, build.go keeps only root's) must
# resolve to them in its own accounts, or it would run otherwise on a machine and stays there.
# is_zero n: n is a number, and 0 (00 too, as a runtime parses an id).
is_zero() {
  case "$1" in "" | *[!0-9]*) return 1 ;; esac
  [ "$1" -eq 0 ] 2>/dev/null
}
# The accounts are read as a container's runtime reads them only when every id in them is a plain number: one written
# otherwise (+0, 00, a NIS line) could be read differently there, so such an image stays on machines.
# They are read from private copies outside the image (the image's own files stay as they are). A container's runtime
# trims each line of white space (CR, tab, space and Unicode spaces) and the guest agents read them as they are, so a
# line that starts or ends with white space or a byte past ASCII could be read two ways: such an image stays on
# machines.
for f in passwd group; do
  if LC_ALL=C tr '\200-\377' '\001' < "$r/etc/$f" | LC_ALL=C awk '/^[[:space:]]|[[:space:]]$/ ||
      substr($0, 1, 1) == "\001" || substr($0, length($0), 1) == "\001" { b = 1 } END { exit !b }'; then
    echo "the image's /etc/$f has a line that starts or ends with white space or past ASCII: it runs on machines" >&2
    exit 1
  fi
  cp "$r/etc/$f" "/w/acct.$f"
done
if [ -f /w/image.user ]; then
  # An id must be a plain number below 2^32 - 1 (the largest is no id).
  if awk -F: 'function bad(x) { return x !~ /^(0|[1-9][0-9]*)$/ || length(x) > 10 || (length(x) == 10 && x >= "4294967295") }
      NF && (bad($3) || bad($4)) { b = 1 } END { exit !b }' /w/acct.passwd ||
    awk -F: 'function bad(x) { return x !~ /^(0|[1-9][0-9]*)$/ || length(x) > 10 || (length(x) == 10 && x >= "4294967295") }
      NF && bad($3) { b = 1 } END { exit !b }' /w/acct.group; then
    echo "the image's accounts hold an id that is not a plain number of a valid size: it runs on machines" >&2
    exit 1
  fi
fi
if [ -f /w/image.user ]; then
  u=$(cat /w/image.user)
  user=${u%%:*}
  group=""
  case "$u" in *:*) group=${u#*:} ;; esac
  # A name must be in the image's accounts, as a machine's container needs it to be.
  if [ "$user" = root ]; then
    id=$(awk -F: '$1 == "root" { print $3; exit }' /w/acct.passwd)
    is_zero "$id" || { echo "the image's root user is uid '$id': it runs on machines" >&2; exit 1; }
  fi
  if [ -n "$group" ]; then
    g=$group
    if [ "$group" = root ]; then
      g=$(awk -F: '$1 == "root" { print $3; exit }' /w/acct.group)
      [ -n "$g" ] || { echo "the image has no root group: it runs on machines" >&2; exit 1; }
    fi
  elif [ "$user" = root ]; then
    g=$(awk -F: '$1 == "root" { print $4; exit }' /w/acct.passwd)
  else
    g=$(awk -F: '$3 ~ /^[0-9]+$/ && $3 + 0 == 0 { print $4; exit }' /w/acct.passwd)
  fi
  [ -z "$g" ] || is_zero "$g" || { echo "the image's commands would run with group $g: it runs on machines" >&2; exit 1; }
  # The groups the agents take on at start, as a machine's runtime gives a container's process: the primary one (0,
  # checked above) and, unless USER names a group itself, every group the image's accounts make its user a member of.
  echo 0 > /w/image.groups
  if [ -z "$group" ]; then
    name=$(awk -F: '$3 == "0" { print $1; exit }' /w/acct.passwd)
    [ "$user" = root ] && name=root
    if [ -n "$name" ]; then
      awk -F: -v n="$name" '{ k = split($4, m, ","); for (i = 1; i <= k; i++) if (m[i] == n) { print $3; break } }' /w/acct.group >> /w/image.groups
    fi
  fi
  sort -un /w/image.groups | paste -sd, - > /w/image.groups.sorted && mv -f /w/image.groups.sorted /w/image.groups
fi
# HOME as a machine's container has it: the image's own, else its user's home in its accounts (root's, /root).
# (image.home says the image sets a HOME of its own.) The account is the one its commands run as: root by name, or
# uid 0; with none, /, as a container's runtime has it.
if [ -f /w/image.env ] && [ ! -s /w/image.home ]; then
  # By uid, parsed as a number, as a container's runtime looks it up (USER root was checked to be uid 0 above): the
  # first such account's home as it is, even empty; / only when there is none.
  line=$(awk -F: '$3 ~ /^[0-9]+$/ && $3 + 0 == 0 { print "x" $6; exit }' /w/acct.passwd)
  if [ -n "$line" ]; then h=${line#x}; else h=/; fi
  printf "export HOME='%s'\n" "$(printf '%s' "$h" | sed "s/'/'\\\\''/g")" >> /w/image.env
fi
# What is written into these must stay in sight at boot: one whose way passes through a directory the init mounts
# over would hide it (the init itself, the accounts, the environment), so such an image stays on machines.
for d in etc etc/odr sbin usr/local/bin; do
  in_image "/$d" > /dev/null || { echo "the image's /$d cannot be followed" >&2; exit 1; }
  if [ "$masked" = 1 ]; then echo "the image's /$d leads where a microVM mounts over it: it runs on machines" >&2; exit 1; fi
done
# The image's working directory must not lie where the init mounts an empty file system, wherever its links lead.
if [ -s /w/image.workdir ]; then
  in_image "$(cat /w/image.workdir)" > /dev/null || { echo "the image's WORKDIR cannot be followed" >&2; exit 1; }
  in_image "$(cat /w/image.workdir)" > /w/workdir.resolved
  if [ "$masked" = 1 ]; then
    echo "the image's WORKDIR is reached through a directory a microVM mounts empty: it runs on machines" >&2
    exit 1
  fi
fi

# The first process: the image has no init of its own. The host boots the template with init=/sbin/odr-init.
install -d "$r/sbin" "$r/usr/local/bin" "$r/root" "$r/proc" "$r/sys" "$r/dev"
# /tmp and /run as a container has them: the image's own as they are, else made (sticky and open for /tmp).
[ -e "$r/tmp" ] || install -d -m 1777 "$r/tmp"
[ -e "$r/run" ] || install -d -m 0755 "$r/run"
cat > "$r/sbin/odr-init" <<'INIT'
#!/bin/sh
# odr-init-features: golden-start-marker
# (The host reads this line before it boots a public template's first-create golden: an init with it skips the golden
# start below when the host wrote /etc/odr/no-golden-start, so that golden holds no service and each sandbox's create
# starts the template's own afresh.)
mount -t proc proc /proc
mount -t sysfs sys /sys
# cgroup v2, delegated, as a container host has it: dockerd and k3s need it. A boot never fails for it.
mkdir -p /sys/fs/cgroup 2>/dev/null
mount -t cgroup2 -o nsdelegate cgroup2 /sys/fs/cgroup 2>/dev/null || true
mount -t devtmpfs dev /dev 2>/dev/null
# Standard stdio/fd links (as udev and container runtimes create): bash <(...) and tools like `nft -f -` open them.
[ -e /dev/fd ] || [ -L /dev/fd ] || ln -s /proc/self/fd /dev/fd 2>/dev/null || true
[ -e /dev/stdin ] || [ -L /dev/stdin ] || ln -s /proc/self/fd/0 /dev/stdin 2>/dev/null || true
[ -e /dev/stdout ] || [ -L /dev/stdout ] || ln -s /proc/self/fd/1 /dev/stdout 2>/dev/null || true
[ -e /dev/stderr ] || [ -L /dev/stderr ] || ln -s /proc/self/fd/2 /dev/stderr 2>/dev/null || true
mkdir -p /dev/pts && mount -t devpts devpts /dev/pts
# Shared memory, as a container has it (Chrome needs it): a tmpfs of at most half the guest's memory.
mkdir -p /dev/shm && mount -t tmpfs -o mode=1777,nosuid,nodev shm /dev/shm
# A team's image (POST /v1/templates) keeps its own /tmp and /run on its disk, as its container does; the built-in
# template gets fresh ones in memory.
if [ ! -f /etc/odr/image.env ]; then
  mount -t tmpfs tmpfs /tmp
  mount -t tmpfs tmpfs /run
fi
hostname sandbox
# The image's environment and working directory, as its container would have them (POST /v1/templates builds): read
# first in a subshell, so a file this shell cannot take (it would stop the init) is left out and the agents still start.
if [ -f /etc/odr/image.env ] && (. /etc/odr/image.env) >/dev/null 2>&1; then . /etc/odr/image.env; fi
# A working directory it cannot enter starts no agent: the template is never ready, rather than running elsewhere.
if [ -n "${ODR_IMAGE_WORKDIR:-}" ] && ! cd "$ODR_IMAGE_WORKDIR"; then
  echo "odr-init: cannot enter the image's working directory" > /dev/console
  while :; do sleep 3600; done
fi
# A template's start command (E2B's Template.build start and ready commands, which the front door writes as
# /etc/e2b/start) runs once while its golden boots, with no network and the template's environment, so every sandbox
# made from the golden starts with it running and ready, as on E2B, and the hook run on each create finds it so
# (/run/e2b-golden-started says it was ready here). It gets the open-file limit the guest agent gives the commands it
# starts (the create's hook runs through it). At most 125 s by the clock (/proc/uptime), killed past it: the hook's own
# ready loop gives up after 120 s of tries, longer when each try waits (a dev server's first compile in a small guest
# takes a minute), and the golden's boot has 3 minutes in all. Timed here, with no helper process that could outlive
# the hook (busybox timeout's watcher does, and would be taken for the service). Every sandbox made from the golden
# resumes what started here with the same in-process state, random generators included (VMGenID reseeds only the
# kernel's): /run/e2b-golden-boot, there only while it starts, tells a service to make nothing a sandbox must not share
# (the code-interpreter server then makes its kernels on first use, in each sandbox; it asks its /envs helper,
# e2b-envs.py, for a create's variables, as it asks E2B's envd).
# A first-create golden (/etc/odr/no-golden-start, which the host writes and the build strips from any image) starts no
# service: every team's first create starts from it, and a service started once would hold the same random state and
# in-process secrets in each of them.
if [ -x /etc/e2b/start ] && [ ! -e /etc/odr/no-golden-start ] && command -v setsid >/dev/null 2>&1; then
  : > /run/e2b-golden-boot
  (ulimit -n 65536 2>/dev/null; exec setsid /etc/e2b/start) >/dev/null 2>&1 < /dev/null &
  # The hook, in its own session (setsid made it, its leader this pid): what runs in that session is the hook's, never
  # its service (the hook starts that in a session of its own).
  odr_hook=$!
  if sleep 0.1 2>/dev/null; then odr_step=0.1 odr_max=1250; else odr_step=1 odr_max=125; fi
  odr_n=0
  # By the clock, so a slow sleep (a loaded guest) does not stretch it past the golden's boot deadline; by the count of
  # sleeps where /proc/uptime cannot be read.
  odr_end=
  read -r odr_now _ 2>/dev/null < /proc/uptime && odr_end=$((${odr_now%%.*} + 125))
  odr_left() {
    if [ -n "$odr_end" ] && read -r odr_now _ 2>/dev/null < /proc/uptime; then
      [ "${odr_now%%.*}" -lt "$odr_end" ]
    else
      [ "$odr_n" -lt "$odr_max" ]
    fi
  }
  # Running while its /proc entry is there and no zombie (this init reaps it only while it waits on a command).
  odr_running() {
    read -r odr_st 2>/dev/null < "/proc/$odr_hook/stat" || return 1
    odr_st=${odr_st##*) }
    [ "${odr_st%% *}" != Z ]
  }
  while odr_running && odr_left; do
    sleep "$odr_step"
    odr_n=$((odr_n + 1))
  done
  odr_left || kill -9 "$odr_hook" 2>/dev/null
  if wait "$odr_hook"; then
    # Ready, and the service is the pid file's process while it lives (not a zombie) a second after. When that is gone
    # (the start command daemonized or backgrounded its server, or its service ended offline), what is left is not known
    # to be its service (a helper it started may outlive a service that failed offline): everything it started is
    # stopped, as on a timeout below, and the create's hook starts it afresh, with the network.
    sleep 1
    odr_svc=$(cat /run/e2b-start.pid 2>/dev/null)
    case "$odr_svc" in '' | *[!0-9]*) odr_svc=$(cat /run/blinkvm-start.pid 2>/dev/null) ;; esac
    case "$odr_svc" in '' | *[!0-9]*) odr_svc=0 ;; esac
    odr_st=''
    [ "$odr_svc" = 0 ] || read -r odr_st 2>/dev/null < "/proc/$odr_svc/stat" || odr_st=''
    odr_st=${odr_st##*) }
    if [ -n "$odr_st" ] && [ "${odr_st%% *}" != Z ]; then
      : > /run/e2b-golden-started
    else
      kill -9 -1 2>/dev/null
      sleep 1
      rm -f /run/e2b-start.pid /run/blinkvm-start.pid
    fi
  else
    # Not ready in time (it needs the network): stopped with all it started, for the create's hook to start it afresh.
    # This init is the first process and no agent runs yet, so every other process is the hook's, its service's, or one
    # they started (su starts a non-root user's command in a session of its own). The pid file goes, so none of them,
    # reaped while this init waits on sleep or left a zombie (busybox's sleep runs in the shell), is taken for running.
    kill -9 -1 2>/dev/null
    sleep 1
    rm -f /run/e2b-start.pid /run/blinkvm-start.pid
  fi
  rm -f /run/e2b-golden-boot
  unset -f odr_running odr_left
  unset odr_hook odr_step odr_max odr_n odr_svc odr_st odr_end odr_now
fi
# The data-plane agent (files, ports, terminals over the mux), when the host installed it; the control agent last.
# Started as the init's own child (a list run in the background would be a subshell in bash), which odr-guest, once it
# is this process, waits on and starts again whenever it ends (issue 1299).
if [ -x /usr/local/bin/blink-guest ]; then /usr/local/bin/blink-guest & fi
exec /usr/local/bin/odr-guest
INIT
chmod 0755 "$r/sbin/odr-init"
# /w/tmp-on-disk (ODR_ROOTFS_TMP_ON_DISK=1: the default image, image.json tmpOnDisk): /tmp stays on the disk, as a container's and
# E2B's are, so a clone and its node_modules there take the disk's room, never the guest's memory, which a tmpfs would
# take from its processes until the OOM killer stops them; and /dev/fuse is open to every account, as udev's rule
# makes it (fusermount3 is set-uid and checks each mount). Every other template's init stays as above, byte for byte.
if [ -f /w/tmp-on-disk ]; then
  odr_init_tmp_on_disk "$r/sbin/odr-init" || { echo "the init has no /tmp tmpfs or /dev/pts line to edit" >&2; exit 1; }
fi
if [ -f /w/image.env ]; then
  install -d "$r/etc/odr"
  cp /w/image.env "$r/etc/odr/image.env"
  if [ -s /w/image.groups ]; then cp /w/image.groups "$r/etc/odr/groups"; fi
  chmod 0644 "$r/etc/odr/image.env"
fi
# A relative link that climbs out of the image would have put it elsewhere: such an image cannot boot.
case "$(realpath "$r/sbin/odr-init")" in "$r"/*) ;; *) echo "the image's /sbin leads outside it" >&2; exit 1 ;; esac
# Guest CA trust hook for the host secret egress proxy (issue 59): accepts ONLY a public
# CERTIFICATE PEM on stdin, installs it in /run/blink/, builds a combined CA bundle, updates the
# system trust store when available, and writes /etc/profile.d/blink-egress-ca.sh.
cat > "$r/usr/local/bin/blink-trust-ca" <<'TRUSTCA'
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
chmod 0755 "$r/usr/local/bin/blink-trust-ca"
# The VPC's resolver, as in the runner root filesystem; the kernel's ip= argument sets the address but not DNS.
rm -f "$r/etc/resolv.conf"
printf 'nameserver 169.254.169.253\noptions timeout:1 attempts:2\n' > "$r/etc/resolv.conf"
# The guest agent runs a built-in template's commands as the runner user. A team's image runs them as root, as on a
# machine, and keeps exactly the accounts it has: a runner it never defined is no user there either.
if [ ! -f /w/image.user ]; then
  grep -q '^runner:' "$r/etc/passwd" || echo "runner:x:1001:1001:runner:/home/runner:/bin/sh" >> "$r/etc/passwd"
  grep -q '^runner:' "$r/etc/group" || echo "runner:x:1001:" >> "$r/etc/group"
  install -d -o 1001 -g 1001 "$r/home/runner"
fi

# A third more than the files, and 512 MiB, free for the sandbox's own writes.
ASSEMBLE
# GNU tar unpacks it: it keeps each entry's numeric owner, mode, times and file capabilities (security.capability, which
# docker export writes as a PAX record), symlinks included. busybox tar made every symlink root's and dropped every
# capability (ping's cap_net_raw), so a build's `chown -R user:user` left its links root-owned.
mkdir "$work/root"
docker export "$cid" | docker run -i --rm --name "$unpack" --network none --user 0 -v "$work":/w \
  "${TEMPLATE_UNPACK_IMAGE:-debian:bookworm-20261123-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e}" timeout "${ODR_ASSEMBLE_SECONDS:-3600}" \
  tar --numeric-owner --same-owner --same-permissions --xattrs --xattrs-include='*' -x -C /w/root -f -
docker rm -f "$cid" >/dev/null
cid=""
docker run --rm --name "$asm" --network none --user 0 -v "$work":/w \
  "${TEMPLATE_ASSEMBLE_IMAGE:-busybox:1.36.1}" timeout "${ODR_ASSEMBLE_SECONDS:-3600}" sh /w/assemble.sh
# A build's machine needs the image no more once it is unpacked (build.go sets this): its disk is the root
# filesystem's now.
if [ "${ODR_ROOTFS_DROP_IMAGE:-}" = 1 ]; then docker image rm -f "$ref" >/dev/null 2>&1 || true; fi
r=$work/root
used=$(du -sm "$r" | cut -f1)
if [ -n "${ODR_ROOTFS_DISK_MIB:-}" ]; then
  # An exact disk size (the default image's, image.json diskMiB): hosts charge a running sandbox its disk's apparent
  # size, so a new version that adds files keeps the size, and the free space gives way, never the host's room.
  case "$ODR_ROOTFS_DISK_MIB" in "" | *[!0-9]*) echo "ODR_ROOTFS_DISK_MIB must be a number of MiB" >&2; exit 1 ;; esac
  size=$ODR_ROOTFS_DISK_MIB
  base=$(( (used + 128) * 100 / 92 ))
  if [ "$base" -gt "$size" ]; then echo "the files need ${base} MiB, more than ODR_ROOTFS_DISK_MIB" >&2; exit 1; fi
elif [ -n "${ODR_ROOTFS_FREE_MIB:-}" ]; then
  case "$ODR_ROOTFS_FREE_MIB" in "" | *[!0-9]*) echo "ODR_ROOTFS_FREE_MIB must be a number of MiB" >&2; exit 1 ;; esac
  # The files and the free space, and what ext4 keeps of a disk that size: 5% reserved for root, about 1.6% of inode
  # tables (one 256-byte inode per 16 KiB) and the journal (128 MiB from 16 GiB), so df shows about the free space asked.
  size=$(( (used + ODR_ROOTFS_FREE_MIB + 128) * 100 / 92 ))
  # The least that holds the files: a disk asked past 64 GiB is cut to 64 GiB when they fit, and mkfs says if not.
  base=$(( (used + 128) * 100 / 92 ))
else
  # A third more than the files, and 512 MiB, free for the sandbox's own writes; a team's image 1 GiB more, for what its
  # /tmp and /run take on its disk (a container's do), which were in memory before. Hosts keep it sparse.
  extra=0
  [ ! -f "$work/image.env" ] || extra=1024
  base=$(( used * 13 / 10 + 512 ))
  size=$(( base + extra ))
fi
# Never past the 64 GiB hosts take (build.go maxRootfsBytes) for that room alone: a tree that fits keeps fitting.
max=65536
if [ "$size" -gt "$max" ] && [ "$base" -le "$max" ]; then size=$max; fi
rm -f "$out"
# The inode tables and the journal are zeroed here, not by the guest: the file system is marked as having zeroed them,
# so a guest's kernel never writes them into every clone's disk (lazy init would, from each clone's first boot). mke2fs
# zeroes them as allocated extents; a sparse copy makes them holes, so the disk holds only what is in use.
mkfs.ext4 -q -E lazy_itable_init=0,lazy_journal_init=0 -d "$r" -L root "$out" "${size}M"
if cp --sparse=always "$out" "$out.sparse" 2>/dev/null; then mv -f "$out.sparse" "$out"; else rm -f "$out.sparse"; fi
free=""
if command -v dumpe2fs >/dev/null 2>&1; then
  free=$(dumpe2fs -h "$out" 2>/dev/null | awk -F: '
    $1 == "Free blocks" { f = $2 } $1 == "Reserved block count" { r = $2 } $1 == "Block size" { b = $2 }
    END { if (b) printf "%d", (f - r) * b / 1048576 }')
fi
echo "template $ref: a ${size} MiB disk in $out, ${used} MiB of files${free:+, $free MiB free}"

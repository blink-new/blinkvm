#!/bin/bash
# Checks, without booting it, that a guest root filesystem runs these services with no watchdog (issue 549):
# systemd-journald, systemd-udevd and systemd-logind by default, or the services named after the root. A wake moves the
# guest's clocks forward by the time the VM was paused, so a watchdog shorter than the pause fires on the wake.
#
# A service's WatchdogSec is the last one systemd applies: its unit file first, then its drop-ins, sorted by file name
# whichever directory holds them. The drop-ins are the *.conf files in <unit>.d/, in the dash-prefix directories
# (systemd-.service.d/ for systemd-journald.service) and in the type-wide service.d/. Of files with the same name, only
# one counts: the one in the most specific of those directories, and among directories equally specific, the first of
# /etc, /run, /usr/local/lib, /usr/lib and /lib (as systemd's drop-in lookup orders them). A service with no unit file,
# or no WatchdogSec anywhere, has no watchdog: a sandbox template's root filesystem, which runs no service manager,
# passes. Prints each service's value and exits 1 when one is set and not 0.
#
#   check-watchdog.sh <root> [service...]
set -uo pipefail
root=${1:?root filesystem directory}
root=${root%/}
shift
[ $# -gt 0 ] || set -- systemd-journald systemd-udevd systemd-logind
dirs=(etc/systemd/system run/systemd/system usr/local/lib/systemd/system usr/lib/systemd/system lib/systemd/system)

# The last "WatchdogSec=" in a file's [Service] section, or nothing.
last_watchdog() {
  awk '/^\[/ { s = ($0 == "[Service]") } s && /^[ \t]*WatchdogSec[ \t]*=/ { sub(/^[^=]*=[ \t]*/, ""); v = $0 } END { if (v != "") print v }' "$1"
}

bad=0
for svc in "$@"; do
  unit=$svc.service
  value="" from="" unit_file=""
  # The unit file: the first directory that has it.
  for d in "${dirs[@]}"; do
    if [ -f "$root/$d/$unit" ]; then
      unit_file=/$d/$unit
      v=$(last_watchdog "$root/$d/$unit")
      [ -z "$v" ] || { value=$v from=/$d/$unit; }
      break
    fi
  done
  # The drop-in directories that apply, most specific first: the unit's own, each dash prefix of its name (longest
  # first), then the type-wide one.
  names=("$unit.d")
  stem=$svc
  while [[ $stem == *-* ]]; do
    stem=${stem%-*}
    names+=("$stem-.service.d")
  done
  names+=(service.d)
  seen="/" confs=()
  for n in "${names[@]}"; do
    for d in "${dirs[@]}"; do
      for f in "$root/$d/$n"/*.conf; do
        [ -f "$f" ] || continue
        b=${f##*/}
        [[ $seen == *"/$b/"* ]] && continue
        seen="$seen$b/"
        confs+=("$b"$'\t'"$f")
      done
    done
  done
  if [ ${#confs[@]} -gt 0 ]; then
    while IFS=$'\t' read -r _ f; do
      v=$(last_watchdog "$f")
      [ -z "$v" ] || { value=$v from=${f#"$root"}; }
    done < <(printf '%s\n' "${confs[@]}" | LC_ALL=C sort -t $'\t' -k1,1)
  fi
  if [ -z "${value:-}" ]; then
    echo "$unit: no watchdog (${unit_file:-no unit file})"
  elif [ "$value" = 0 ]; then
    echo "$unit: WatchdogSec=0 ($from)"
  else
    echo "$unit: WatchdogSec=$value ($from)"
    bad=1
  fi
done
exit $bad

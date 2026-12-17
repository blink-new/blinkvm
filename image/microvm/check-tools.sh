#!/bin/bash
# Checks that a root filesystem has every tool a job finds on the per-job machine (tools.txt), without running
# anything inside it: commands are looked up on the PATH in its /etc/environment, symlinks are followed inside the
# root. Prints each missing entry and exits 1 if any is missing.
#
#   check-tools.sh <root> [tools file, default tools.txt beside this script]
#
# ARCH (default: this machine's, from uname -m) picks the architecture-limited entries.
set -uo pipefail

root=${1:?root filesystem directory}
list=${2:-"$(cd "$(dirname "$0")" && pwd)/tools.txt"}
arch=${ARCH:-$(uname -m)}
root=${root%/}

# resolve PATH: follows symlinks inside the root (an absolute target is taken relative to the root) and sets
# resolved to the final path as seen from outside, or to nothing when a link leads nowhere. No subshell per lookup.
resolved=""
resolve() {
  local p=$1 hops=0 t
  resolved=""
  while [ -L "$root$p" ] && [ $hops -lt 40 ]; do
    t=$(readlink "$root$p")
    case $t in
      /*) p=$t ;;
      *) p=${p%/*}/$t ;;
    esac
    hops=$((hops + 1))
  done
  if [ -e "$root$p" ]; then resolved=$root$p; fi
}

path_dirs=$(sed -n 's/^PATH="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$root/etc/environment" 2>/dev/null | tail -1)
[ -n "$path_dirs" ] || path_dirs=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

IFS=: read -ra dirs <<< "$path_dirs"
has_cmd() {
  local d
  for d in "${dirs[@]}"; do
    [ -n "$d" ] || continue
    resolve "$d/$1"
    if [ -n "$resolved" ] && [ -f "$resolved" ] && [ -x "$resolved" ]; then
      return 0
    fi
  done
  return 1
}

has_path() {
  compgen -G "$root$1" > /dev/null
}

missing=0
while read -r kind name only _; do
  case $kind in '' | '#'*) continue ;; esac
  [ -z "${only:-}" ] || [ "$only" = "$arch" ] || continue
  case $kind in
    cmd) has_cmd "$name" || { echo "missing: $name (not on the job's PATH)"; missing=$((missing + 1)); } ;;
    path) has_path "$name" || { echo "missing: $name"; missing=$((missing + 1)); } ;;
    *) echo "unknown entry: $kind $name" >&2; exit 2 ;;
  esac
done < "$list"
if [ $missing -gt 0 ]; then
  echo "$missing of the per-job machine's tools are missing from $root"
  exit 1
fi
echo "every per-job machine tool is in $root"

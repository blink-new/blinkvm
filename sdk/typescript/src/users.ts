/**
 * The user a `Sandbox` call that names none acts as: the sandbox's default user, as BlinkVM's E2B-compatible API and
 * E2B's envd take it. That is the template's final user, which its build records in /etc/e2b/user, matched to the
 * image's /etc/passwd; else E2B's `user`, made on first use when the image has no such account (with the
 * controller's own ENSURE_USER). The SDK reads the two files through the files API: their bytes come back as they
 * are (exec output is masked for secrets), a key with only the `read` scope can read them, and no shell runs.
 * probeAccountOf follows the controller's PROBE (src/frontdoors/e2b/control.ts) rule for rule;
 * test/sdk-default-user.test.ts runs PROBE itself in sh over the same files to keep the two the same. The native
 * client (`blinkvm/native`) and the REST API keep root as their default.
 */

/** E2B's default user. */
export const E2B_DEFAULT_USER = "user";

/** Where a template's build writes its final user. */
export const USER_FILE = "/etc/e2b/user";
/** The image's accounts. */
export const PASSWD_FILE = "/etc/passwd";

/** The controller's ENSURE_USER: makes the user `$1` (uid 1000 when free, a home, passwordless sudo with sudo). */
export const ENSURE_E2B_USER = `set -e
u="$1"
if id -u "$u" >/dev/null 2>&1; then exit 0; fi
uid="-u 1000"; awk -F: '$3 == 1000 { f = 1 } END { exit !f }' /etc/passwd 2>/dev/null && uid=""
if command -v useradd >/dev/null 2>&1; then useradd -m -s /bin/bash $uid "$u" 2>/dev/null || useradd -m -s /bin/bash "$u" 2>/dev/null || useradd -m "$u"
else adduser -D $uid "$u" 2>/dev/null || adduser -D "$u"; fi
h="/home/$u"; mkdir -p "$h"; chown "$u:$(id -gn "$u")" "$h"
if command -v sudo >/dev/null 2>&1; then
  for g in sudo wheel; do if grep -q "^$g:" /etc/group; then usermod -aG "$g" "$u" 2>/dev/null || addgroup "$u" "$g" 2>/dev/null || true; break; fi; done
  mkdir -p /etc/sudoers.d; echo "$u ALL=(ALL:ALL) NOPASSWD: ALL" > "/etc/sudoers.d/e2b-$u"; chmod 440 "/etc/sudoers.d/e2b-$u"
fi`;

/**
 * The first two lines the controller's PROBE prints for these files: the template's final user and its home as
 * /etc/passwd names them, or two empty lines when the marker names no user or the image has no account for it.
 * `marker` is /etc/e2b/user's text (null: there is none); `passwd` is /etc/passwd's. PROBE's own rules: the
 * marker's first line as it is (`IFS= read -r`); a number loses its leading zeros (one digit stays); the first
 * passwd line whose name (field 1) or uid (field 3) is that word gives the name and the home (field 6).
 */
export function probeAccountOf(marker: string | null, passwd: string): string {
  let u = marker === null ? "" : (marker.split("\n")[0] as string);
  if (!u) return "\n";
  if (/^[0-9]+$/.test(u)) u = u.replace(/^0+(?=.)/, "");
  for (const line of passwd.split("\n")) {
    const f = line.split(":");
    if (f[0] === u || f[2] === u) return `${f[0]}\n${f[5] ?? ""}`;
  }
  return "\n";
}

/** A name a template's final user may be used as: an account name or a numeric id (the controller's validUser). */
function validUser(u: string): boolean {
  return /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}\$?$/.test(u);
}

/**
 * The default user PROBE's output names, by the controller's rules (control.ts probedUser): the template's final
 * user, else E2B's `user` (no user named, no account for it, or a name or home the rules refuse).
 */
export function probedUser(probed: string): string {
  const [user = "", home = ""] = probed.split("\n");
  if (!user || !validUser(user) || !/^\/[^\n]*$/.test(home)) return E2B_DEFAULT_USER;
  return user;
}

/** Exit code of a FS_PRELUDE script whose user is not an account yet (the controller's NO_USER). */
const NO_USER = 67;

/**
 * The controller's FS_PRELUDE (src/frontdoors/e2b/sandbox.ts): a file script run as root for the user that is its last
 * argument; `mkdirs` makes a folder and its missing parents, each the user's, and `own` gives a path to the user.
 */
export const FS_PRELUDE = `eval "u=\\\${$#}"
[ "$u" = root ] || id -u "$u" >/dev/null 2>&1 || { echo "unknown user $u" >&2; exit ${NO_USER}; }
own() { [ "$u" = root ] || chown "$u:" "$1" 2>/dev/null || chown "$u" "$1"; }
mkdirs() {
  [ -d "$1" ] && return 0
  mkdirs "$(dirname -- "$1")" || return 1
  mkdir -- "$1" 2>/dev/null || [ -d "$1" ] || return 1
  own "$1"
}
`;

/** The controller's MKDIRS (src/frontdoors/e2b/files.ts): `$1` and its missing parents made, each the user's. */
export const MKDIRS_AS_OWNER = `mkdirs "$1" || { echo "cannot create directory '$1'" >&2; exit 13; }`;

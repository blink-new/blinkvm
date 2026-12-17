// Package jail confines each VMM process: its own unprivileged user, a private root directory that holds only the
// files that VM needs, its own PID, IPC and UTS namespaces, the network namespace of its slot (or none), a cgroup with
// limits, resource limits, and no capabilities. The VMM installs its own seccomp filter at start.
//
// A jail is built once per slot and reused by the slot's next VM, so a clone pays only for the files it adds (its
// disk, links to the memory image) and for starting the process. Three kinds exist so the benchmark can compare them:
//
//   - KindRoot: the VMM runs as root in the slot's namespace (today's design, kept only as the baseline).
//   - KindJailer: the VMM's own jailer binary applies the confinement at every start.
//   - KindNative: the daemon applies the same confinement itself when it creates the process (clone3 into the cgroup,
//     chroot, new namespaces, setuid), with the device nodes and the cgroup already in place.
//
// Identity: a jail's user is unique to its slot, so no VM can open another VM's disk, sockets or process. Its group is
// the trust domain's, so it can read that domain's memory images and nothing else.
package jail

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Kind says how a VMM process is confined.
type Kind string

const (
	KindRoot   Kind = "root"
	KindJailer Kind = "jailer"
	KindNative Kind = "native"
)

// ParseKind checks a kind name.
func ParseKind(s string) (Kind, error) {
	switch k := Kind(s); k {
	case KindRoot, KindJailer, KindNative:
		return k, nil
	}
	return "", fmt.Errorf("unknown jail kind %q (root, jailer or native)", s)
}

// Config is shared by every jail on a host.
type Config struct {
	Kind Kind
	// VMM is the VMM binary. It is copied once per trust domain into Root, so VMs of different domains never share
	// its pages; keep Root on the same file system so the copy is cheap.
	VMM string
	// Jailer is the VMM's jailer binary (KindJailer only).
	Jailer string
	// Root holds every jail: <Root>/<binary name>/<id>/root, the layout the jailer uses.
	Root string
	// Cgroup is the parent cgroup (v2) of every VM's cgroup, relative to /sys/fs/cgroup.
	Cgroup string
	// CgroupFS is the cgroup v2 mount, /sys/fs/cgroup by default.
	CgroupFS string
	// FirstUID is the user of slot 0; slot i runs as FirstUID+i.
	FirstUID int
	// NoFile caps the VMM's open files; FileSize caps the size of any file it creates.
	NoFile   int
	FileSize int64
	// JailerCgroup lets the jailer create the VM's cgroup and move itself into it at every start (KindJailer). The
	// move costs about 15 ms on a nested host (bench/isolation), so by default the daemon creates the cgroup once per
	// slot and starts the jailer inside it (clone3 with CLONE_INTO_CGROUP), and the jailer sets no cgroup.
	JailerCgroup bool
	// ReadOnlyRoot makes the native jail root (/) and vols/ directory root-owned mode 0555 so a compromised VMM can
	// open vols/vol<i> for block I/O but can never rename, unlink, symlink, or swap any component along the volume
	// backing path. VMM-writable sockets (api.sock, v.sock) live under run/ (owned by vmUID:teamGID, mode 0700).
	ReadOnlyRoot bool
}

// Limits are one VM's cgroup values, as file name and value ("memory.max" = "2415919104").
type Limits map[string]string

// Jail is one slot's confinement.
type Jail struct {
	cfg    Config
	ID     string
	Slot   int
	UID    int
	GID    int
	Dir    string // the jail's root as the host sees it
	NetNS  string // network namespace path; "" runs in the host's
	Cgroup string // the VM's cgroup directory; "" when the kind sets none
	limits Limits
	mu     sync.Mutex
	placed []placed
	// quotaProj is the XFS quota project the VM's own files are charged to (0: no disk quota).
	quotaProj uint32
}

type placed struct {
	path  string
	mount bool
}

func (c Config) withDefaults() Config {
	if c.CgroupFS == "" {
		c.CgroupFS = "/sys/fs/cgroup"
	}
	if c.Cgroup == "" {
		c.Cgroup = "odr"
	}
	if c.FirstUID == 0 {
		c.FirstUID = 900000
	}
	if c.NoFile == 0 {
		c.NoFile = 2048
	}
	return c
}

// DomainCgroup is the cgroup of trust domain gid: it holds the domain's VMs, its image worker and its checkpoints in
// progress, under one memory limit.
func DomainCgroup(c Config, gid int) string {
	c = c.withDefaults()
	return filepath.Join(c.CgroupFS, c.Cgroup, "d"+strconv.Itoa(gid))
}

// ID names slot i's jail.
func ID(slot int) string { return "vm" + strconv.Itoa(slot) }

// Dir is where the jailer puts jail id's root under base for the given VMM binary.
func Dir(base, vmm, id string) string {
	return filepath.Join(base, filepath.Base(vmm), id, "root")
}

// sortedLimits renders limits in a stable order.
func sortedLimits(l Limits) []string {
	keys := make([]string, 0, len(l))
	for k := range l {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+l[k])
	}
	return out
}

// JailerArgs is the jailer's command line for this jail; vmmArgs go to the VMM.
func (j *Jail) JailerArgs(vmmArgs ...string) []string {
	args := []string{
		j.cfg.Jailer,
		"--id", j.ID,
		"--exec-file", j.cfg.VMM,
		"--uid", strconv.Itoa(j.UID),
		"--gid", strconv.Itoa(j.GID),
		"--chroot-base-dir", j.cfg.Root,
		"--resource-limit", "no-file=" + strconv.Itoa(j.cfg.NoFile),
	}
	if j.cfg.FileSize > 0 {
		args = append(args, "--resource-limit", "fsize="+strconv.FormatInt(j.cfg.FileSize, 10))
	}
	if j.NetNS != "" {
		args = append(args, "--netns", j.NetNS)
	}
	if j.cfg.JailerCgroup && len(j.limits) > 0 {
		args = append(args, "--cgroup-version", "2", "--parent-cgroup", j.cfg.Cgroup)
		for _, kv := range sortedLimits(j.limits) {
			args = append(args, "--cgroup", kv)
		}
	}
	return append(append(args, "--"), vmmArgs...)
}

// HostPath is where a path inside the jail (absolute, as the VMM sees it) is on the host.
func (j *Jail) HostPath(inside string) string {
	return filepath.Join(j.Dir, filepath.Clean("/"+inside))
}

// errInside is returned when a name would leave the jail.
var errInside = errors.New("jail: a placed file name must be a plain name inside the jail")

func cleanName(name string) (string, error) {
	c := filepath.Clean("/" + name)
	if c == "/" || strings.Contains(name, "..") {
		return "", errInside
	}
	return c, nil
}

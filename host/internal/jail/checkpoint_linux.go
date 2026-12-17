//go:build linux

package jail

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// A jailed VM's checkpoints (architecture section 4.13 on a shared host). While the VM exists they live inside its
// jail, in ckpt/<name>/, on its slot's quota, and the jail's wipe removes them. The VMM writes the state and the memory
// diff there itself; everything else the daemon does as root, only through descriptors it opened, never through a
// path the VMM could have changed: the VMM owns its jail's root, so it can rename any entry there and leave links.
//
// A checkpoint kept after its VM ends (a local sandbox) moves out of the jail into its trust domain's directory,
// <Root>/local/d<gid>/, on the domain's quota project and under the domain's limit, because the slot and its project
// go to the next VM. Beside it the daemon writes <entry>.json, its record of whose checkpoint it is; a daemon that
// restarts adopts a kept checkpoint from that record and its own map of trust domains (AdoptCheckpoint), never from
// anything inside the checkpoint.

// Checkpoint is one checkpoint directory, held open by the daemon. Its descriptor stays valid when the directory is
// renamed (moved out of the jail), so Path always names the same directory.
type Checkpoint struct {
	Name   string // the directory's name in ckpt/
	Inside string // the directory as the VMM names it (VMMPath)
	GID    int    // the trust domain it was taken in
	uid    int    // the jail's user, which owns the directory while the VMM writes into it
	mu     sync.Mutex
	dir    *os.File // the checkpoint directory
	parent *os.File // the directory that holds it: the jail's ckpt/, then the domain's local directory
	entry  string   // its name in parent
	kept   bool     // moved out of the jail
	ours   map[fileID]bool
	sealed bool  // the directory is root's: only the daemon can add to it
	bytes  int64 // what it holds on disk, counted against its domain while kept
	tmpfs  bool  // true when backed by a transient per-checkpoint tmpfs mount in parent
}

// keptBook counts each trust domain's bytes in kept checkpoints. Root is exempt from XFS quotas when it changes a file's
// project, so the domain's limit is enforced here, when a checkpoint is kept; the project's limit stays behind it.
var (
	keptMu   sync.Mutex
	keptBook = map[int]int64{}
)

// fileID names an inode.
type fileID struct{ dev, ino uint64 }

func idOf(st *unix.Stat_t) fileID { return fileID{uint64(st.Dev), uint64(st.Ino)} }

// ckptDir is the folder of a jail that holds its VM's checkpoints.
const ckptDir = "ckpt"

// LocalDir is where trust domain gid's checkpoints that outlived their VMs are kept.
func LocalDir(c Config, gid int) string {
	c = c.withDefaults()
	return filepath.Join(c.Root, "local", "d"+strconv.Itoa(gid))
}

// DomainProject is the XFS quota project of trust domain gid's kept checkpoints: 300000 + (gid − firstDomain), clear
// of the slots' projects (100000 + slot). 0 when gid is not a domain of a shared host whose domains start at
// firstDomain.
func DomainProject(gid, firstDomain int) uint32 {
	if firstDomain <= 0 || gid < firstDomain || gid-firstDomain >= 100000 {
		return 0
	}
	return uint32(300000 + gid - firstDomain)
}

// DomainQuota caps what trust domain's project proj may hold in kept checkpoints. The limit is written once per
// project and value, on the file system of the jails' root.
func DomainQuota(c Config, proj uint32, bytes int64) error {
	if proj == 0 || bytes <= 0 {
		return errors.New("a kept checkpoint needs its domain's project and a limit")
	}
	return projectLimit(c.withDefaults().Root, proj, bytes)
}

// LocalRoot holds every trust domain's kept checkpoints (LocalDir).
func LocalRoot(c Config) string { return filepath.Join(c.withDefaults().Root, "local") }

// RecordSuffix names a kept checkpoint's record beside it: <entry>.json.
const RecordSuffix = ".json"

// Config returns the host's jail configuration with its defaults.
func (j *Jail) Config() Config { return j.cfg.withDefaults() }

// QuotaProject is the XFS quota project the VM's files are charged to (0: none).
func (j *Jail) QuotaProject() uint32 { return j.quotaProj }

// Populated reports whether any process is still in the VM's cgroup (true when it has none to read).
func (j *Jail) Populated() bool {
	if j.Cgroup == "" {
		return true
	}
	b, err := os.ReadFile(filepath.Join(j.Cgroup, "cgroup.events"))
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "populated" {
			return f[1] != "0"
		}
	}
	return true
}

// openRoot opens the jail's root directory. Its path is made only of directories root owns, so the VMM cannot move it.
func (j *Jail) openRoot() (int, error) {
	return unix.Open(j.Dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
}

// beneath opens name below dirfd without following any link and without leaving dirfd.
func beneath(dirfd int, name string, flags int) (int, error) {
	return unix.Openat2(dirfd, name, &unix.OpenHow{
		Flags:   uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
}

// OpenFile opens a regular file inside the jail for reading (a path as the jail lays it out, such as rootfs.ext4 or
// image/base.mem), refusing links and anything outside the jail.
//   - A file at the jail's root must be the VM's own (its user's, one name): the VMM can rename anything there,
//     including the domain's VMM binary.
//   - A file further down must sit in a directory root owns, which the VMM cannot write, and belong to the VM's user
//     with one name, or to root with the root group or the domain's.
func (j *Jail) OpenFile(inside string) (*os.File, error) {
	name := strings.TrimPrefix(filepath.Clean("/"+inside), "/")
	if name == "" {
		return nil, errInside
	}
	root, err := j.openRoot()
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	dirfd, base := root, name
	if d := filepath.Dir(name); d != "." {
		pfd, err := beneath(root, d, unix.O_RDONLY|unix.O_DIRECTORY)
		if err != nil {
			return nil, fmt.Errorf("open %s in the jail: %w", d, err)
		}
		defer unix.Close(pfd)
		var st unix.Stat_t
		if err := unix.Fstat(pfd, &st); err != nil {
			return nil, err
		}
		if st.Uid != 0 || st.Mode&0o022 != 0 {
			return nil, fmt.Errorf("%s in the jail is not root's own directory", d)
		}
		dirfd, base = pfd, filepath.Base(name)
	}
	fd, err := unix.Openat(dirfd, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open %s in the jail: %w", name, err)
	}
	f := os.NewFile(uintptr(fd), filepath.Join(j.Dir, name))
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		f.Close()
		return nil, err
	}
	err = j.trusted(&st)
	if err == nil && dirfd == root && int(st.Uid) != j.UID {
		err = errors.New("a file at the jail's root that is not the VM's")
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("%s in the jail: %w", name, err)
	}
	return f, nil
}

// trusted checks a file found in the jail before the daemon reads it.
func (j *Jail) trusted(st *unix.Stat_t) error {
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFREG:
		return errors.New("not a regular file")
	case int(st.Uid) == j.UID && st.Nlink != 1:
		return errors.New("a file of the VM's with more than one name")
	case int(st.Uid) != j.UID && (st.Uid != 0 || (st.Gid != 0 && int(st.Gid) != j.GID)):
		return fmt.Errorf("owned by %d:%d, neither the VM's nor root's", st.Uid, st.Gid)
	}
	return nil
}

// NewCheckpoint creates the empty checkpoint directory ckpt/<name> for the VMM to write into: owned by the jail's
// user, and handing down the slot's quota project so the VMM's writes count against the slot.
func (j *Jail) NewCheckpoint(name string) (*Checkpoint, error) {
	if !ServableName(name) {
		return nil, fmt.Errorf("checkpoint name %q is not one a served checkpoint can have (ServableName)", name)
	}
	// A VMM could otherwise replace a file of ours with a hard link to one it may not read.
	if b, err := os.ReadFile("/proc/sys/fs/protected_hardlinks"); err != nil || strings.TrimSpace(string(b)) != "1" {
		return nil, errors.New("jailed checkpoints need fs.protected_hardlinks = 1")
	}
	root, err := j.openRoot()
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	if err := unix.Mkdirat(root, ckptDir, 0o711); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	pfd, err := beneath(root, ckptDir, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	parent := os.NewFile(uintptr(pfd), filepath.Join(j.Dir, ckptDir))
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
		parent.Close()
		return nil, fmt.Errorf("the jail's %s/ is not root's own (%v)", ckptDir, err)
	}
	if err := unix.Mkdirat(pfd, name, 0o700); err != nil {
		parent.Close()
		return nil, fmt.Errorf("checkpoint %s: %w", name, err)
	}
	c := &Checkpoint{Name: name, Inside: j.VMMPath(ckptDir + "/" + name), GID: j.GID, uid: j.UID, parent: parent,
		entry: name, ours: map[fileID]bool{}}
	dfd, err := beneath(pfd, name, unix.O_RDONLY|unix.O_DIRECTORY)
	if err == nil {
		c.dir = os.NewFile(uintptr(dfd), filepath.Join(j.Dir, ckptDir, name))
		err = unix.Fchown(dfd, j.UID, j.GID)
	}
	if err == nil && j.quotaProj != 0 {
		err = setProjectFd(uintptr(dfd), j.quotaProj, true)
	}
	if err != nil {
		_ = c.Remove()
		return nil, fmt.Errorf("checkpoint %s: %w", name, err)
	}
	return c, nil
}

// NewTmpfsCheckpoint creates ckpt/<name> backed by a bounded, per-checkpoint tmpfs mount owned by the jail's user,
// so a golden snapshot writes its memory file in RAM instead of thrashing the disk before compaction. Callers must
// call Remove once the snapshot has been copied out; tmpfs checkpoints cannot be kept.
func (j *Jail) NewTmpfsCheckpoint(name string, sizeBytes int64) (*Checkpoint, error) {
	if !ServableName(name) {
		return nil, fmt.Errorf("checkpoint name %q is not one a served checkpoint can have (ServableName)", name)
	}
	if sizeBytes <= 0 {
		return nil, errors.New("tmpfs checkpoint needs a positive size")
	}
	if b, err := os.ReadFile("/proc/sys/fs/protected_hardlinks"); err != nil || strings.TrimSpace(string(b)) != "1" {
		return nil, errors.New("jailed checkpoints need fs.protected_hardlinks = 1")
	}
	root, err := j.openRoot()
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	if err := unix.Mkdirat(root, ckptDir, 0o711); err != nil && !errors.Is(err, unix.EEXIST) {
		return nil, err
	}
	pfd, err := beneath(root, ckptDir, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return nil, err
	}
	parent := os.NewFile(uintptr(pfd), filepath.Join(j.Dir, ckptDir))
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
		parent.Close()
		return nil, fmt.Errorf("the jail's %s/ is not root's own (%v)", ckptDir, err)
	}
	if err := unix.Mkdirat(pfd, name, 0o700); err != nil {
		parent.Close()
		return nil, fmt.Errorf("checkpoint %s: %w", name, err)
	}
	// Mount through the verified root-owned parent descriptor (never through VMM-owned j.Dir).
	fdTarget := filepath.Join(fdPath(parent), name)
	opts := fmt.Sprintf("size=%d,mode=0700,uid=%d,gid=%d", sizeBytes, j.UID, j.GID)
	if err := unix.Mount("tmpfs", fdTarget, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, opts); err != nil {
		_ = unix.Unlinkat(pfd, name, unix.AT_REMOVEDIR)
		parent.Close()
		return nil, fmt.Errorf("mount tmpfs checkpoint %s: %w", name, err)
	}
	c := &Checkpoint{Name: name, Inside: j.VMMPath(ckptDir + "/" + name), GID: j.GID, uid: j.UID, parent: parent,
		entry: name, ours: map[fileID]bool{}, tmpfs: true}
	// RESOLVE_NO_XDEV is intentionally omitted here because name is the tmpfs we just mounted.
	dfd, err := unix.Openat2(pfd, name, &unix.OpenHow{
		Flags:   uint64(unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC),
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err == nil {
		c.dir = os.NewFile(uintptr(dfd), filepath.Join(j.Dir, ckptDir, name))
		var fsSt unix.Statfs_t
		if err = unix.Fstatfs(dfd, &fsSt); err == nil && fsSt.Type != unix.TMPFS_MAGIC {
			err = fmt.Errorf("checkpoint %s is not tmpfs (magic 0x%x)", name, fsSt.Type)
		}
	}
	if err != nil {
		_ = c.Remove()
		return nil, fmt.Errorf("checkpoint %s: %w", name, err)
	}
	return c, nil
}

// Path names the checkpoint directory wherever it is now ("" once closed). It is valid only while the checkpoint is
// open: use Dup for anything that outlives a call.
// CheckpointAt holds folder name under dir as a checkpoint of trust domain gid, as NewCheckpoint leaves one in a jail's
// ckpt/, without the jail's checks that need root: so a test running as its own user keeps and removes checkpoints
// through the real Keep and Remove (kept_invariant_test.go).
func CheckpointAt(dir, name string, gid int) (*Checkpoint, error) {
	pfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dfd, err := unix.Openat(pfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		unix.Close(pfd)
		return nil, err
	}
	return &Checkpoint{Name: name, GID: gid, parent: os.NewFile(uintptr(pfd), dir), entry: name,
		dir: os.NewFile(uintptr(dfd), filepath.Join(dir, name))}, nil
}

// Entry is the name Keep gave the checkpoint in its domain's folder ("" before a keep).
func (c *Checkpoint) Entry() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.kept {
		return ""
	}
	return c.entry
}

func (c *Checkpoint) Path() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dir == nil {
		return ""
	}
	return fdPath(c.dir)
}

func fdPath(f *os.File) string { return "/proc/self/fd/" + strconv.Itoa(int(f.Fd())) }

// Dup returns a descriptor of its own for the checkpoint directory, and the path that names it, for a wake that must
// not lose the directory to a concurrent Close. The caller closes it.
func (c *Checkpoint) Dup() (*os.File, string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dir == nil {
		return nil, "", errors.New("the checkpoint was removed with its VM")
	}
	fd, err := unix.FcntlInt(c.dir.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, "", err
	}
	f := os.NewFile(uintptr(fd), c.dir.Name())
	return f, fdPath(f), nil
}

// Kept reports whether the checkpoint left its jail for the domain's directory.
func (c *Checkpoint) Kept() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.kept
}

// Create makes a new file in the checkpoint directory, refusing one that exists. Seal accepts it as the daemon's.
func (c *Checkpoint) Create(name string) (*os.File, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dir == nil {
		return nil, errors.New("the checkpoint is closed")
	}
	fd, err := unix.Openat(int(c.dir.Fd()), name, unix.O_CREAT|unix.O_EXCL|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create %s in the checkpoint: %w", name, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, err
	}
	c.ours[idOf(&st)] = true
	return os.NewFile(uintptr(fd), filepath.Join(c.dir.Name(), name)), nil
}

// Seal ends the VMM's access: the directory becomes root's, readable by the domain, and every file in it root's with
// mode 0440 and no access lists. It keeps only regular files with one name, under a name in names, that the daemon
// created or the jail's user did (the VMM writing its snapshot), and on a later seal root's files written since; anything else, such as a link or a root-owned file
// the VMM renamed in (the domain's VMM binary), is removed, never changed, and reported. Seal may run again after the
// daemon adds files. It does not take back a descriptor the VMM opened before it: the checkpoint's files are read
// only by VMs of the same trust domain.
func (c *Checkpoint) Seal(names ...string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dir == nil {
		return errors.New("the checkpoint is closed")
	}
	dfd := int(c.dir.Fd())
	if err := unix.Fchown(dfd, 0, c.GID); err != nil {
		return err
	}
	if err := unix.Fchmod(dfd, 0o750); err != nil {
		return err
	}
	dropACLs(dfd, true)
	// What is in the directory now may be the VMM's; whatever appears after this seal can only be the daemon's.
	wasSealed := c.sealed
	defer func() { c.sealed = true }()
	allowed := map[string]bool{}
	for _, n := range names {
		allowed[n] = true
	}
	entries, err := readDirFd(dfd)
	if err != nil {
		return err
	}
	var bad []string
	for _, name := range entries {
		var st unix.Stat_t
		err := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			switch {
			case !allowed[name]:
				err = errors.New("not a checkpoint file")
			case st.Mode&unix.S_IFMT != unix.S_IFREG:
				err = errors.New("not a regular file")
			case st.Nlink != 1:
				err = errors.New("more than one name")
			case int(st.Uid) != c.uid && !c.ours[idOf(&st)] && !(wasSealed && st.Uid == 0):
				err = fmt.Errorf("owned by %d and not made by the daemon", st.Uid)
			}
		}
		if err == nil {
			var fd int
			if fd, err = unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
				var now unix.Stat_t
				if err = unix.Fstat(fd, &now); err == nil && idOf(&now) != idOf(&st) {
					err = errors.New("replaced while sealing")
				}
				if err == nil {
					err = unix.Fchown(fd, 0, c.GID)
				}
				if err == nil {
					err = unix.Fchmod(fd, 0o440)
				}
				if err == nil {
					dropACLs(fd, false)
					c.ours[idOf(&now)] = true
				}
				unix.Close(fd)
			}
		}
		if err != nil {
			if unix.Unlinkat(dfd, name, 0) != nil {
				_ = unix.Unlinkat(dfd, name, unix.AT_REMOVEDIR) // a directory planted empty
			}
			bad = append(bad, name+": "+err.Error())
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("checkpoint %s: removed %s", c.Name, strings.Join(bad, "; "))
	}
	return nil
}

// dropACLs removes the POSIX access lists a VMM may have set before a seal, so the owner and mode alone decide.
func dropACLs(fd int, dir bool) {
	_ = unix.Fremovexattr(fd, "system.posix_acl_access")
	if dir {
		_ = unix.Fremovexattr(fd, "system.posix_acl_default")
	}
}

// Keep moves the checkpoint out of its jail into dir (LocalDir) under a name of its own (NewKeptEntry, which Entry
// then reports), with rec beside it as <entry>.json (its key, generation and inode filled in here), if its domain's kept checkpoints stay
// within limit bytes with it (0: no limit). Its folder and files go onto proj, the domain's project, first, while they
// are still in the jail, so a failure leaves nothing charged to the slot outside it; proj 0 is only for a host without
// disk quotas. Call it only after every process of the VM has exited, and remove the checkpoint if it fails. The
// checkpoint stays open at its new place, and its bytes count against the domain until Remove.
func (c *Checkpoint) Keep(dir string, proj uint32, limit int64, rec KeptRecord) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dir == nil {
		return errors.New("the checkpoint is closed")
	}
	if c.tmpfs {
		return errors.New("a tmpfs checkpoint cannot be kept")
	}
	if c.kept {
		return nil
	}
	dfd := int(c.dir.Fd())
	names, err := readDirFd(dfd)
	if err != nil {
		return err
	}
	var size int64
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return err
		}
		size += fileBytes(dfd, name, &st)
	}
	keepGID := rec.GID
	if keepGID == 0 {
		keepGID = c.GID
	}
	keptMu.Lock()
	if limit > 0 && keptBook[keepGID]+size > limit {
		have := keptBook[keepGID]
		keptMu.Unlock()
		return fmt.Errorf("keep checkpoint %s: domain %d holds %d MiB kept, and %d MiB more is past its %d MiB: %w",
			c.Name, keepGID, have>>20, size>>20, limit>>20, unix.EDQUOT)
	}
	keptBook[keepGID] += size // booked now, so two VMs of a domain ending at once cannot both pass
	keptMu.Unlock()
	oldGID := c.GID
	c.GID = keepGID
	c.bytes = size
	var held unix.Stat_t
	if err := unix.Fstat(dfd, &held); err != nil {
		c.unbook()
		c.GID = oldGID
		return err
	}
	rec.GID = keepGID
	rec.Gen, rec.Ino = NextKeptGen(), held.Ino
	entry := NewKeptEntry(rec.GID, rec.VM, rec.Name, rec.Gen)
	rec.Key = entry
	record, err := json.Marshal(rec)
	if err != nil {
		c.unbook()
		c.GID = oldGID
		return err
	}
	if err := c.keepLocked(dfd, names, dir, entry, keepGID, keepGID != oldGID, proj, record); err != nil {
		if !c.kept {
			c.unbook()
			c.GID = oldGID
		}
		return err
	}
	return nil
}

// AdoptCheckpoint takes back a checkpoint a previous daemon kept in dir (LocalDir of gid) as entry, after a restart.
// The caller has checked entry's record against its own map of trust domains; this opens the directory without
// following links, requires it to be root's, and counts its bytes against gid again.
func AdoptCheckpoint(dir, entry string, gid int, allBlocks bool) (*Checkpoint, error) {
	pfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	parent := os.NewFile(uintptr(pfd), dir)
	dfd, err := beneath(pfd, entry, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		parent.Close()
		return nil, err
	}
	d := os.NewFile(uintptr(dfd), filepath.Join(dir, entry))
	var st unix.Stat_t
	err = unix.Fstat(dfd, &st)
	if err == nil && (st.Uid != 0 || st.Mode&0o022 != 0) {
		err = fmt.Errorf("kept checkpoint %s is not root's own", entry)
	}
	var size int64
	if err == nil {
		// Sealed again for its domain, as Seal leaves a checkpoint: a quarantined item an operator restored is root's
		// alone until now. Only plain files with one name are taken; anything else refuses the adoption.
		if err = unix.Fchown(dfd, 0, gid); err == nil {
			err = unix.Fchmod(dfd, 0o750)
		}
		var names []string
		if err == nil {
			names, err = readDirFd(dfd)
		}
		for _, n := range names {
			if err != nil {
				break
			}
			var fst unix.Stat_t
			if err = unix.Fstatat(dfd, n, &fst, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				break
			}
			if fst.Mode&unix.S_IFMT != unix.S_IFREG || fst.Nlink != 1 {
				err = fmt.Errorf("kept checkpoint %s: %s is not a plain file with one name", entry, n)
				break
			}
			var fd int
			if fd, err = unix.Openat(dfd, n, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err != nil {
				break
			}
			if err = unix.Fchown(fd, 0, gid); err == nil {
				err = unix.Fchmod(fd, 0o440)
			}
			unix.Close(fd)
			// An imported checkpoint books every block it holds, as its import did (KeptRecord.AllBlocks).
			if allBlocks {
				size += fst.Blocks * 512
			} else {
				size += fileBytes(dfd, n, &fst)
			}
		}
	}
	if err != nil {
		d.Close()
		parent.Close()
		return nil, err
	}
	keptMu.Lock()
	keptBook[gid] += size
	keptMu.Unlock()
	return &Checkpoint{Name: entry, GID: gid, dir: d, parent: parent, entry: entry, kept: true, ours: map[fileID]bool{},
		bytes: size}, nil
}

func (c *Checkpoint) unbook() {
	keptMu.Lock()
	keptBook[c.GID] -= c.bytes
	keptMu.Unlock()
	c.bytes = 0
}

// keepLocked moves the checkpoint in the order a crash cannot break: the domain's project first (still in the jail),
// then MoveKept: the record, written and synced in the domain's folder, and only then the move. A daemon that restarts
// with the record and no folder finishes the move (FinishKeep); one with neither never told anyone it was kept.
func (c *Checkpoint) keepLocked(dfd int, names []string, dir, entry string, keepGID int, reown bool, proj uint32, record []byte) error {
	for _, name := range names {
		fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		if reown {
			if err := unix.Fchown(fd, 0, keepGID); err != nil {
				unix.Close(fd)
				return fmt.Errorf("chown %s to domain %d: %w", name, keepGID, err)
			}
		}
		if proj != 0 {
			err = setProjectFd(uintptr(fd), proj, false)
		}
		unix.Close(fd)
		if err != nil {
			return fmt.Errorf("charge %s to the domain: %w", name, err)
		}
	}
	if reown {
		if err := unix.Fchown(dfd, 0, keepGID); err != nil {
			return fmt.Errorf("chown checkpoint %s to domain %d: %w", c.Name, keepGID, err)
		}
	}
	if proj != 0 {
		if err := setProjectFd(uintptr(dfd), proj, false); err != nil {
			return fmt.Errorf("charge checkpoint %s to the domain: %w", c.Name, err)
		}
	}
	if err := mkdirSynced(dir); err != nil {
		return err
	}
	nfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	next := os.NewFile(uintptr(nfd), dir)
	moved, err := MoveKept(int(c.parent.Fd()), c.entry, nfd, entry, record)
	if !moved {
		next.Close()
		return fmt.Errorf("keep checkpoint %s: %w", c.Name, err)
	}
	// From here the folder is in the domain's directory: it is kept, whatever fails after, so the caller's Remove of a
	// keep that failed undoes it whole (DeleteKept), never leaving half of one.
	c.parent.Close()
	c.parent, c.entry, c.kept = next, entry, true
	if err != nil {
		return fmt.Errorf("keep checkpoint %s: %w", c.Name, err)
	}
	// The parent descriptor was opened by us, so the entry renamed is ours; check it is the directory we hold.
	var movedSt, held unix.Stat_t
	err = unix.Fstatat(nfd, entry, &movedSt, unix.AT_SYMLINK_NOFOLLOW)
	if err == nil {
		err = unix.Fstat(dfd, &held)
	}
	if err == nil && idOf(&movedSt) != idOf(&held) {
		err = fmt.Errorf("checkpoint %s: the directory moved is not the one held", c.Name)
	}
	return err
}

// KeepCopy persists a sealed in-jail checkpoint into dir (LocalDir) by reflinking its regular files into fresh
// root-owned inodes staged inside the jail's root-owned ckpt directory, then publishing them with MoveKept. Unlike Keep,
// the original in-jail checkpoint remains intact as the paused or running VM's memory source, and the caller must freeze
// the VM's cgroup across the call so no process in the jail executes while files are cloned.
func (c *Checkpoint) KeepCopy(dir string, proj uint32, limit int64, rec KeptRecord) (*Checkpoint, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dir == nil || c.parent == nil {
		return nil, errors.New("the checkpoint is closed")
	}
	if !c.sealed {
		return nil, errors.New("the checkpoint is not sealed")
	}
	if c.tmpfs {
		return nil, errors.New("a tmpfs checkpoint cannot be kept")
	}
	if c.kept {
		return nil, errors.New("the checkpoint is already kept")
	}
	if !ServableName(rec.VM) || !ServableName(rec.Name) {
		return nil, fmt.Errorf("checkpoint %s: VM %q or name %q is not servable", c.Name, rec.VM, rec.Name)
	}
	dfd := int(c.dir.Fd())
	names, err := readDirFd(dfd)
	if err != nil {
		return nil, err
	}
	var size int64
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != 0 {
			return nil, fmt.Errorf("checkpoint %s: %s is not a sealed root-owned regular file with one name", c.Name, name)
		}
		size += fileBytes(dfd, name, &st)
	}
	keepGID := rec.GID
	if keepGID == 0 {
		keepGID = c.GID
	}
	rec.GID = keepGID
	keptMu.Lock()
	if limit > 0 && keptBook[keepGID]+size > limit {
		have := keptBook[keepGID]
		keptMu.Unlock()
		return nil, fmt.Errorf("keep checkpoint %s: domain %d holds %d MiB kept, and %d MiB more is past its %d MiB: %w",
			c.Name, keepGID, have>>20, size>>20, limit>>20, unix.EDQUOT)
	}
	keptBook[keepGID] += size
	keptMu.Unlock()
	unbook := func() {
		keptMu.Lock()
		keptBook[keepGID] -= size
		keptMu.Unlock()
	}
	rec.Gen = NextKeptGen()
	entry := NewKeptEntry(rec.GID, rec.VM, rec.Name, rec.Gen)
	rec.Key = entry
	pfd := int(c.parent.Fd())
	stageName := "stage-" + entry
	if err := unix.Mkdirat(pfd, stageName, 0o700); err != nil {
		unbook()
		return nil, fmt.Errorf("stage checkpoint %s: %w", c.Name, err)
	}
	sfd, err := beneath(pfd, stageName, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		_ = unix.Unlinkat(pfd, stageName, unix.AT_REMOVEDIR)
		unbook()
		return nil, fmt.Errorf("open staged checkpoint %s: %w", c.Name, err)
	}
	cleanStage := func() {
		if staged, rerr := readDirFd(sfd); rerr == nil {
			for _, n := range staged {
				_ = unix.Unlinkat(sfd, n, 0)
			}
		}
		_ = unix.Close(sfd)
		_ = unix.Unlinkat(pfd, stageName, unix.AT_REMOVEDIR)
	}
	for _, name := range names {
		if err := cloneSealedFile(dfd, sfd, name, keepGID, proj); err != nil {
			cleanStage()
			unbook()
			return nil, fmt.Errorf("clone %s of checkpoint %s: %w", name, c.Name, err)
		}
	}
	if proj != 0 {
		if err := setProjectFd(uintptr(sfd), proj, false); err != nil {
			cleanStage()
			unbook()
			return nil, fmt.Errorf("charge staged checkpoint %s to domain: %w", c.Name, err)
		}
	}
	if err := unix.Fchown(sfd, 0, keepGID); err != nil {
		cleanStage()
		unbook()
		return nil, err
	}
	if err := unix.Fchmod(sfd, 0o750); err != nil {
		cleanStage()
		unbook()
		return nil, err
	}
	if err := unix.Fsync(sfd); err != nil {
		cleanStage()
		unbook()
		return nil, err
	}
	var stageSt unix.Stat_t
	if err := unix.Fstat(sfd, &stageSt); err != nil {
		cleanStage()
		unbook()
		return nil, err
	}
	rec.Ino = stageSt.Ino
	rec.From = filepath.Join(c.parent.Name(), stageName)
	record, err := json.Marshal(rec)
	if err != nil {
		cleanStage()
		unbook()
		return nil, err
	}
	if err := mkdirSynced(dir); err != nil {
		cleanStage()
		unbook()
		return nil, err
	}
	nfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		cleanStage()
		unbook()
		return nil, err
	}
	moved, err := MoveKept(pfd, stageName, nfd, entry, record)
	if !moved {
		_ = unix.Close(nfd)
		cleanStage()
		unbook()
		return nil, fmt.Errorf("keep checkpoint %s: %w", c.Name, err)
	}
	kept := &Checkpoint{
		Name:   c.Name,
		GID:    keepGID,
		uid:    c.uid,
		dir:    os.NewFile(uintptr(sfd), filepath.Join(dir, entry)),
		parent: os.NewFile(uintptr(nfd), dir),
		entry:  entry,
		kept:   true,
		ours:   map[fileID]bool{},
		sealed: true,
		bytes:  size,
	}
	if err != nil {
		_ = kept.Remove()
		return nil, fmt.Errorf("keep checkpoint %s: %w", c.Name, err)
	}
	var movedSt unix.Stat_t
	if err := unix.Fstatat(nfd, entry, &movedSt, unix.AT_SYMLINK_NOFOLLOW); err != nil || idOf(&movedSt) != idOf(&stageSt) {
		_ = kept.Remove()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("checkpoint %s: the directory moved is not the one staged", c.Name)
	}
	return kept, nil
}

// ImportKept keeps the named files of src, a folder of root's own on the host's disk (a checkpoint fetched from the
// store), as trust domain gid's kept checkpoint in dir (LocalDir): each is reflinked into a fresh inode of root's,
// readable by the domain only (0440, group gid), on the domain's project and under its limit, as KeepCopy keeps a
// sealed checkpoint of a jail. The folder is staged inside dir and published there with its record (MoveKept), so it
// is never in a place another domain reads. src is left as it was. A crash between the record and the move leaves a
// record whose folder is not in a jail: the next start sets it aside, and the recovery that asked for it runs again.
func ImportKept(src string, names []string, dir string, gid int, proj uint32, limit int64, rec KeptRecord) (*Checkpoint, error) {
	return importKept(src, names, dir, gid, proj, limit, rec, false)
}

// MoveImportKept is ImportKept for a trusted daemon-owned staging directory (such as a checkpoint freshly pulled from
// S3 that the caller is about to delete): when src and dir live on the same filesystem, each single-link root-owned
// file is moved via Renameat2 into the staged domain directory with its XFS project, owner (0:gid) and mode (0440)
// updated in place, preserving the existing inode and its hot Linux page cache across fastPull -> ImportKept -> Wake.
// Falls back to reflink cloning when src and dir are on different filesystems.
func MoveImportKept(src string, names []string, dir string, gid int, proj uint32, limit int64, rec KeptRecord) (*Checkpoint, error) {
	return importKept(src, names, dir, gid, proj, limit, rec, true)
}

func importKept(src string, names []string, dir string, gid int, proj uint32, limit int64, rec KeptRecord, move bool) (*Checkpoint, error) {
	if !ServableName(rec.VM) || !ServableName(rec.Name) {
		return nil, fmt.Errorf("import: VM %q or name %q is not servable", rec.VM, rec.Name)
	}
	if gid <= 0 {
		return nil, errors.New("import: no trust domain")
	}
	srcFd, err := unix.Open(src, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("import from %s: %w", src, err)
	}
	defer unix.Close(srcFd)
	var st unix.Stat_t
	if err := unix.Fstat(srcFd, &st); err != nil {
		return nil, err
	}
	if st.Uid != 0 || st.Mode&0o022 != 0 {
		return nil, fmt.Errorf("import: %s is not root's own", src)
	}
	if len(names) == 0 {
		return nil, errors.New("import: no files")
	}
	var size int64
	seen := map[string]bool{}
	for _, name := range names {
		if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '/') || seen[name] {
			return nil, fmt.Errorf("import: bad file name %q", name)
		}
		seen[name] = true
		var fst unix.Stat_t
		if err := unix.Fstatat(srcFd, name, &fst, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, err
		}
		if fst.Mode&unix.S_IFMT != unix.S_IFREG || fst.Nlink != 1 || fst.Uid != 0 {
			return nil, fmt.Errorf("import: %s is not a root-owned regular file with one name", name)
		}
		// Every block the file holds is booked, shared or not: a fetched checkpoint's blocks are shared with the
		// store's own copy of it (the base of the next delta), which is no domain's, so counting only the unshared ones
		// (fileBytes) would book almost nothing for data new to the domain.
		size += fst.Blocks * 512
	}
	keptMu.Lock()
	if limit > 0 && keptBook[gid]+size > limit {
		have := keptBook[gid]
		keptMu.Unlock()
		return nil, fmt.Errorf("import checkpoint %s: domain %d holds %d MiB kept, and %d MiB more is past its %d MiB: %w",
			rec.Name, gid, have>>20, size>>20, limit>>20, unix.EDQUOT)
	}
	keptBook[gid] += size
	keptMu.Unlock()
	unbook := func() {
		keptMu.Lock()
		keptBook[gid] -= size
		keptMu.Unlock()
	}
	rec.GID = gid
	rec.Gen = NextKeptGen()
	rec.AllBlocks = true
	entry := NewKeptEntry(gid, rec.VM, rec.Name, rec.Gen)
	rec.Key = entry
	if err := mkdirSynced(dir); err != nil {
		unbook()
		return nil, err
	}
	nfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		unbook()
		return nil, err
	}
	var dst unix.Stat_t
	if err := unix.Fstat(nfd, &dst); err != nil || dst.Uid != 0 || dst.Mode&0o022 != 0 {
		_ = unix.Close(nfd)
		unbook()
		return nil, fmt.Errorf("import: %s is not root's own (%v)", dir, err)
	}
	stageName := ".import-" + entry
	if err := unix.Mkdirat(nfd, stageName, 0o700); err != nil {
		_ = unix.Close(nfd)
		unbook()
		return nil, fmt.Errorf("stage import %s: %w", rec.Name, err)
	}
	sfd, err := beneath(nfd, stageName, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		_ = unix.Unlinkat(nfd, stageName, unix.AT_REMOVEDIR)
		_ = unix.Close(nfd)
		unbook()
		return nil, fmt.Errorf("open staged import %s: %w", rec.Name, err)
	}
	canMove := move && st.Dev == dst.Dev
	var movedNames []string
	fail := func(err error) (*Checkpoint, error) {
		if canMove {
			// Best-effort reset of domain metadata and restore of moved files back to src on failure before deleting sfd.
			for _, n := range movedNames {
				if fd, oerr := unix.Openat(sfd, n, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); oerr == nil {
					if proj != 0 {
						_ = setProjectFd(uintptr(fd), 0, false)
					}
					_ = unix.Fchown(fd, 0, 0)
					_ = unix.Fchmod(fd, 0o600)
					_ = unix.Close(fd)
				}
				_ = unix.Renameat2(sfd, n, srcFd, n, unix.RENAME_NOREPLACE)
			}
		}
		if staged, rerr := readDirFd(sfd); rerr == nil {
			for _, n := range staged {
				_ = unix.Unlinkat(sfd, n, 0)
			}
		}
		_ = unix.Close(sfd)
		_ = unix.Unlinkat(nfd, stageName, unix.AT_REMOVEDIR)
		_ = unix.Close(nfd)
		unbook()
		return nil, err
	}
	for _, name := range names {
		if canMove {
			if err := moveSealedFile(srcFd, sfd, name, gid, proj); err != nil {
				return fail(fmt.Errorf("move %s of imported checkpoint %s: %w", name, rec.Name, err))
			}
			movedNames = append(movedNames, name)
		} else {
			if err := cloneSealedFile(srcFd, sfd, name, gid, proj); err != nil {
				return fail(fmt.Errorf("clone %s of imported checkpoint %s: %w", name, rec.Name, err))
			}
		}
	}
	if proj != 0 {
		if err := setProjectFd(uintptr(sfd), proj, false); err != nil {
			return fail(fmt.Errorf("charge imported checkpoint %s to domain: %w", rec.Name, err))
		}
	}
	if err := unix.Fchown(sfd, 0, gid); err != nil {
		return fail(err)
	}
	if err := unix.Fchmod(sfd, 0o750); err != nil {
		return fail(err)
	}
	if err := unix.Fsync(sfd); err != nil {
		return fail(err)
	}
	var stageSt unix.Stat_t
	if err := unix.Fstat(sfd, &stageSt); err != nil {
		return fail(err)
	}
	rec.Ino = stageSt.Ino
	rec.From = filepath.Join(dir, stageName)
	record, err := json.Marshal(rec)
	if err != nil {
		return fail(err)
	}
	moved, err := MoveKept(nfd, stageName, nfd, entry, record)
	if !moved {
		return fail(fmt.Errorf("import checkpoint %s: %w", rec.Name, err))
	}
	kept := &Checkpoint{
		Name:   rec.Name,
		GID:    gid,
		dir:    os.NewFile(uintptr(sfd), filepath.Join(dir, entry)),
		parent: os.NewFile(uintptr(nfd), dir),
		entry:  entry,
		kept:   true,
		ours:   map[fileID]bool{},
		sealed: true,
		bytes:  size,
	}
	if err != nil {
		_ = kept.Remove()
		return nil, fmt.Errorf("import checkpoint %s: %w", rec.Name, err)
	}
	var movedSt unix.Stat_t
	if err := unix.Fstatat(nfd, entry, &movedSt, unix.AT_SYMLINK_NOFOLLOW); err != nil || idOf(&movedSt) != idOf(&stageSt) {
		_ = kept.Remove()
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("import checkpoint %s: the directory moved is not the one staged", rec.Name)
	}
	return kept, nil
}

func cloneSealedFile(srcDirFd, dstDirFd int, name string, gid int, proj uint32) error {
	srcFd, err := unix.Openat(srcDirFd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(srcFd)
	var st unix.Stat_t
	if err := unix.Fstat(srcFd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != 0 {
		return errors.New("replaced while cloning")
	}
	dstFd, err := unix.Openat(dstDirFd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o400)
	if err != nil {
		return err
	}
	defer unix.Close(dstFd)
	// Reflink before assigning the domain's XFS quota project: XFS charges every shared reflink block against
	// the destination file's project during FICLONE and fails with ENOSPC even for root once shared+unshared
	// blocks pass bhard, whereas root's FS_IOC_FSSETXATTR (setProjectFd) matches Keep() and leaves keptBook
	// (which counts unshared extents via FIEMAP and returns EDQUOT) as the sole kept-quota enforcer.
	if err := unix.IoctlFileClone(dstFd, srcFd); err != nil {
		return err
	}
	if proj != 0 {
		if err := setProjectFd(uintptr(dstFd), proj, false); err != nil {
			return err
		}
	}
	if err := unix.Fchown(dstFd, 0, gid); err != nil {
		return err
	}
	if err := unix.Fchmod(dstFd, 0o440); err != nil {
		return err
	}
	return unix.Fdatasync(dstFd)
}

// moveSealedFile moves a root-owned single-link regular file from srcDirFd into the 0700 root:root staging directory
// dstDirFd via Renameat2 first, then seals it (dropACLs, XFS project, 0:gid 0440) and fdatasyncs it, preserving the
// underlying inode and its Linux page cache without ever exposing domain gid/project metadata in srcDirFd.
func moveSealedFile(srcDirFd, dstDirFd int, name string, gid int, proj uint32) error {
	fd, err := unix.Openat(srcDirFd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != 0 {
		return errors.New("replaced while moving")
	}
	if err := unix.Renameat2(srcDirFd, name, dstDirFd, name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	dropACLs(fd, false)
	if proj != 0 {
		if err := setProjectFd(uintptr(fd), proj, false); err != nil {
			return err
		}
	}
	if err := unix.Fchown(fd, 0, gid); err != nil {
		return err
	}
	if err := unix.Fchmod(fd, 0o440); err != nil {
		return err
	}
	return unix.Fdatasync(fd)
}

// KeptBytes is what trust domain gid holds in kept checkpoints.
func KeptBytes(gid int) int64 {
	keptMu.Lock()
	defer keptMu.Unlock()
	return keptBook[gid]
}

// TotalKeptBytes is the sum of bytes held in kept checkpoints across every trust domain on this host.
func TotalKeptBytes() int64 {
	keptMu.Lock()
	defer keptMu.Unlock()
	var total int64
	for _, n := range keptBook {
		total += n
	}
	return total
}

// UnlinkFile deletes a single file inside an unkept in-jail checkpoint directory (used to drop rootfs.ext4 once
// KeepCopy has durably published a copy outside the jail, keeping only mem and its lists as in.memSource). Refuses
// to touch a kept checkpoint or any name containing a path separator.
func (c *Checkpoint) UnlinkFile(name string) error {
	if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
		return fmt.Errorf("checkpoint %s: invalid file name %q", c.Name, name)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.kept {
		return fmt.Errorf("checkpoint %s: refusing to unlink %q from a kept checkpoint", c.Name, name)
	}
	if c.dir == nil {
		return nil
	}
	if err := unix.Unlinkat(int(c.dir.Fd()), name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	return nil
}

// Remove deletes the checkpoint's files and directory, wherever it is, and closes it.
func (c *Checkpoint) Remove() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.dir == nil && c.parent == nil {
		return nil // removed, or let go with its jail, already
	}
	if c.kept && c.parent != nil {
		// A kept checkpoint goes the one way kept checkpoints go.
		// The handle stays open if the delete fails, so a second Remove tries again.
		if err := DeleteKept(filepath.Dir(c.parent.Name()), c.GID, c.entry); err != nil {
			return err
		}
		c.unbook()
		c.closeLocked()
		return nil
	}
	var errs []error
	if c.dir != nil {
		dfd := int(c.dir.Fd())
		names, err := readDirFd(dfd)
		if !errors.Is(err, unix.ENOENT) { // removed already, through another handle
			errs = append(errs, err)
		}
		for _, name := range names {
			if err := unix.Unlinkat(dfd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, unix.Unlinkat(dfd, name, unix.AT_REMOVEDIR))
			}
		}
	}
	if c.tmpfs {
		if c.dir != nil {
			c.dir.Close()
			c.dir = nil
		}
		if c.parent != nil {
			// Unmount through the held root-owned ckpt/ descriptor with UMOUNT_NOFOLLOW so a VMM that renamed ckpt/
			// and planted a symlink in j.Dir cannot redirect Unmount onto a host filesystem.
			target := filepath.Join(fdPath(c.parent), c.entry)
			if err := unix.Unmount(target, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW); err != nil && !errors.Is(err, unix.EINVAL) && !errors.Is(err, unix.ENOENT) {
				errs = append(errs, err)
			}
		}
		c.tmpfs = false
	}
	if c.parent != nil {
		if err := unix.Unlinkat(int(c.parent.Fd()), c.entry, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, err)
		}
	}
	c.closeLocked()
	return errors.Join(errs...)
}

// Close lets go of the checkpoint without deleting it (a checkpoint left in a jail goes with the jail's wipe).
func (c *Checkpoint) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked()
}

func (c *Checkpoint) closeLocked() {
	if c.dir != nil {
		c.dir.Close()
		c.dir = nil
	}
	if c.parent != nil {
		c.parent.Close()
		c.parent = nil
	}
}

// mkdirSynced makes dir (root's, 0700) and its missing parents, each synced into its parent, so a record written in it
// survives a crash.
func mkdirSynced(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := mkdirSynced(filepath.Dir(dir)); err != nil {
		return err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncDir(filepath.Dir(dir))
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// readDirFd lists a directory by a descriptor of its own, so the caller's descriptor keeps its offset.
func readDirFd(dfd int) ([]string, error) {
	fd, err := unix.Openat(dfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), ".")
	defer f.Close()
	return f.Readdirnames(-1)
}

// FinishKeep completes a keep a crash interrupted: its record rec was written in dir (LocalDir of gid) as entry, but
// the checkpoint was still in its jail at rec.From (<Root>/<vmm>/vm<N>/root/ckpt/<name>). It moves the folder only if it
// is the very one the keep recorded (rec.Ino) and what Keep leaves there: a sealed checkpoint folder (root's, the
// domain's group, mode 0750) in the jail's root-owned ckpt/, reached without following any link. Run it before any
// jail is wiped or reused.
func FinishKeep(c Config, rec KeptRecord, dir, entry string, gid int) error {
	from := rec.From
	c = c.withDefaults()
	rel, err := filepath.Rel(c.Root, from)
	parts := strings.Split(rel, string(filepath.Separator))
	if err != nil || len(parts) != 5 || parts[0] != filepath.Base(c.VMM) || !strings.HasPrefix(parts[1], "vm") ||
		parts[2] != "root" || parts[3] != ckptDir || parts[4] == "" || parts[4] == "." || parts[4] == ".." {
		return fmt.Errorf("%s is not a checkpoint in a jail", from)
	}
	rootfd, err := unix.Open(filepath.Join(c.Root, parts[0], parts[1], parts[2]), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(rootfd)
	pfd, err := beneath(rootfd, ckptDir, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer unix.Close(pfd)
	var st unix.Stat_t
	if err := unix.Fstat(pfd, &st); err != nil || st.Uid != 0 || st.Mode&0o022 != 0 {
		return fmt.Errorf("the jail's %s/ is not root's own (%v)", ckptDir, err)
	}
	cfd, err := beneath(pfd, parts[4], unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	err = unix.Fstat(cfd, &st)
	unix.Close(cfd)
	if err != nil || st.Uid != 0 || int(st.Gid) != gid || st.Mode&0o777 != 0o750 {
		return fmt.Errorf("%s is not a sealed checkpoint of domain %d (%v)", from, gid, err)
	}
	if rec.Ino == 0 || st.Ino != rec.Ino {
		return fmt.Errorf("%s is not the folder the keep recorded (inode %d, recorded %d)", from, st.Ino, rec.Ino)
	}
	dfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	if err := unix.Renameat2(pfd, parts[4], dfd, entry, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if err := unix.Fsync(dfd); err != nil {
		return err
	}
	return unix.Fsync(pfd)
}

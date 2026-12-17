package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/sandbox/agent/internal/guest"
	"github.com/klauspost/compress/zstd"
)

func zstdWriter(t *testing.T, w io.Writer) *zstd.Encoder {
	t.Helper()
	zw, err := zstd.NewWriter(w)
	if err != nil {
		t.Fatal(err)
	}
	return zw
}

// fakeUpper is an overlay upper directory in memory: whiteouts as 0/0 character devices (or empty files marked with
// overlay.whiteout) and opaque directories as overlay.opaque "y", as the kernel writes them.
type fakeUpper struct {
	entries map[string]upperEntry
	data    map[string]string
	links   map[string]string
	xattrs  map[string]map[string]string
	// sparse files: their data segments, each with its bytes
	holes map[string]map[[2]int64]string
}

func newFakeUpper() *fakeUpper {
	f := &fakeUpper{
		entries: map[string]upperEntry{},
		data:    map[string]string{},
		links:   map[string]string{},
		xattrs:  map[string]map[string]string{},
		holes:   map[string]map[[2]int64]string{},
	}
	f.dir("/")
	return f
}

func (f *fakeUpper) parents(p string) {
	for d := path.Dir(p); d != "/" && d != "."; d = path.Dir(d) {
		if _, ok := f.entries[d]; !ok {
			f.entries[d] = upperEntry{Mode: os.ModeDir | 0o755, ModTime: time.Unix(1, 0)}
		}
	}
}
func (f *fakeUpper) dir(p string) {
	f.parents(p)
	f.entries[p] = upperEntry{Mode: os.ModeDir | 0o755, ModTime: time.Unix(1, 0)}
}
func (f *fakeUpper) file(p, content string) {
	f.parents(p)
	f.entries[p] = upperEntry{Mode: 0o644, Size: int64(len(content)), ModTime: time.Unix(2, 0)}
	f.data[p] = content
}
func (f *fakeUpper) whiteout(p string) {
	f.parents(p)
	f.entries[p] = upperEntry{Mode: os.ModeDevice | os.ModeCharDevice, Rdev: 0}
}
func (f *fakeUpper) xattr(p, k, v string) {
	if f.xattrs[p] == nil {
		f.xattrs[p] = map[string]string{}
	}
	f.xattrs[p][k] = v
}

func (f *fakeUpper) Lstat(p string) (upperEntry, error) {
	e, ok := f.entries[path.Clean("/"+strings.TrimPrefix(p, "/upper"))]
	if !ok {
		return upperEntry{}, os.ErrNotExist
	}
	return e, nil
}
func (f *fakeUpper) ReadDir(p string) ([]string, error) {
	p = path.Clean("/" + strings.TrimPrefix(p, "/upper"))
	var out []string
	for k := range f.entries {
		if k != "/" && path.Dir(k) == p {
			out = append(out, path.Base(k))
		}
	}
	return out, nil
}
func (f *fakeUpper) Getxattr(p, name string) (string, bool) {
	v, ok := f.xattrs[path.Clean("/"+strings.TrimPrefix(p, "/upper"))][name]
	return v, ok
}
func (f *fakeUpper) Segments(p string, size int64) ([][2]int64, error) {
	k := path.Clean("/" + strings.TrimPrefix(p, "/upper"))
	if h, ok := f.holes[k]; ok {
		var out [][2]int64
		for sg := range h {
			out = append(out, sg)
		}
		sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
		return out, nil
	}
	if size == 0 {
		return nil, nil
	}
	return [][2]int64{{0, size}}, nil
}
func (f *fakeUpper) ReadAt(p string, off, n int64) (io.ReadCloser, error) {
	k := path.Clean("/" + strings.TrimPrefix(p, "/upper"))
	if h, ok := f.holes[k]; ok {
		return io.NopCloser(strings.NewReader(h[[2]int64{off, n}])), nil
	}
	return io.NopCloser(strings.NewReader(f.data[k][off : off+n])), nil
}
func (f *fakeUpper) Readlink(p string) (string, error) {
	return f.links[path.Clean("/"+strings.TrimPrefix(p, "/upper"))], nil
}
func (f *fakeUpper) Open(p string) (io.ReadCloser, error) {
	return io.NopCloser(strings.NewReader(f.data[path.Clean("/"+strings.TrimPrefix(p, "/upper"))])), nil
}

// lowerTree is the image's files for the fixture.
var lowerTree = map[string]string{
	"/etc/app/a.conf": "a",
	"/etc/app/b.conf": "b",
	"/etc/hosts":      "image hosts",
	"/data/old.txt":   "old",
	"/data/keep.txt":  "keep",
	"/opt/x/1":        "one",
	"/opt/x/2":        "two",
	"/tmp/marked":     "marked",
}

// fixture is one sandbox's changes against lowerTree: a deleted file (a 0/0 whiteout), a deleted file marked the
// newer way (an empty file with overlay.whiteout), an opaque directory that replaced /opt/x, a changed file, a new
// file, a symlink, and paths a snapshot never carries.
func fixture() *fakeUpper {
	f := newFakeUpper()
	f.whiteout("/data/old.txt")
	f.file("/data/new.txt", "new")
	f.dir("/opt/x")
	f.xattr("/opt/x", "trusted.overlay.opaque", "y")
	f.file("/opt/x/3", "three")
	f.file("/etc/app/a.conf", "changed")
	f.file("/tmp/marked", "")
	f.xattr("/tmp/marked", "trusted.overlay.whiteout", "y")
	f.parents("/home/u/link")
	f.entries["/home/u/link"] = upperEntry{Mode: os.ModeSymlink | 0o777}
	f.links["/home/u/link"] = "../../etc/app/a.conf"
	f.file("/etc/hosts", "this machine's hosts")
	f.file("/.odr/run/guest.sock", "")
	return f
}

// merged is what the overlay showed the sandbox: the files a restore must leave in a fresh container.
var merged = map[string]string{
	"/etc/app/a.conf": "changed",
	"/etc/app/b.conf": "b",
	"/etc/hosts":      "image hosts",
	"/data/new.txt":   "new",
	"/data/keep.txt":  "keep",
	"/opt/x/3":        "three",
	"/home/u/link":    "-> ../../etc/app/a.conf",
}

func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel := "/" + strings.TrimPrefix(strings.TrimPrefix(p, root), "/")
		if info.Mode()&os.ModeSymlink != 0 {
			l, _ := os.Readlink(p)
			out[rel] = "-> " + l
			return nil
		}
		b, _ := os.ReadFile(p)
		out[rel] = string(b)
		return nil
	})
	return out
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKeptDiskWhiteoutsAndOpaqueDirectoriesSurviveARestore(t *testing.T) {
	var buf bytes.Buffer
	files, deleted, err := upperDiffTar(&buf, fixture(), "/upper", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Two whiteouts and one opaque directory delete; the excluded paths are not carried.
	if deleted != 3 {
		t.Fatalf("deleted %d, want 3", deleted)
	}
	if files == 0 {
		t.Fatal("no files written")
	}
	root := t.TempDir()
	writeTree(t, root, lowerTree)
	if _, err := guest.ExtractRestore(&buf, root, nil, nil); err != nil {
		t.Fatal(err)
	}
	got := tree(t, root)
	if fmt.Sprint(got) != fmt.Sprint(merged) {
		t.Fatalf("restored tree differs from the overlay's view:\n got %v\nwant %v", got, merged)
	}
}

func TestKeptDiskChangesMatchTheDockerDiffPath(t *testing.T) {
	// What `docker diff` reports for the same layers (overlay2): parents of changes as C, whiteouts as D, an opaque
	// directory as C with its new entries.
	dockerDiff := strings.Join([]string{
		"C /data", "D /data/old.txt", "A /data/new.txt",
		"C /etc", "C /etc/app", "C /etc/app/a.conf", "C /etc/hosts",
		"A /home", "A /home/u", "A /home/u/link",
		"C /opt", "C /opt/x", "A /opt/x/3",
		"C /tmp", "D /tmp/marked",
		"A /.odr", "A /.odr/run", "A /.odr/run/guest.sock",
	}, "\n")
	wantChanged, wantDeleted, err := parseDockerDiff(dockerDiff, nil)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := upperChanges(fixture(), "/upper", nil)
	if err != nil {
		t.Fatal(err)
	}
	var changed, deletedPaths []string
	for _, c := range changes {
		if c.Deleted {
			deletedPaths = append(deletedPaths, c.Path)
		} else {
			changed = append(changed, c.Path)
		}
	}
	sort.Strings(changed)
	sort.Strings(deletedPaths)
	if fmt.Sprint(changed) != fmt.Sprint(wantChanged) {
		t.Fatalf("changed:\n got %v\nwant %v", changed, wantChanged)
	}
	if fmt.Sprint(deletedPaths) != fmt.Sprint(wantDeleted) {
		t.Fatalf("deleted:\n got %v\nwant %v", deletedPaths, wantDeleted)
	}
	// The opaque directory is the one difference: the upper directory says the image's /opt/x is replaced.
	for _, c := range changes {
		if c.Path == "/opt/x" && !c.Opaque {
			t.Fatal("/opt/x is opaque")
		}
	}
}

func TestRecordContainerReadsGraphDriverUpperDirectory(t *testing.T) {
	testRecordContainer(t, "/var/lib/docker/overlay2/graph/diff", "", "", `{"Name":"overlay2","Data":{"UpperDir":"/var/lib/docker/overlay2/graph/diff"}}`)
}

// The containerd image store gives no GraphDriver (null), or one with null Data (Docker 28.5): prepare still records the
// container, with no upper directory, so a kept-disk resume of it fails and keeps the snapshot.
func TestRecordContainerRecordsNoUpperDirectoryOnTheContainerdImageStore(t *testing.T) {
	for _, gd := range []string{"null", `{"Name":"overlayfs","Data":null}`, ""} {
		testRecordContainer(t, "", "", "", gd)
	}
}

func testRecordContainer(t *testing.T, wantUpper, containerID, mountInfo, graphDriverJSON string) {
	t.Helper()
	dir := t.TempDir()
	oldRun, oldRecord, oldMountInfo := run, recordPath, mountInfoPath
	t.Cleanup(func() { run, recordPath, mountInfoPath = oldRun, oldRecord, oldMountInfo })
	recordPath = filepath.Join(dir, "host", "sandbox.json")
	mountInfoPath = mountInfo
	run = func(_ context.Context, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		switch line {
		case `docker inspect --format {{json (index . "GraphDriver")}} odr-sandbox`:
			return graphDriverJSON, nil
		case "docker inspect --format {{.Id}} odr-sandbox":
			return containerID, nil
		case "docker inspect --format {{.Image}} odr-sandbox":
			return "sha256:image", nil
		case "docker inspect --format {{range .Mounts}}{{.Destination}}\n{{end}} odr-sandbox":
			return "", nil
		case "docker image inspect --format {{json .RepoDigests}} image":
			return "[]", nil
		default:
			t.Fatalf("unexpected command %q", line)
			return "", nil
		}
	}
	if err := recordContainer(context.Background(), "image"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	var rec containerRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.UpperDir != wantUpper {
		t.Fatalf("upper directory %q, want %q", rec.UpperDir, wantUpper)
	}
}

// fakeBucket takes presigned part uploads and refuses any one upload over `limit` bytes, as a bucket refuses a single
// PUT over 5 GiB.
func fakeBucket(t *testing.T, limit int) (*httptest.Server, *sync.Map) {
	t.Helper()
	got := &sync.Map{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if len(b) > limit {
			http.Error(w, "EntityTooLarge", 400)
			return
		}
		n := r.URL.Query().Get("partNumber")
		got.Store(n, len(b))
		w.Header().Set("ETag", fmt.Sprintf(`"etag-%s"`, n))
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

func TestASnapshotOverOneUploadsLimitUploadsInParts(t *testing.T) {
	srv, got := fakeBucket(t, 1000)
	f, err := os.CreateTemp(t.TempDir(), "snap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(bytes.Repeat([]byte("x"), 2500)); err != nil {
		t.Fatal(err)
	}
	// One upload of the whole archive is refused: it is over the bucket's limit.
	if err := putPresigned(context.Background(), srv.URL+"/one", bytes.NewReader(bytes.Repeat([]byte("x"), 2500)), 2500); err == nil {
		t.Fatal("a single upload over the limit should fail")
	}
	urls := make([]string, 6)
	for i := range urls {
		urls[i] = fmt.Sprintf("%s/k?partNumber=%d&uploadId=u", srv.URL, i+1)
	}
	etags, err := uploadParts(context.Background(), f, 2500, UploadParts{Size: 1000, URLs: urls})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(etags, ",") != `"etag-1","etag-2","etag-3"` {
		t.Fatalf("etags %v", etags)
	}
	sizes := map[string]int{}
	got.Range(func(k, v any) bool {
		sizes[k.(string)] = v.(int)
		return true
	})
	// Only the parts it needs: 1,000 + 1,000 + 500 bytes, and parts 4 to 6 never sent.
	if fmt.Sprint(sizes) != "map[1:1000 2:1000 3:500]" {
		t.Fatalf("parts sent %v", sizes)
	}
	// An archive larger than every part given together is refused before anything is sent.
	if _, err := uploadParts(context.Background(), f, 2500, UploadParts{Size: 1000, URLs: urls[:2]}); err == nil {
		t.Fatal("2,500 bytes in two parts of 1,000 should be refused")
	}
}

// guestOn serves a fake guest on the host's socket: health, and a restore that reads what it is sent.
func guestOn(t *testing.T, sock string, restored *bytes.Buffer) func() {
	t.Helper()
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_restore" && restored != nil {
			_, _ = io.Copy(restored, r.Body)
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte("{}"))
	})}
	go func() { _ = srv.Serve(l) }()
	return func() { _ = srv.Close() }
}

func TestARestoreWhoseChecksumDiffersFails(t *testing.T) {
	dir, err := os.MkdirTemp("", "odr")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	h := New(Config{RunDir: dir})
	defer guestOn(t, dir+"/guest.sock", &bytes.Buffer{})()
	var archive bytes.Buffer
	_, _, _ = upperDiffTar(&archive, fixture(), "/upper", nil)
	// A plain tar is not zstd: build a real archive through the same writer a snapshot uses.
	var z bytes.Buffer
	zw := zstdWriter(t, &z)
	_, _ = zw.Write(archive.Bytes())
	_ = zw.Close()
	if err := h.restoreArchive(context.Background(), bytes.NewReader(z.Bytes()), strings.Repeat("0", 64)); err == nil ||
		!strings.Contains(err.Error(), "checksum") {
		t.Fatalf("want a checksum error, got %v", err)
	}
}

// prepareKept runs Prepare for a resume from a kept disk with every command recorded; blockRecord makes the new
// container's record impossible to write.
func prepareKept(t *testing.T, blockRecord bool) (calls []string, err error, dev string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "odr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	oldRun, oldVolumes, oldRecord, oldMount, oldMountInfo, oldDevices := run, volumesDir, recordPath, keptMountDir, mountInfoPath, keptDevices
	t.Cleanup(func() {
		run, volumesDir, recordPath, keptMountDir, mountInfoPath, keptDevices = oldRun, oldVolumes, oldRecord, oldMount, oldMountInfo, oldDevices
	})
	volumesDir = filepath.Join(dir, "volumes")
	recordPath = filepath.Join(dir, "host", "sandbox.json")
	if blockRecord {
		// Its directory is a file: the record cannot be written.
		if err := os.WriteFile(filepath.Join(dir, "host"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	keptMountDir = filepath.Join(dir, "kept")
	dev = filepath.Join(dir, "nvme1n1p1")
	if err := os.WriteFile(dev, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	keptDevices = func(string) []string { return []string{dev} }
	// The record the old machine wrote at create, on the kept disk.
	old := containerRecord{UpperDir: "/var/lib/docker/overlay2/abc/diff", ImageID: "sha256:recorded", Image: "python:3.12"}
	b, _ := json.Marshal(old)
	writeTree(t, keptMountDir, map[string]string{recordPath: string(b)})

	runDir := filepath.Join(dir, "run")
	var mu sync.Mutex
	var stop func()
	run = func(_ context.Context, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		mu.Lock()
		calls = append(calls, line)
		mu.Unlock()
		switch {
		case strings.HasPrefix(line, "docker inspect --format {{.State.Running}}"):
			return "", fmt.Errorf("no such container")
		case strings.HasPrefix(line, "docker image inspect --format {{.Id}} python:3.12"):
			return "sha256:moved-on", nil
		case strings.HasPrefix(line, "docker image inspect --format {{.Id}} sha256:recorded"):
			return "sha256:recorded", nil
		case strings.HasPrefix(line, "docker run"):
			stop = guestOn(t, runDir+"/guest.sock", nil)
		case strings.HasPrefix(line, `docker inspect --format {{json (index . "GraphDriver")}}`):
			return `{"Name":"overlay2","Data":{"UpperDir":"/var/lib/docker/overlay2/new/diff"}}`, nil
		case strings.HasPrefix(line, "docker inspect --format {{.Image}}"):
			return "sha256:recorded", nil
		case strings.HasPrefix(line, "docker image inspect --format {{json .RepoDigests}}"):
			return "[]", nil
		}
		return "", nil
	}
	h := New(Config{RunDir: runDir, BinDir: filepath.Join(dir, "bin")})
	_, err = h.Prepare(context.Background(), PrepareSpec{Image: "python:3.12", KeptDisk: &KeptDisk{VolumeID: "vol-0abc"}})
	if stop != nil {
		t.Cleanup(stop)
	}
	return calls, err, dev
}

func TestAResumeFromAKeptDiskStartsOnTheRecordedImageWithEgressBlockedFirst(t *testing.T) {
	calls, err, dev := prepareKept(t, false)
	if err != nil {
		t.Fatal(err)
	}
	firstDrop, dockerRun := -1, -1
	for i, c := range calls {
		if firstDrop < 0 && strings.Contains(c, "-A ODR-FWD -j DROP") {
			firstDrop = i
		}
		if strings.HasPrefix(c, "docker run") {
			dockerRun = i
			// The container's first process is odr-sandboxd's init (issue 1299), never docker's.
			if strings.Contains(c, " --init ") {
				t.Fatalf("the container runs docker's init: %s", c)
			}
			if !strings.Contains(c, " sha256:recorded init guest ") {
				t.Fatalf("the container must start on the recorded image digest: %s", c)
			}
		}
	}
	if firstDrop < 0 || dockerRun < 0 || firstDrop > dockerRun {
		t.Fatalf("the sandbox's traffic must be blocked before its container starts (drop at %d, run at %d)", firstDrop, dockerRun)
	}
	// The kept disk is mounted read-only, never executable.
	mountedRO := false
	for _, c := range calls {
		if strings.HasPrefix(c, "mount -o ro,nosuid,nodev,noexec "+dev) {
			mountedRO = true
		}
	}
	if !mountedRO {
		t.Fatalf("the kept disk must be mounted read-only: %v", calls)
	}
	// The new container's record is written for a later hard end.
	rec, err := os.ReadFile(recordPath)
	if err != nil || !strings.Contains(string(rec), "/var/lib/docker/overlay2/new/diff") {
		t.Fatalf("record %s %v", rec, err)
	}
}

// A record without an upper directory cannot restore the sandbox's writes: the resume fails (so the controller keeps
// the snapshot) and runs nothing but the kept disk's unmount.
func TestResumeWithAnEmptyUpperDirectoryFailsAndKeepsTheSnapshot(t *testing.T) {
	dir := t.TempDir()
	oldRun, oldRecord, oldMount, oldMountInfo := run, recordPath, keptMountDir, mountInfoPath
	t.Cleanup(func() { run, recordPath, keptMountDir, mountInfoPath = oldRun, oldRecord, oldMount, oldMountInfo })
	recordPath = filepath.Join(dir, "host", "sandbox.json")
	keptMountDir = filepath.Join(dir, "kept")
	mountInfoPath = filepath.Join(dir, "mountinfo")
	if err := os.WriteFile(mountInfoPath, []byte("36 25 0:32 / "+keptMountDir+" ro - ext4 /dev/sda ro\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(containerRecord{ImageID: "sha256:image", Image: "image"})
	writeTree(t, keptMountDir, map[string]string{recordPath: string(b)})
	var calls []string
	run = func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		return "", nil
	}
	h := New(Config{RunDir: filepath.Join(dir, "run")})
	n, err := h.restoreKeptDisk(context.Background(), KeptDisk{VolumeID: "vol-0abc"})
	if err == nil {
		t.Fatal("a record with no upper directory restored")
	}
	if n != 0 {
		t.Fatalf("restored %d files, want no restore", n)
	}
	if len(calls) != 1 || calls[0] != "umount "+keptMountDir {
		t.Fatalf("commands %v, want only kept-disk unmount", calls)
	}
}

// restoreOnto writes `lower` into a fresh directory and restores the fake upper's archive onto it, as the guest does.
func restoreOnto(t *testing.T, f *fakeUpper, lower map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	if _, _, err := upperDiffTar(&buf, f, "/upper", nil); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	writeTree(t, root, lower)
	if _, err := guest.ExtractRestore(&buf, root, nil, nil); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestAFileThatReplacedAnImageDirectoryRestores(t *testing.T) {
	// The image has /data as a directory; the sandbox replaced it with a file. The overlay writes no whiteout for it.
	f := newFakeUpper()
	f.file("/data", "now a file")
	root := restoreOnto(t, f, map[string]string{"/data/sub/x": "image", "/keep": "k"})
	got := tree(t, root)
	if fmt.Sprint(got) != fmt.Sprint(map[string]string{"/data": "now a file", "/keep": "k"}) {
		t.Fatalf("restored %v", got)
	}
}

func TestUserOverlayAttributesAreTheSandboxsOwnData(t *testing.T) {
	// A container store inside the sandbox writes user.overlay.* markers on its own layers: they are files, not deletes.
	f := newFakeUpper()
	f.file("/home/u/store/l1/gone", "")
	f.xattr("/home/u/store/l1/gone", "user.overlay.whiteout", "y")
	f.dir("/home/u/store/l2")
	f.xattr("/home/u/store/l2", "user.overlay.opaque", "y")
	f.file("/home/u/store/l2/new", "n")
	root := restoreOnto(t, f, map[string]string{"/home/u/store/l2/old": "o"})
	got := tree(t, root)
	want := map[string]string{"/home/u/store/l1/gone": "", "/home/u/store/l2/new": "n", "/home/u/store/l2/old": "o"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("restored %v, want %v", got, want)
	}
}

func TestRedirectAndMetacopyAreRefusedByName(t *testing.T) {
	for _, k := range []string{"trusted.overlay.redirect", "trusted.overlay.metacopy"} {
		f := newFakeUpper()
		f.file("/srv/a", "x")
		f.xattr("/srv/a", k, "")
		_, _, err := upperDiffTar(io.Discard, f, "/upper", nil)
		if err == nil || !strings.Contains(err.Error(), k) || !strings.Contains(err.Error(), "/srv/a") {
			t.Fatalf("%s: want a refusal naming it, got %v", k, err)
		}
	}
}

func TestASparseFileRestoresSparseInTimeThatFollowsItsData(t *testing.T) {
	// 100 GiB apparent (more than a 20 GiB root disk holds), two 4 KiB data segments.
	const size = 100 << 30
	f := newFakeUpper()
	f.parents("/var/lib/big.img")
	f.entries["/var/lib/big.img"] = upperEntry{Mode: 0o644, Size: size, ModTime: time.Unix(3, 0)}
	head := strings.Repeat("h", 4096)
	mid := strings.Repeat("m", 4096)
	f.holes["/var/lib/big.img"] = map[[2]int64]string{{0, 4096}: head, {50 << 30, 4096}: mid}
	var buf bytes.Buffer
	t0 := time.Now()
	if _, _, err := upperDiffTar(&buf, f, "/upper", nil); err != nil {
		t.Fatal(err)
	}
	if buf.Len() > 64<<10 {
		t.Fatalf("the archive carries %d bytes for 8 KiB of data", buf.Len())
	}
	root := t.TempDir()
	if _, err := guest.ExtractRestore(&buf, root, nil, nil); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 10*time.Second {
		t.Fatalf("took %v", d)
	}
	p := filepath.Join(root, "var/lib/big.img")
	fi, err := os.Stat(p)
	if err != nil || fi.Size() != size {
		t.Fatalf("size %v %v", fi, err)
	}
	if used := allocated(fi); used > 16<<20 {
		t.Fatalf("restored file uses %d bytes on disk: not sparse", used)
	}
	fh, _ := os.Open(p)
	defer fh.Close()
	got := make([]byte, 4096)
	if _, err := fh.ReadAt(got, 50<<30); err != nil || string(got) != mid {
		t.Fatalf("data at 50 GiB: %v", err)
	}
}

func TestPrepareFailsWhenTheContainerRecordCannotBeWritten(t *testing.T) {
	calls, err, _ := prepareKept(t, true)
	if err == nil || !strings.Contains(err.Error(), "container record") {
		t.Fatalf("want Prepare to fail on the record, got %v", err)
	}
	// The container it started is removed: no sandbox runs without its record.
	if last := calls[len(calls)-1]; last != "docker rm -f "+containerName {
		t.Fatalf("last command %q", last)
	}
}

// allocated is the bytes a file holds on disk.
func allocated(fi os.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Blocks) * 512
	}
	return 0
}

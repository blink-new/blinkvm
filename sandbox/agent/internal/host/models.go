package host

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ModelSpec is a read-only model (or dataset) the sandbox sees at /models/<name>: files in S3, downloaded in parallel
// onto the machine's fastest local disk and shared read-only with the sandbox.
type ModelSpec struct {
	Name  string      `json:"name"`
	Files []ModelFile `json:"files"`
}

type ModelFile struct {
	Path string `json:"path"`
	URL  string `json:"url"`
	Size int64  `json:"size"`
}

const nvmeDir = "/var/lib/odr/nvme"

// cacheRoot is the local NVMe instance store when the machine has one (formatted and mounted on first use), else the
// root disk.
func cacheRoot(ctx context.Context) string {
	mi, _ := os.ReadFile("/proc/self/mountinfo")
	if strings.Contains(string(mi), " "+nvmeDir+" ") {
		return nvmeDir + "/models"
	}
	devs, _ := filepath.Glob("/dev/disk/by-id/nvme-Amazon_EC2_NVMe_Instance_Storage_*")
	for _, d := range devs {
		if strings.Contains(d, "-part") {
			continue
		}
		if _, err := run(ctx, "mkfs.ext4", "-q", "-F", "-E", "nodiscard", d); err != nil {
			break
		}
		_ = os.MkdirAll(nvmeDir, 0o755)
		if _, err := run(ctx, "mount", "-o", "noatime", d, nvmeDir); err != nil {
			break
		}
		return nvmeDir + "/models"
	}
	return "/var/lib/odr/models"
}

// mountModel downloads a model's files (skipping ones already cached at the right size) and exposes the directory
// read-only under the shared volumes directory, so it appears in the sandbox at /.odr/volumes/_models/<name>.
func (h *Host) mountModel(ctx context.Context, m ModelSpec) (int64, error) {
	if !volumeName.MatchString(m.Name) {
		return 0, fmt.Errorf("bad model name %q", m.Name)
	}
	dir := filepath.Join(cacheRoot(ctx), m.Name)
	var total atomic.Int64
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	var firstErr atomic.Value
	for _, f := range m.Files {
		rel := filepath.Clean("/" + f.Path)
		dst := filepath.Join(dir, rel)
		if info, err := os.Stat(dst); err == nil && info.Size() == f.Size {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(f ModelFile, dst string) {
			defer wg.Done()
			defer func() { <-sem }()
			n, err := downloadTo(ctx, f.URL, dst, f.Size)
			total.Add(n)
			if err != nil {
				firstErr.CompareAndSwap(nil, fmt.Errorf("%s: %w", f.Path, err))
			}
		}(f, dst)
	}
	wg.Wait()
	if e, ok := firstErr.Load().(error); ok && e != nil {
		return total.Load(), e
	}
	target := filepath.Join(volumesDir, "_models", m.Name)
	if err := os.MkdirAll(target, 0o755); err != nil {
		return total.Load(), err
	}
	mi, _ := os.ReadFile("/proc/self/mountinfo")
	if !strings.Contains(string(mi), " "+target+" ") {
		// Mount flags do not propagate: a remount to read-only after the bind would leave the sandbox's copy writable.
		// So make a read-only bind in a private place first, and bind that into the shared directory.
		stage := filepath.Join("/var/lib/odr/models-ro", m.Name)
		if err := os.MkdirAll(stage, 0o755); err != nil {
			return total.Load(), err
		}
		if !strings.Contains(string(mi), " "+stage+" ") {
			if _, err := run(ctx, "mount", "--bind", dir, stage); err != nil {
				return total.Load(), err
			}
			if _, err := run(ctx, "mount", "--make-private", stage); err != nil {
				return total.Load(), err
			}
			if _, err := run(ctx, "mount", "-o", "remount,ro,bind", stage); err != nil {
				return total.Load(), err
			}
		}
		if _, err := run(ctx, "mount", "--bind", stage, target); err != nil {
			return total.Load(), err
		}
	}
	return total.Load(), nil
}

// rangeChunk is the part size for parallel ranged downloads: one S3 stream runs at about 90 MB/s, so a large file is
// fetched as many ranges at once.
const rangeChunk = 64 << 20

// downloadTo writes a URL to a file through a temporary name, so a half-written file is never mistaken for a cached one.
// Files larger than a chunk are fetched as parallel byte ranges.
func downloadTo(ctx context.Context, url, dst string, size int64) (int64, error) {
	if size > rangeChunk {
		return downloadRanges(ctx, url, dst, size)
	}
	return downloadWhole(ctx, url, dst)
}

func downloadRanges(ctx context.Context, url, dst string, size int64) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, err
	}
	tmp := dst + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return 0, err
	}
	if err := f.Truncate(size); err != nil {
		f.Close()
		return 0, err
	}
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	var firstErr atomic.Value
	for off := int64(0); off < size; off += rangeChunk {
		end := min(off+rangeChunk, size) - 1
		wg.Add(1)
		sem <- struct{}{}
		go func(off, end int64) {
			defer wg.Done()
			defer func() { <-sem }()
			var lastErr error
			for attempt := 0; attempt < 3; attempt++ {
				req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", off, end))
				res, err := http.DefaultClient.Do(req)
				if err != nil {
					lastErr = err
					continue
				}
				if res.StatusCode != http.StatusPartialContent {
					res.Body.Close()
					lastErr = fmt.Errorf("range download: %d", res.StatusCode)
					continue
				}
				_, err = io.Copy(io.NewOffsetWriter(f, off), io.LimitReader(res.Body, end-off+1))
				res.Body.Close()
				if err == nil {
					return
				}
				lastErr = err
			}
			firstErr.CompareAndSwap(nil, lastErr)
		}(off, end)
	}
	wg.Wait()
	cerr := f.Close()
	if e, ok := firstErr.Load().(error); ok && e != nil {
		os.Remove(tmp)
		return 0, e
	}
	if cerr != nil {
		os.Remove(tmp)
		return 0, cerr
	}
	_ = os.Chmod(tmp, 0o444)
	return size, os.Rename(tmp, dst)
}

func downloadWhole(ctx context.Context, url, dst string) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 0, err
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(attempt+1) * 500 * time.Millisecond)
			continue
		}
		if res.StatusCode != 200 {
			b, _ := io.ReadAll(io.LimitReader(res.Body, 256))
			res.Body.Close()
			return 0, fmt.Errorf("download: %d %s", res.StatusCode, b)
		}
		tmp := dst + ".part"
		f, err := os.Create(tmp)
		if err != nil {
			res.Body.Close()
			return 0, err
		}
		n, err := io.CopyBuffer(f, res.Body, make([]byte, 1<<20))
		res.Body.Close()
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(tmp)
			lastErr = err
			continue
		}
		_ = os.Chmod(tmp, 0o444)
		return n, os.Rename(tmp, dst)
	}
	return 0, lastErr
}

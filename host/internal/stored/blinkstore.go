package stored

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CheckpointFormatVersion is the blink-store delta manifest version.
const CheckpointFormatVersion = 1

// BlinkStore is the Backend on a host: the blink-store binary (engine/store) with the deployment's state bucket.
// Keys are state/<team>/<sandbox>/r<seq>-<digest>/{blob,delta.json} and state/<team>/<sandbox>/head.
type BlinkStore struct {
	Bin    string // blink-store
	Bucket string
	Region string
	// PublicKeys are the image keys this host holds (base64url); a fetch verifies every delta with them.
	// Bases, templates and image layers stay on these shared image keys while per-sandbox checkpoint frames use
	// per-epoch sandbox keys (issue 602). Use SetPublicKeys to update concurrently after start.
	PublicKeys []string
	// OOMScoreAdj, when not 0, is the kill preference (oom_score_adj) each blink-store command runs with, set as it
	// starts; a command whose preference cannot be set is ended and fails. 0 leaves it the daemon's.
	OOMScoreAdj int
	// Env, when set, gives blink-store its S3 credentials (InstanceCredentials on a launched host, which has only its
	// instance role): added to the daemon's own environment for each command that reads or writes the bucket (never
	// the local ones, localCommands). Nil: blink-store inherits the daemon's.
	Env func(ctx context.Context) ([]string, error)
	// Grants, when set, gives each write of a sandbox's objects (Put, PutHead) its write grant (A106): credentials the
	// controller minted for that sandbox in this bucket alone. ErrNoGrant (the controller mints none) keeps Env. A head
	// write made under a context that carries the controller's presigned head write for it (WithHeadWrite) goes through
	// that instead. Nil: every write uses Env.
	Grants func(ctx context.Context, bucket string, r Ref) (WriteGrant, error)
	// UploadThrottle, when set, places background checkpoint upload subcommands (delta-checkpoint, delta-digest,
	// delta-attach-signature, delta-push) in a work-conserving cgroup that yields CPU and disk I/O to foreground
	// wakes while keeping foreground fetch/control commands unthrottled.
	UploadThrottle *UploadThrottle
	// NativeS3 enables the in-process warm-pool Go S3 client for GetHead, PutHead, Fetch, and FetchChain instead of
	// spawning blink-store subprocesses per call.
	NativeS3 bool
	// Endpoint overrides the S3 endpoint URL (path-style) for unit tests.
	Endpoint string
	// HTTPClient overrides the HTTP client used by NativeS3 (tests).
	HTTPClient *http.Client
	// ReadGrant, when set, answers r's grant in bucket for its reads (A128): a signed read of r uses it when it reads
	// (WriteGrant.Read) and is usable, else the instance role (Env), counted in RoleReads. Reads that hold a presigned
	// GET (WithReads) use no credentials at all.
	ReadGrant func(ctx context.Context, bucket string, r Ref) (WriteGrant, error)

	pkmu       sync.RWMutex
	httpOnce   sync.Once
	fastClient *http.Client
	// roleReads counts reads signed with the instance role; readsScoped is SetReadsScoped's; roleLogged names the
	// sandboxes whose first such read was logged.
	roleReads   atomic.Int64
	readsScoped atomic.Bool
	roleLogMu   sync.Mutex
	roleLogged  map[string]bool
	// grantRefused is until when each sandbox's reads skip its grant, which S3 refused (grantRefusedHold).
	grantRefusedMu sync.Mutex
	grantRefused   map[string]time.Time
}

// BeginFlush lifts background upload throttling during urgent Spot-interruption or drain flushes.
func (b *BlinkStore) BeginFlush() func() {
	if b == nil || b.UploadThrottle == nil {
		return func() {}
	}
	return b.UploadThrottle.BeginFlush()
}

// SetPublicKeys replaces the shared image-signature verification keys atomically (from the controller's `image-keys`).
func (b *BlinkStore) SetPublicKeys(keys []string) {
	cp := append([]string(nil), keys...)
	b.pkmu.Lock()
	b.PublicKeys = cp
	b.pkmu.Unlock()
}

// publicKeys returns a snapshot of the shared image verification keys.
func (b *BlinkStore) publicKeys() []string {
	b.pkmu.RLock()
	defer b.pkmu.RUnlock()
	return append([]string(nil), b.PublicKeys...)
}

func (b *BlinkStore) run(ctx context.Context, args ...string) ([]byte, error) {
	return b.runKeys(ctx, nil, args...)
}

// localCommands are the blink-store commands that never touch the bucket: they run without credentials.
var localCommands = map[string]bool{"delta-checkpoint": true, "delta-digest": true, "delta-attach-signature": true}

// runKeys runs blink-store with keys on file descriptor 3 (a pipe): a key never touches a disk or an argument.
func (b *BlinkStore) runKeys(ctx context.Context, keys []Key, args ...string) ([]byte, error) {
	var extra []string
	if b.Env != nil && (len(args) == 0 || !localCommands[args[0]]) {
		var err error
		if extra, err = b.Env(ctx); err != nil {
			return nil, err
		}
	}
	return b.runKeysEnv(ctx, extra, keys, args...)
}

// runKeysEnv is runKeys with extra (credentials) added to the daemon's environment; nil adds nothing.
func (b *BlinkStore) runKeysEnv(ctx context.Context, extra []string, keys []Key, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, b.Bin, args...)
	if extra != nil {
		cmd.Env = append(os.Environ(), extra...)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if keys != nil {
		r, w, err := os.Pipe()
		if err != nil {
			return nil, err
		}
		cmd.ExtraFiles = []*os.File{r} // fd 3
		go func() {
			_, _ = w.WriteString(keyLines(keys))
			_ = w.Close()
		}()
		defer r.Close()
	}
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	var closeCG func()
	if b.UploadThrottle != nil && len(args) > 0 && backgroundUploadCommands[args[0]] {
		closeCG = b.UploadThrottle.attach(cmd)
	}
	startErr := cmd.Start()
	if closeCG != nil {
		closeCG()
	}
	if startErr != nil {
		return nil, fmt.Errorf("blink-store %s: %v", args[0], startErr)
	}
	if b.OOMScoreAdj != 0 {
		if err := setOOMScore(cmd.Process.Pid, b.OOMScoreAdj); err != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return nil, fmt.Errorf("blink-store %s: its kill preference could not be set: %w", args[0], err)
		}
	}
	err := cmd.Wait()
	out := stdout.Bytes()
	if err != nil {
		return out, fmt.Errorf("blink-store %s: %v: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// setOOMScore sets a process's kill preference (oom_score_adj); tests replace it.
var setOOMScore = func(pid, adj int) error {
	return os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte(strconv.Itoa(adj)), 0)
}

func (b *BlinkStore) bucketArgs(r Ref) []string {
	return []string{"--bucket", b.Bucket, "--region", b.Region, "--prefix", "state/" + r.Team}
}

// Domain is a team's trust domain, as image signatures name it.
func Domain(team string) string { return "t:" + team }

// rawDeltaBackend is optionally implemented by a Backend that also reports each delta's uncompressed raw_bytes so
// wakes reserve the exact expanded payload without under-reserving highly compressible data.
type rawDeltaBackend interface {
	MakeDeltaRaw(ctx context.Context, cur, prev, out string) (digest string, bytes, rawBytes int64, err error)
}

func (b *BlinkStore) MakeDelta(ctx context.Context, cur, prev, out string) (string, int64, error) {
	dg, bytes, _, err := b.MakeDeltaRaw(ctx, cur, prev, out)
	return dg, bytes, err
}

func (b *BlinkStore) MakeDeltaRaw(ctx context.Context, cur, prev, out string) (string, int64, int64, error) {
	raw, err := b.run(ctx, "delta-checkpoint", "--cur", cur, "--prev", prev, "--out", out)
	if err != nil {
		return "", 0, 0, err
	}
	var stats struct {
		BlobBytes int64 `json:"blob_bytes"`
		RawBytes  int64 `json:"raw_bytes"`
	}
	if err := json.Unmarshal(raw, &stats); err != nil {
		return "", 0, 0, fmt.Errorf("blink-store delta-checkpoint: %w", err)
	}
	dg, err := b.run(ctx, "delta-digest", out)
	if err != nil {
		return "", 0, 0, err
	}
	return strings.TrimSpace(string(dg)), stats.BlobBytes, stats.RawBytes, nil
}

func (b *BlinkStore) AttachSignature(ctx context.Context, dir, token string) error {
	args := []string{"delta-attach-signature", dir, token}
	if pks := b.publicKeys(); len(pks) > 0 {
		args = append(args, "--public-key", strings.Join(pks, ","))
	}
	_, err := b.run(ctx, args...)
	return err
}

// tagHex is how many hex digits of a digest an object name carries (blink-store's TAG_HEX).
const tagHex = 32

func (b *BlinkStore) Put(ctx context.Context, r Ref, seq int64, digest, dir string, key Key) (string, error) {
	if len(digest) < tagHex {
		return "", fmt.Errorf("blink-store delta-push: digest %q is too short", digest)
	}
	args := append([]string{"delta-push"}, b.bucketArgs(r)...)
	args = append(args, "--mode", "each", "--tag-digest", "--key-fd", "3", fmt.Sprintf("%s:%d:%s", r.ID, seq, dir))
	env, err := b.writeEnv(ctx, r)
	if err != nil {
		return "", err
	}
	if _, err := b.runKeysEnv(ctx, env, []Key{key}, args...); err != nil {
		return "", err
	}
	return fmt.Sprintf("state/%s/%s/r%d-%s", r.Team, r.ID, seq, digest[:tagHex]), nil
}

func (b *BlinkStore) Fetch(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string) error {
	if b.NativeS3 {
		return b.fastPull(ctx, r, chain, keys, base, out, true)
	}
	return b.pull(ctx, r, chain, keys, base, out, true)
}

// FetchChain is Fetch without the refusal of a head marked deleted (ChainFetcher): a kept checkpoint's chain, read
// only.
func (b *BlinkStore) FetchChain(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string) error {
	if b.NativeS3 {
		return b.fastPull(ctx, r, chain, keys, base, out, false)
	}
	return b.pull(ctx, r, chain, keys, base, out, false)
}

// pullArgs are delta-pull's arguments for chain of r over base into out.
func (b *BlinkStore) pullArgs(r Ref, chain []Delta, base, out string, refuseDeleted bool) []string {
	seqs, digests := make([]string, len(chain)), make([]string, len(chain))
	for i, d := range chain {
		seqs[i], digests[i] = strconv.FormatInt(d.Seq, 10), d.Digest
	}
	args := append([]string{"delta-pull"}, b.bucketArgs(r)...)
	args = append(args, "--mode", "each", "--name", r.ID, "--rounds", strings.Join(seqs, ","), "--digests", strings.Join(digests, ","),
		"--base-mem", filepath.Join(base, "mem"), "--base-disk", filepath.Join(base, "rootfs.ext4"), "--out", out)
	if refuseDeleted {
		args = append(args, "--refuse-deleted")
	}
	return append(args, "--public-key", strings.Join(b.publicKeys(), ","), "--domain", Domain(r.Team), "--keys-fd", "3")
}

func (b *BlinkStore) pull(ctx context.Context, r Ref, chain []Delta, keys []Key, base, out string, refuseDeleted bool) error {
	env, err := b.readEnv(ctx, r)
	if err != nil {
		return err
	}
	args := b.pullArgs(r, chain, base, out, refuseDeleted)
	if keys == nil {
		keys = []Key{} // an empty pipe: a sealed chain is then refused for want of a key
	}
	_, err = b.runKeysEnv(ctx, env, keys, args...)
	return err
}

func (b *BlinkStore) GetHead(ctx context.Context, r Ref) (Head, string, error) {
	if b.NativeS3 {
		return b.fastGetHead(ctx, r)
	}
	env, err := b.readEnv(ctx, r)
	if err != nil {
		return Head{}, "", err
	}
	args := append([]string{"head-get"}, b.bucketArgs(r)...)
	raw, err := b.runKeysEnv(ctx, env, nil, append(args, "--name", r.ID)...)
	if err != nil {
		return Head{}, "", err
	}
	var v struct {
		ETag *string `json:"etag"`
		Head Head    `json:"head"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return Head{}, "", fmt.Errorf("blink-store head-get: %w", err)
	}
	if v.ETag == nil {
		return Head{}, "", nil
	}
	if *v.ETag == "" {
		return Head{}, "", errors.New("blink-store head-get: the head has no ETag")
	}
	return v.Head, *v.ETag, nil
}

func (b *BlinkStore) PutHead(ctx context.Context, r Ref, h Head, etag string) (bool, error) {
	if hw, ok := headWriteFor(ctx, b.Bucket, r, time.Now()); ok {
		ok, err := b.presignedPutHead(ctx, hw, r, h, etag)
		if err == nil {
			return ok, nil
		}
		// Refused or unanswered: the write grant tries again. The write is conditional, so one that landed after all
		// makes this one fail its precondition, and the caller reads the head again.
		log.Printf("stored %s: presigned head write failed (%v); trying the write grant", r.ID, err)
	}
	if b.NativeS3 {
		return b.fastPutHead(ctx, r, h, etag)
	}
	body, err := json.Marshal(h)
	if err != nil {
		return false, err
	}
	f, err := os.CreateTemp("", "head-*.json")
	if err != nil {
		return false, err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(body); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	args := append([]string{"head-put"}, b.bucketArgs(r)...)
	args = append(args, "--name", r.ID)
	if etag == "" {
		args = append(args, "--if-absent")
	} else {
		args = append(args, "--if-match", etag)
	}
	env, err := b.writeEnv(ctx, r)
	if err != nil {
		return false, err
	}
	raw, err := b.runKeysEnv(ctx, env, nil, append(args, f.Name())...)
	if err != nil {
		if strings.Contains(err.Error(), "AccessDenied") {
			return false, fmt.Errorf("%w: blink-store head-put: %v", ErrWriteRefused, err)
		}
		return false, err
	}
	var v struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return false, fmt.Errorf("blink-store head-put: %w", err)
	}
	return v.OK, nil
}

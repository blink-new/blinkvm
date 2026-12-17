package stored

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Scoped reads (A128). A host reads a sandbox's stored state only with what the controller gives it for that sandbox:
// GETs it presigned for one operation (a wake, a prefetch, a delete, a restore), or a grant whose session policy covers
// the sandbox's prefix. Once a deployment scopes host reads, the host's own instance role reads nothing under state/,
// so root on one host cannot read other teams' heads, chains or object names. Until then a read with neither falls back
// to the instance role, and every such read is counted (RoleReads), so a rollout can prove none are left first.

// PresignedGet is one object's GET the controller presigned for this host: the URL and when it stops working.
type PresignedGet struct {
	URL       string
	ExpiresMs int64
}

// readURLMargin is how long before its end a presigned GET is no longer used: a request sent with it must reach S3
// in time, and a ranged GET of a large blob may start late in a fetch.
const readURLMargin = 30 * time.Second

// readMoreTimeout bounds one request for more presigned GETs (Reads.More): past it the read is signed instead.
const readMoreTimeout = 5 * time.Second

// readMoreBatch is the most keys one request for more presigned GETs names (the controller answers at most 2,001): a
// longer chain's are asked for in several.
const readMoreBatch = 2000

// ErrReadsRefused is a request for more presigned GETs the controller answered with a refusal (Reads.More's error wraps
// it): its keys are held back readMoreBackoff, where a request that got no answer is held back readMoreRetry only.
var ErrReadsRefused = errors.New("stored: the controller refused presigned GETs")

// errEndLeftToController is S3 refusing the instance role a read made by a sandbox's own end here (Stored.Delete)
// while the controller scopes reads: the deployment denies the role reads (part B), and the controller's own delete
// marks the head instead.
var errEndLeftToController = errors.New("stored: S3 refuses this host's role the sandbox's head (scoped reads)")

type ownEndKey struct{}

// withOwnEnd marks ctx's reads as a sandbox's own end here (Stored.Delete): a best-effort mark that the controller's
// delete repeats. Its reads with the instance role are not counted in RoleReads, and S3 refusing one ends it quietly.
func withOwnEnd(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownEndKey{}, true)
}

// ownEnd says ctx's reads are a sandbox's own end here (withOwnEnd).
func ownEnd(ctx context.Context) bool {
	v, _ := ctx.Value(ownEndKey{}).(bool)
	return v
}

// ownEndRefused is errEndLeftToController when resp is S3 refusing the instance role (AccessDenied) a read of a
// sandbox's own end while reads are scoped; any other answer is returned as it is.
func (b *BlinkStore) ownEndRefused(ctx context.Context, resp *http.Response) (*http.Response, error) {
	if resp.StatusCode != http.StatusForbidden || !ownEnd(ctx) || !b.ReadsScoped() {
		return resp, nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if s3ErrorCode(body) == "AccessDenied" {
		return nil, credsErr{errEndLeftToController}
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return resp, nil
}

// readMoreBackoff is how long a key the controller refused a GET for, or whose GET S3 refused, is not asked for again:
// a refusal costs one request per key, not one per ranged read of it. A request that got no answer at all (a timeout,
// a dropped link) holds its keys back for readMoreRetry only, so a slow controller is asked again soon.
const (
	readMoreBackoff = 30 * time.Second
	readMoreRetry   = 5 * time.Second
)

// Reads are the presigned GETs one operation holds in one bucket. A wake is given its head's GET with the wake, and asks
// for its chain's objects (More) as soon as it has read the head, while it writes the head: the controller signs them
// locally, so no wake waits on STS. Every method is safe for concurrent use.
type Reads struct {
	// Bucket is the bucket the GETs are for: a read of another bucket never uses them.
	Bucket string
	// More asks the controller to presign GETs of keys (stored-read-request) and answers those it signed; nil: the
	// operation holds only what it was given.
	More func(ctx context.Context, keys []string) (map[string]PresignedGet, error)
	// Now is the clock (tests); nil is time.Now.
	Now func() time.Time

	mu     sync.Mutex
	urls   map[string]PresignedGet
	flight map[string]*readFlight
	// missed is until when each key that was asked for and not given is not asked for again (readMoreBackoff,
	// readMoreRetry).
	missed map[string]time.Time
}

type readFlight struct {
	done chan struct{}
}

// NewReads holds given (the GETs a message carried) for bucket, and asks more for any other key a read needs.
func NewReads(bucket string, given map[string]PresignedGet, more func(ctx context.Context, keys []string) (map[string]PresignedGet, error)) *Reads {
	r := &Reads{Bucket: bucket, More: more}
	for k, g := range given {
		r.Add(k, g)
	}
	return r
}

func (r *Reads) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Add holds g as key's GET; an empty URL is ignored.
func (r *Reads) Add(key string, g PresignedGet) {
	if r == nil || key == "" || g.URL == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.urls == nil {
		r.urls = map[string]PresignedGet{}
	}
	r.urls[key] = g
}

// get answers key's GET while it has readURLMargin or more left.
func (r *Reads) get(key string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g, ok := r.urls[key]
	if !ok || g.URL == "" || !r.now().Add(readURLMargin).Before(time.UnixMilli(g.ExpiresMs)) {
		return "", false
	}
	return g.URL, true
}

// drop forgets key's GET (S3 refused it) and does not ask for another for readMoreBackoff: the next reads of key are
// signed.
func (r *Reads) drop(key string) {
	r.mu.Lock()
	delete(r.urls, key)
	r.mu.Unlock()
	r.miss(key, readMoreBackoff)
}

// miss holds key back from requests for more GETs for hold.
func (r *Reads) miss(key string, hold time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.missed == nil {
		r.missed = map[string]time.Time{}
	}
	r.missed[key] = r.now().Add(hold)
}

// Prepare asks for the GETs of keys this operation lacks, in the background, once each: a wake calls it with its chain
// right after reading the head, so the answer arrives while it writes the head.
func (r *Reads) Prepare(ctx context.Context, keys []string) {
	if r == nil || r.More == nil {
		return
	}
	r.mu.Lock()
	var want []string
	fl := &readFlight{done: make(chan struct{})}
	now := r.now()
	for _, k := range keys {
		if g, ok := r.urls[k]; ok && now.Add(readURLMargin).Before(time.UnixMilli(g.ExpiresMs)) {
			continue
		}
		if until, ok := r.missed[k]; ok && now.Before(until) {
			continue
		}
		if f := r.flight[k]; f != nil {
			select {
			case <-f.done:
			default:
				continue
			}
		}
		if r.flight == nil {
			r.flight = map[string]*readFlight{}
		}
		r.flight[k] = fl
		want = append(want, k)
	}
	r.mu.Unlock()
	if len(want) == 0 {
		return
	}
	go func() {
		defer close(fl.done)
		for i := 0; i < len(want); i += readMoreBatch {
			batch := want[i:min(i+readMoreBatch, len(want))]
			mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readMoreTimeout)
			got, err := r.More(mctx, batch)
			cancel()
			if err != nil {
				log.Printf("stored: presigned reads of %d objects not given (%v); those reads are signed", len(batch), err)
			}
			for k, g := range got {
				r.Add(k, g)
			}
			hold := readMoreBackoff
			if err != nil && !errors.Is(err, ErrReadsRefused) {
				hold = readMoreRetry
			}
			for _, k := range batch {
				if _, ok := got[k]; !ok {
					r.miss(k, hold)
				}
			}
		}
	}()
}

// Ensure is Prepare, then waits until every request for keys has answered (or ctx ends). A key left without a GET is
// read signed, as before.
func (r *Reads) Ensure(ctx context.Context, keys []string) {
	if r == nil {
		return
	}
	r.Prepare(ctx, keys)
	r.mu.Lock()
	var waits []chan struct{}
	seen := map[*readFlight]bool{}
	for _, k := range keys {
		if f := r.flight[k]; f != nil && !seen[f] {
			seen[f] = true
			waits = append(waits, f.done)
		}
	}
	r.mu.Unlock()
	for _, w := range waits {
		select {
		case <-w:
		case <-ctx.Done():
			return
		}
	}
}

type readsKey struct{}

// WithReads has every read of r.Bucket under ctx use r's presigned GETs.
func WithReads(ctx context.Context, r *Reads) context.Context {
	if r == nil {
		return ctx
	}
	return context.WithValue(ctx, readsKey{}, r)
}

// ReadsFrom is the presigned GETs ctx carries (WithReads), or nil.
func ReadsFrom(ctx context.Context) *Reads {
	r, _ := ctx.Value(readsKey{}).(*Reads)
	return r
}

type readRefKey struct{}

// withReadRef names the sandbox (or kept checkpoint) a read under ctx is for, so read credentials can be its grant.
func withReadRef(ctx context.Context, r Ref) context.Context {
	return context.WithValue(ctx, readRefKey{}, r)
}

func readRefFrom(ctx context.Context) (Ref, bool) {
	r, ok := ctx.Value(readRefKey{}).(Ref)
	return r, ok && r.Team != "" && r.ID != ""
}

// chainReadKeys are the objects a fetch of chain reads: each delta's delta.json and blob.
func chainReadKeys(r Ref, chain []Delta) []string {
	keys := make([]string, 0, 2*len(chain))
	for _, d := range chain {
		if len(d.Digest) < tagHex {
			continue
		}
		keys = append(keys, taggedObjectKey(r, d.Seq, d.Digest, "delta.json"), taggedObjectKey(r, d.Seq, d.Digest, "blob"))
	}
	return keys
}

// HeadKey is the object key of r's head.
func HeadKey(r Ref) string { return headObjectKey(r) }

// PrepareChainReads asks, in the background, for the presigned GETs of chain's objects that ctx's reads lack (a wake,
// once it has read the head; see Reads.Prepare). Nothing happens without presigned reads for this bucket.
func (b *BlinkStore) PrepareChainReads(ctx context.Context, r Ref, chain []Delta) {
	if rd := ReadsFrom(ctx); rd != nil && rd.Bucket == b.Bucket && b.NativeS3 {
		rd.Prepare(ctx, chainReadKeys(r, chain))
	}
}

// chainReadPreparer is a Backend that can ask for a chain's presigned GETs ahead of its fetch (BlinkStore).
type chainReadPreparer interface {
	PrepareChainReads(ctx context.Context, r Ref, chain []Delta)
}

// prepareChainReads is PrepareChainReads on a backend that has it.
func prepareChainReads(ctx context.Context, be Backend, r Ref, chain []Delta) {
	if p, ok := be.(chainReadPreparer); ok && len(chain) > 0 {
		p.PrepareChainReads(ctx, r, chain)
	}
}

// presignedGet answers the presigned GET ctx's reads hold for key in this bucket, if it is the URL this store would
// read key at with the query added: a URL for another bucket, host or object is never used.
func (b *BlinkStore) presignedGet(ctx context.Context, key string) (*url.URL, bool) {
	rd := ReadsFrom(ctx)
	if rd == nil || rd.Bucket != b.Bucket {
		return nil, false
	}
	raw, ok := rd.get(key)
	if !ok {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, false
	}
	want, _, _, err := b.s3URL(key)
	if err != nil {
		return nil, false
	}
	w, err := url.Parse(want)
	if err != nil || u.Scheme != w.Scheme || u.Host != w.Host || u.EscapedPath() != w.EscapedPath() || u.RawQuery == "" ||
		u.Query().Get("X-Amz-Signature") == "" {
		return nil, false
	}
	return u, true
}

// credsErr is a read whose credentials could not be had: it is never tried again.
type credsErr struct{ err error }

func (e credsErr) Error() string { return e.err.Error() }
func (e credsErr) Unwrap() error { return e.err }

// readCreds are the credentials a signed read under ctx uses: the grant of the sandbox it is for, when ReadGrant has
// one that covers it, else the instance role's (role true: counted in RoleReads).
func (b *BlinkStore) readCreds(ctx context.Context) (c s3Creds, role bool, err error) {
	if r, ok := readRefFrom(ctx); ok {
		if g, ok := b.readGrant(ctx, r); ok {
			return g.creds(), false, nil
		}
	}
	c, err = b.s3Creds(ctx)
	return c, true, err
}

// readGrant is r's grant in this bucket when it reads and is usable now (ReadGrant). Anything else, a refusal or a
// grant that only writes included, leaves the read to the instance role.
func (b *BlinkStore) readGrant(ctx context.Context, r Ref) (WriteGrant, bool) {
	// A sandbox's own end here (Stored.Delete) asks the controller for nothing: the controller has ended the sandbox, so
	// it would refuse, and its own delete marks the head. Its read goes with the instance role; S3 refusing that leaves
	// the head to the controller (errEndLeftToController).
	if b.ReadGrant == nil || ownEnd(ctx) {
		return WriteGrant{}, false
	}
	g, err := b.ReadGrant(ctx, b.Bucket, r)
	if err != nil || !g.Read || !g.Usable(b.Bucket, r, time.Now()) {
		return WriteGrant{}, false
	}
	return g, true
}

// readSigner is a signer of reads under ctx (readCreds).
func (b *BlinkStore) readSigner(ctx context.Context) (*s3Signer, error) {
	c, role, err := b.readCreds(ctx)
	if err != nil {
		return nil, err
	}
	s := newS3Signer(c, b.Region, time.Now())
	s.role = role
	return s, nil
}

// readEnv is the credential environment of a blink-store command that reads r's objects: its grant when ReadGrant has
// one, else the daemon's (Env, the instance role), counted in RoleReads.
func (b *BlinkStore) readEnv(ctx context.Context, r Ref) ([]string, error) {
	if g, ok := b.readGrant(ctx, r); ok {
		return g.env(), nil
	}
	if !ownEnd(ctx) {
		b.noteRoleRead(r)
	}
	if b.Env == nil {
		return nil, nil
	}
	return b.Env(ctx)
}

// noteRoleRead counts one read of r's stored state signed with the instance role while the controller scopes reads, and
// logs the first of each sandbox's: before then every read is the role's, and none is counted.
func (b *BlinkStore) noteRoleRead(r Ref) {
	if !b.ReadsScoped() {
		return
	}
	b.roleReads.Add(1)
	key := r.Team + "/" + r.ID
	b.roleLogMu.Lock()
	if b.roleLogged == nil {
		b.roleLogged = map[string]bool{}
	}
	first := !b.roleLogged[key] && len(b.roleLogged) < 1024
	if first {
		b.roleLogged[key] = true
	}
	b.roleLogMu.Unlock()
	if first {
		log.Printf("stored: read %s's stored state in %s with the instance role (no presigned GET or read grant)", key, b.Bucket)
	}
}

// RoleReads is how many reads of stored state this store signed with the instance role while the controller scoped its
// reads (a host whose reads are all presigned or granted reports 0).
func (b *BlinkStore) RoleReads() int64 { return b.roleReads.Load() }

// SetReadsScoped records whether the controller scopes this host's reads (it sends presigned GETs and read grants):
// only then is a read with the instance role logged, as one that should not happen.
func (b *BlinkStore) SetReadsScoped(on bool) { b.readsScoped.Store(on) }

// ReadsScoped is SetReadsScoped's last value.
func (b *BlinkStore) ReadsScoped() bool { return b.readsScoped.Load() }

// doRead sends one read of key: a GET by the presigned URL ctx's reads hold for it, else a request signed with signer
// (or with fresh read credentials when signer is nil or fresh). A presigned GET S3 refuses (403: it expired, or its
// signer may not read) is sent again at once, signed, and its URL is forgotten. rng is a Range header or "".
func (b *BlinkStore) doRead(ctx context.Context, method, key, rng string, signer *s3Signer, fresh bool) (*http.Response, error) {
	if method == http.MethodGet {
		u, ok := b.presignedGet(ctx, key)
		if rd := ReadsFrom(ctx); !ok && rd != nil && rd.Bucket == b.Bucket && rd.More != nil {
			// No GET held for it, or one about to end (a long fetch): ask for it again before signing the read.
			rd.Ensure(ctx, []string{key})
			u, ok = b.presignedGet(ctx, key)
		}
		if ok {
			req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
			if err != nil {
				return nil, credsErr{errors.New("stored s3: a presigned GET could not be built")}
			}
			if rng != "" {
				req.Header.Set("Range", rng)
			}
			resp, err := b.httpClient().Do(req)
			if err != nil {
				// Never the URL: it carries the session's token and the object's signature.
				return nil, redactPresignedGetError(err)
			}
			switch {
			case resp.StatusCode == http.StatusForbidden:
				resp.Body.Close()
				ReadsFrom(ctx).drop(key)
			case resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound:
				// An S3 error body of a presigned request may echo its query: only its code goes on.
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				resp.Body.Close()
				resp.Body = io.NopCloser(strings.NewReader(s3ErrorCode(body)))
				return resp, nil
			default:
				return resp, nil
			}
		}
	}
	rawURL, host, canonURI, err := b.s3URL(key)
	if err != nil {
		return nil, credsErr{err}
	}
	s := signer
	if s == nil || fresh {
		if s, err = b.readSigner(ctx); err != nil {
			return nil, credsErr{err}
		}
	}
	send := func(s *s3Signer) (*http.Response, error) {
		if s.role && !ownEnd(ctx) {
			r, _ := readRefFrom(ctx)
			b.noteRoleRead(r)
		}
		req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
		if err != nil {
			return nil, credsErr{err}
		}
		if rng != "" {
			req.Header.Set("Range", rng)
		}
		s.sign(req, host, canonURI, emptySHA256Hex, time.Now())
		return b.httpClient().Do(req)
	}
	ref, _ := readRefFrom(ctx)
	roleSigner := func() (*s3Signer, error) {
		c, err := b.s3Creds(ctx)
		if err != nil {
			return nil, credsErr{err}
		}
		rs := newS3Signer(c, b.Region, time.Now())
		rs.role = true
		return rs, nil
	}
	if !s.role && b.grantRefusedNow(ref) {
		// Its grant was refused a moment ago: straight to the role, not a refused request first on every read.
		if s, err = roleSigner(); err != nil {
			return nil, err
		}
	}
	resp, err := send(s)
	if err != nil {
		return resp, err
	}
	if s.role {
		return b.ownEndRefused(ctx, resp)
	}
	if resp.StatusCode != http.StatusForbidden {
		return resp, nil
	}
	// A grant S3 refuses (its writer role may not read yet: Terraform behind the controller's flag) is not the end: the
	// host's own role, counted in RoleReads, still reads until the deployment denies it.
	resp.Body.Close()
	b.markGrantRefused(ref)
	rs, err := roleSigner()
	if err != nil {
		return nil, err
	}
	if resp, err = send(rs); err != nil {
		return resp, err
	}
	return b.ownEndRefused(ctx, resp)
}

// grantRefusedHold is how long a sandbox's reads go straight to the role after S3 refused its grant.
const grantRefusedHold = time.Minute

func grantRefusedKey(bucket string, r Ref) string { return bucket + "|" + r.Team + "|" + r.ID }

// markGrantRefused has r's reads in this bucket skip its grant for grantRefusedHold.
func (b *BlinkStore) markGrantRefused(r Ref) {
	b.grantRefusedMu.Lock()
	defer b.grantRefusedMu.Unlock()
	now := time.Now()
	if b.grantRefused == nil {
		b.grantRefused = map[string]time.Time{}
	}
	if len(b.grantRefused) >= 1024 {
		for k, until := range b.grantRefused {
			if !now.Before(until) {
				delete(b.grantRefused, k)
			}
		}
	}
	b.grantRefused[grantRefusedKey(b.Bucket, r)] = now.Add(grantRefusedHold)
}

// grantRefusedNow says r's grant in this bucket was refused within grantRefusedHold.
func (b *BlinkStore) grantRefusedNow(r Ref) bool {
	b.grantRefusedMu.Lock()
	defer b.grantRefusedMu.Unlock()
	until, ok := b.grantRefused[grantRefusedKey(b.Bucket, r)]
	return ok && time.Now().Before(until)
}

// readErr is doRead's error as an S3 retry sees it: credentials that could not be had end the read, a transport error
// is tried again.
func readErr(ctx context.Context, err error) error {
	var ce credsErr
	if errors.As(err, &ce) {
		return ce.err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return retryableErr{err}
}

// credsFromEnv reads AWS_* credentials from env.
func credsFromEnv(env []string) s3Creds {
	var c s3Creds
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		switch k {
		case "AWS_ACCESS_KEY_ID":
			c.accessKey = v
		case "AWS_SECRET_ACCESS_KEY":
			c.secretKey = v
		case "AWS_SESSION_TOKEN":
			c.sessionToken = v
		}
	}
	return c
}

// chainSigner is the signer of a fetch or check of r's chain. It first waits for the presigned GETs of the chain's
// objects the operation asked for (Reads.Ensure), then has read credentials ready for any object without one. When
// every object has a presigned GET, credentials that cannot be had do not stop it (a nil signer).
func (b *BlinkStore) chainSigner(ctx context.Context, r Ref, chain []Delta) (*s3Signer, error) {
	keys := chainReadKeys(r, chain)
	if rd := ReadsFrom(ctx); rd != nil && rd.Bucket == b.Bucket {
		rd.Ensure(ctx, keys)
	}
	s, err := b.readSigner(ctx)
	if err == nil {
		return s, nil
	}
	for _, k := range keys {
		if _, ok := b.presignedGet(ctx, k); !ok {
			return nil, err
		}
	}
	return nil, nil
}

// PresignedURL is the URL this store reads key at, with a presigned GET's query (every SigV4 parameter but the
// signature) and signature added: the form the controller signs (StoredReads).
func (b *BlinkStore) PresignedURL(key, query, sig string) (string, error) {
	if query == "" || sig == "" || strings.ContainsAny(query, "#") || strings.Contains(query, "X-Amz-Signature=") {
		return "", errors.New("stored s3: not a presigned GET's query and signature")
	}
	raw, _, _, err := b.s3URL(key)
	if err != nil {
		return "", err
	}
	return raw + "?" + query + "&X-Amz-Signature=" + url.QueryEscape(sig), nil
}

// roleProbeKey is an object under state/ that no sandbox has: no team is named so.
const roleProbeKey = "state/odr-role-probe/none/head"

// ProbeRoleRead asks S3, with the instance role alone, for an object under state/ that no sandbox has (A128): true
// when S3 answers 404, as it does while the role may read and list stored state; false when it answers 403
// AccessDenied, as it does once the deployment denies host roles every read. Any other answer (another 403, such as a
// skewed clock) is an error.
func (b *BlinkStore) ProbeRoleRead(ctx context.Context) (bool, error) {
	c, err := b.s3Creds(ctx)
	if err != nil {
		return false, err
	}
	rawURL, host, canonURI, err := b.s3URL(roleProbeKey)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Range", "bytes=0-0")
	signS3Request(req, host, canonURI, b.Region, c, emptySHA256Hex, time.Now())
	resp, err := b.httpClient().Do(req)
	if err != nil {
		return false, err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotFound:
		return true, nil
	case resp.StatusCode == http.StatusForbidden && s3ErrorCode(body) == "AccessDenied":
		return false, nil
	}
	return false, fmt.Errorf("stored s3: the role probe was answered HTTP %d %s", resp.StatusCode, s3ErrorCode(body))
}

// redactPresignedGetError is a presigned GET's transport error without its URL.
func redactPresignedGetError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("presigned GET %s: %w", strings.ToLower(ue.Op), ue.Err)
	}
	return err
}

// PresignedFor is the URL a read of key through be under ctx would use, from ctx's presigned GETs (WithReads).
func PresignedFor(ctx context.Context, be *BlinkStore, key string) (string, bool) {
	u, ok := be.presignedGet(ctx, key)
	if !ok {
		return "", false
	}
	return u.String(), true
}

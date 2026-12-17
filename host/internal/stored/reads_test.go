package stored

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// A128: hosts read stored state only with presigned GETs or a read grant; the instance role reads nothing under
// state/. iamS3 is S3 as IAM and the bucket policy answer after part B (scoped host reads): it checks each request's
// SigV4 signature (header or presigned query) and lets each principal read only its prefixes.

const (
	iamBucket   = "stored-a128"
	iamEast     = "stored-a128-east"
	iamRegion   = "us-east-2"
	roleAKID    = "AKIDROLE"
	roleSecret  = "role-secret"
	writerAKID  = "AKIDWRITER"
	writerSec   = "writer-secret"
	writerToken = "writer-session-token"
)

type iamPrincipal struct {
	name   string
	secret string
	// get, list and put are the "<bucket>/<key prefix>" the principal may GET (and HEAD), list (a missing object then
	// answers 404, not 403) and PUT.
	get, list, put []string
}

type iamReq struct {
	who, method, key string
	status           int
}

type iamS3 struct {
	t     *testing.T
	inner *fakeS3Server
	srv   *httptest.Server
	now   func() time.Time

	mu         sync.Mutex
	principals map[string]iamPrincipal
	log        []iamReq
	// presigned, when set, answers every presigned request instead (a dropped connection, an S3 error).
	presigned func(w http.ResponseWriter, r *http.Request) bool
}

func hasPrefixIn(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// newIAMS3 is S3 after part B: the role may write state/ (A106 is not simulated here) and read none of it; the
// controller's writer session (which presigns) may read and list all of state/ in both buckets.
func newIAMS3(t *testing.T) *iamS3 {
	t.Helper()
	f := &iamS3{t: t, inner: newFakeS3Server(t), now: time.Now, principals: map[string]iamPrincipal{}}
	f.principals[roleAKID] = iamPrincipal{name: "role", secret: roleSecret,
		put: []string{iamBucket + "/state/", iamEast + "/state/"}}
	f.principals[writerAKID] = iamPrincipal{name: "writer", secret: writerSec,
		get: []string{iamBucket + "/state/", iamEast + "/state/"}, list: []string{iamBucket + "/state/", iamEast + "/state/"}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

// grant adds a read grant of one sandbox's prefix in bucket (list says whether its policy lists that prefix too) and
// answers it as the controller sends it (Read set).
func (f *iamS3) grant(bucket string, r Ref, list bool) WriteGrant {
	akid := "AKIDG" + strings.ToUpper(strings.NewReplacer("-", "", "_", "").Replace(r.Team+r.ID))
	p := iamPrincipal{name: "grant:" + r.Team + "/" + r.ID, secret: "grant-secret-" + r.ID}
	prefix := bucket + "/state/" + r.Team + "/" + r.ID + "/"
	p.get, p.put = []string{prefix}, []string{prefix}
	if list {
		p.list = []string{prefix}
	}
	f.mu.Lock()
	f.principals[akid] = p
	f.mu.Unlock()
	return WriteGrant{Bucket: bucket, Team: r.Team, ID: r.ID, AccessKeyID: akid, SecretAccessKey: p.secret,
		SessionToken: "grant-token", Expires: time.Now().Add(time.Hour), Read: true}
}

// forget clears the request log.
func (f *iamS3) forget() {
	f.mu.Lock()
	f.log = nil
	f.mu.Unlock()
}

func (f *iamS3) requests(who string) []iamReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []iamReq
	for _, r := range f.log {
		if who == "" || r.who == who {
			out = append(out, r)
		}
	}
	return out
}

// awsEncode is SigV4's URI encoding: every byte but A-Z a-z 0-9 - _ . ~ is %XX (and / too unless keepSlash).
func awsEncode(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
			c == '~' || (keepSlash && c == '/') {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func canonicalQuery(q url.Values) string {
	var parts []string
	for k, vs := range q {
		if k == "X-Amz-Signature" {
			continue
		}
		for _, v := range vs {
			parts = append(parts, awsEncode(k, false)+"="+awsEncode(v, false))
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, "&")
}

func sigKey(secret, date string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	k = hmacSHA256(k, []byte(iamRegion))
	k = hmacSHA256(k, []byte("s3"))
	return hmacSHA256(k, []byte("aws4_request"))
}

func sigOf(secret, amzDate, canonReq string) string {
	sum := sha256.Sum256([]byte(canonReq))
	sts := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + amzDate[:8] + "/" + iamRegion + "/s3/aws4_request\n" + hex.EncodeToString(sum[:])
	return hex.EncodeToString(hmacSHA256(sigKey(secret, amzDate[:8]), []byte(sts)))
}

// presign is a GET of key in bucket signed with the writer's session the way the controller presigns one
// (SignedHeaders=host, UNSIGNED-PAYLOAD), for ttl from now, at the URL a host of this endpoint reads key at.
func (f *iamS3) presign(bucket, key string, ttl time.Duration) PresignedGet {
	now := f.now()
	u, err := url.Parse(f.srv.URL + "/" + bucket + "/" + encodeS3Path(key))
	if err != nil {
		f.t.Fatal(err)
	}
	amzDate := now.UTC().Format("20060102T150405Z")
	q := url.Values{}
	q.Set("X-Amz-Algorithm", "AWS4-HMAC-SHA256")
	q.Set("X-Amz-Credential", writerAKID+"/"+amzDate[:8]+"/"+iamRegion+"/s3/aws4_request")
	q.Set("X-Amz-Date", amzDate)
	q.Set("X-Amz-Expires", strconv.Itoa(int(ttl/time.Second)))
	q.Set("X-Amz-Security-Token", writerToken)
	q.Set("X-Amz-SignedHeaders", "host")
	cq := canonicalQuery(q)
	sig := sigOf(writerSec, amzDate, "GET\n"+u.EscapedPath()+"\n"+cq+"\nhost:"+u.Host+"\n\nhost\nUNSIGNED-PAYLOAD")
	u.RawQuery = cq + "&X-Amz-Signature=" + sig
	return PresignedGet{URL: u.String(), ExpiresMs: now.Add(ttl).UnixMilli()}
}

// authenticate answers the principal that signed r, or why S3 would refuse its signature.
func (f *iamS3) authenticate(r *http.Request) (iamPrincipal, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	if sig := q.Get("X-Amz-Signature"); sig != "" {
		cred := strings.SplitN(q.Get("X-Amz-Credential"), "/", 2)
		p, ok := f.principals[cred[0]]
		if !ok {
			return p, errors.New("InvalidAccessKeyId")
		}
		amzDate := q.Get("X-Amz-Date")
		at, err := time.Parse("20060102T150405Z", amzDate)
		if err != nil {
			return p, errors.New("bad X-Amz-Date")
		}
		exp, _ := strconv.Atoi(q.Get("X-Amz-Expires"))
		if q.Get("X-Amz-SignedHeaders") != "host" {
			return p, errors.New("unexpected signed headers")
		}
		want := sigOf(p.secret, amzDate, r.Method+"\n"+r.URL.EscapedPath()+"\n"+canonicalQuery(q)+"\nhost:"+r.Host+"\n\nhost\nUNSIGNED-PAYLOAD")
		if want != sig {
			return p, errors.New("SignatureDoesNotMatch")
		}
		if f.now().After(at.Add(time.Duration(exp) * time.Second)) {
			return p, errors.New("Request has expired")
		}
		return p, nil
	}
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ")
	fields := map[string]string{}
	for _, part := range strings.Split(auth, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		fields[k] = v
	}
	cred := strings.SplitN(fields["Credential"], "/", 2)
	p, ok := f.principals[cred[0]]
	if !ok {
		return p, errors.New("InvalidAccessKeyId")
	}
	signed := strings.Split(fields["SignedHeaders"], ";")
	var hdrs strings.Builder
	for _, h := range signed {
		v := r.Header.Get(h)
		if h == "host" {
			v = r.Host
		}
		hdrs.WriteString(h + ":" + strings.TrimSpace(v) + "\n")
	}
	amzDate := r.Header.Get("X-Amz-Date")
	want := sigOf(p.secret, amzDate, r.Method+"\n"+r.URL.EscapedPath()+"\n\n"+hdrs.String()+"\n"+fields["SignedHeaders"]+"\n"+
		r.Header.Get("X-Amz-Content-Sha256"))
	if want != fields["Signature"] {
		return p, errors.New("SignatureDoesNotMatch")
	}
	return p, nil
}

func (f *iamS3) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	hook := f.presigned
	f.mu.Unlock()
	if hook != nil && r.URL.Query().Get("X-Amz-Signature") != "" && hook(w, r) {
		return
	}
	full := strings.TrimPrefix(r.URL.Path, "/") // "<bucket>/<key>"
	_, key, _ := strings.Cut(full, "/")
	p, err := f.authenticate(r)
	note := func(status int) {
		f.mu.Lock()
		f.log = append(f.log, iamReq{who: p.name, method: r.Method, key: key, status: status})
		f.mu.Unlock()
	}
	if err != nil {
		note(http.StatusForbidden)
		s3Denied(w, err.Error())
		return
	}
	var allowed bool
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		allowed = hasPrefixIn(full, p.get)
	case http.MethodPut:
		allowed = hasPrefixIn(full, p.put)
	}
	if !allowed {
		note(http.StatusForbidden)
		s3Denied(w, "Access Denied")
		return
	}
	if r.Method != http.MethodPut {
		f.inner.mu.Lock()
		_, exists := f.inner.objs[full]
		f.inner.mu.Unlock()
		if !exists && !hasPrefixIn(full, p.list) {
			// No s3:ListBucket on it: S3 hides whether the object exists.
			note(http.StatusForbidden)
			s3Denied(w, "Access Denied")
			return
		}
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, f.inner.srv.URL+"/"+full, r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	for _, h := range []string{"Range", "If-Match", "If-None-Match"} {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	req.ContentLength = r.ContentLength
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 checked")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"ETag", "Content-Range", "Content-Length"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	note(resp.StatusCode)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// s3Denied answers 403 as S3 does: an XML error whose code is AccessDenied.
func s3Denied(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(http.StatusForbidden)
	fmt.Fprintf(w, "<Error><Code>AccessDenied</Code><Message>%s</Message></Error>", msg)
}

// controller presigns, for one operation, GETs of keys under the allowed prefixes only (stored-read-request).
func (f *iamS3) controller(bucket string, allowed ...string) func(context.Context, []string) (map[string]PresignedGet, error) {
	return func(_ context.Context, keys []string) (map[string]PresignedGet, error) {
		out := map[string]PresignedGet{}
		for _, k := range keys {
			if !hasPrefixIn(k, allowed) {
				return nil, fmt.Errorf("refused: %s", k)
			}
			out[k] = f.presign(bucket, k, 10*time.Minute)
		}
		return out, nil
	}
}

func roleEnv(context.Context) ([]string, error) {
	return []string{"AWS_ACCESS_KEY_ID=" + roleAKID, "AWS_SECRET_ACCESS_KEY=" + roleSecret, "AWS_SESSION_TOKEN=role-token"}, nil
}

// a128Chain is a sandbox's three-delta stored chain in bucket, written by another host (holder host-a, epoch 1), the
// key it is sealed under, the image key it is signed with, and a base directory it applies over.
type a128Chain struct {
	ref   Ref
	key   Key
	pub   string
	base  string
	chain []Delta
}

func storeA128Chain(t *testing.T, f *iamS3, bucket string, r Ref, epoch int64, seed byte) a128Chain {
	t.Helper()
	k, kRaw := testKeyOf(seed)
	var signSeed [32]byte
	for i := range signSeed {
		signSeed[i] = seed + 1
	}
	const memSize, diskSize = 2 << 20, 1 << 20
	base := t.TempDir()
	if err := os.WriteFile(filepath.Join(base, fastCKMem), bytes.Repeat([]byte{0x11}, memSize), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, fastCKDisk), bytes.Repeat([]byte{0x22}, diskSize), 0o640); err != nil {
		t.Fatal(err)
	}
	var chain []Delta
	var pub string
	for seq := int64(1); seq <= 3; seq++ {
		d, p, _ := buildTestSealedDelta(t, f.inner, bucket, r, seq, k, kRaw, signSeed,
			[]byte(fmt.Sprintf("vmstate-%s-%d", r.ID, seq)), nil,
			memSize, []struct {
				off  uint64
				data []byte
			}{{off: uint64(seq) * 4096, data: bytes.Repeat([]byte{byte(seq)}, 4096)}},
			diskSize, nil)
		chain, pub = append(chain, d), p
	}
	h := Head{Epoch: epoch, Holder: "host-a", Nonce: "nonce-a", Chain: chain, Base: r.Base}
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	f.inner.putRaw(bucket, headObjectKey(r), raw)
	return a128Chain{ref: r, key: k, pub: pub, base: base, chain: chain}
}

func (f *iamS3) store(bucket string, pub string) *BlinkStore {
	b := &BlinkStore{Bucket: bucket, Region: iamRegion, PublicKeys: []string{pub}, NativeS3: true, Endpoint: f.srv.URL, Env: roleEnv}
	b.SetReadsScoped(true) // the controller scopes reads: every role read counts
	return b
}

func a128Host(t *testing.T, own *BlinkStore, readers map[string]*BlinkStore, base string) *Stored {
	t.Helper()
	o := Options{
		HostID: "host-b", Root: t.TempDir(), Backend: own, Controller: &bucketController{}, Manager: &cadenceManager{},
		BaseDir: func(Ref) (string, error) { return base, nil },
	}
	if len(readers) > 0 {
		o.Readers = map[string]Backend{}
		for name, b := range readers {
			o.Readers[name] = b
		}
	}
	s, err := newStoredT(t, o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func noRoleReads(t *testing.T, f *iamS3, stores ...*BlinkStore) {
	t.Helper()
	for _, r := range f.requests("role") {
		if r.method != http.MethodPut {
			t.Errorf("the instance role read %s %s (HTTP %d)", r.method, r.key, r.status)
		}
	}
	for _, b := range stores {
		if n := b.RoleReads(); n != 0 {
			t.Errorf("%s: RoleReads = %d, want 0", b.Bucket, n)
		}
	}
}

func wantVMState(t *testing.T, dir string, c a128Chain) {
	t.Helper()
	got, err := os.ReadFile(filepath.Join(dir, fastCKState))
	if want := fmt.Sprintf("vmstate-%s-3", c.ref.ID); err != nil || string(got) != want {
		t.Fatalf("vmstate = %q (%v), want %q", got, err, want)
	}
}

// The host's own role is refused every read under state/ once reads are scoped: another team's head and chain, and a
// sandbox it holds no grant for. A grant reads its own sandbox's prefix and nothing else.
func TestScopedReadsTheHostRoleIsDeniedAnotherTeamsPrefix(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	mine := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-mine", Base: "z1"}, 1, 31)
	theirs := storeA128Chain(t, f, iamBucket, Ref{Team: "team-b", ID: "sb-theirs", Base: "z1"}, 1, 41)
	b := f.store(iamBucket, mine.pub)
	grant := f.grant(iamBucket, mine.ref, true)
	b.ReadGrant = func(_ context.Context, bucket string, r Ref) (WriteGrant, error) {
		if bucket == iamBucket && r.Team == mine.ref.Team && r.ID == mine.ref.ID {
			return grant, nil
		}
		return WriteGrant{}, ErrNoGrant
	}
	if _, _, err := b.GetHead(ctx, theirs.ref); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("another team's head with the host's credentials: err = %v, want HTTP 403", err)
	}
	if err := b.VerifyChain(ctx, theirs.ref, theirs.chain, []Key{theirs.key}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("another team's chain with the host's credentials: err = %v, want HTTP 403", err)
	}
	denied := 0
	for _, r := range f.requests("role") {
		if r.status == http.StatusForbidden && strings.HasPrefix(r.key, "state/team-b/") {
			denied++
		}
	}
	if denied == 0 {
		t.Fatal("no request of the host role was refused on team-b's prefix")
	}
	for _, r := range f.requests("grant:" + mine.ref.Team + "/" + mine.ref.ID) {
		if !strings.HasPrefix(r.key, "state/team-a/sb-mine/") {
			t.Fatalf("the grant was used for %s", r.key)
		}
	}
	h, etag, err := b.GetHead(ctx, mine.ref)
	if err != nil || etag == "" || len(h.Chain) != 3 {
		t.Fatalf("own sandbox's head with its grant: %+v %q %v", h, etag, err)
	}
	// A grant that only writes (A106's, before the controller scopes reads) is never read with.
	writeOnly := grant
	writeOnly.Read = false
	b2 := f.store(iamBucket, mine.pub)
	b2.ReadGrant = func(context.Context, string, Ref) (WriteGrant, error) { return writeOnly, nil }
	if _, _, err := b2.GetHead(ctx, mine.ref); err == nil || !strings.Contains(err.Error(), "403") || b2.RoleReads() == 0 {
		t.Fatalf("a write-only grant: err = %v, role reads %d; want the role's 403", err, b2.RoleReads())
	}
	if err := b.VerifyChain(ctx, mine.ref, mine.chain, []Key{mine.key}); err != nil {
		t.Fatalf("own sandbox's chain with its grant: %v", err)
	}
}

// Resume on another host: the destination wakes a three-delta chain another host stored, reading its head with the
// GET the wake carried and its chain with the GETs it asked for after reading the head. Its role reads nothing.
func TestScopedReadsAWakeOnAnotherHostReadsOnlyWithPresignedGets(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-wake", Template: "default", Base: "z1"}, 1, 51)
	b := f.store(iamBucket, c.pub)
	s := a128Host(t, b, nil, c.base)
	var asked [][]string
	more := f.controller(iamBucket, "state/team-a/sb-wake/")
	reads := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamBucket, HeadKey(c.ref), 10*time.Minute)},
		func(ctx context.Context, keys []string) (map[string]PresignedGet, error) {
			asked = append(asked, keys)
			return more(ctx, keys)
		})
	out := filepath.Join(t.TempDir(), "woken")
	h, release, _, err := s.FetchHeldTimed(WithReads(ctx, reads), c.ref, 2, "nonce-b", []Key{c.key}, out)
	if err != nil {
		t.Fatalf("wake: %v", err)
	}
	release()
	if h.Epoch != 2 || h.Holder != "host-b" || len(h.Chain) != 3 {
		t.Fatalf("head after the wake = %+v", h)
	}
	wantVMState(t, out, c)
	if len(asked) != 1 || len(asked[0]) != 6 {
		t.Fatalf("asked for %v, want one request for the chain's 6 objects", asked)
	}
	noRoleReads(t, f, b)
}

// A move's prefetch and a host snapshot's fetch (A87 adoption, or a restore on a host without the copy) read the
// same way: the head's GET given, the chain's asked for. The kept checkpoint's chain is in the host's own bucket.
func TestScopedReadsAPrefetchAndAKeptFetchReadOnlyWithPresignedGets(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-pre", Template: "default", Base: "z1"}, 4, 61)
	kept := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "host-a-k0123456789abcdef", Base: "z1"}, 1, 71)
	b := f.store(iamBucket, c.pub)
	b.SetPublicKeys([]string{c.pub, kept.pub})
	s := a128Host(t, b, nil, c.base)

	pre := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamBucket, HeadKey(c.ref), 10*time.Minute)},
		f.controller(iamBucket, "state/team-a/sb-pre/"))
	staged, err := s.Prefetch(WithReads(ctx, pre), c.ref, []Key{c.key}, filepath.Join(t.TempDir(), "staged"))
	if err != nil {
		t.Fatalf("prefetch: %v", err)
	}
	wantVMState(t, staged.Dir, c)
	staged.Drop()

	kr := NewReads(iamBucket, map[string]PresignedGet{HeadKey(kept.ref): f.presign(iamBucket, HeadKey(kept.ref), 10*time.Minute)},
		f.controller(iamBucket, "state/team-a/host-a-k0123456789abcdef/"))
	out := filepath.Join(t.TempDir(), "kept")
	release, _, err := s.FetchKept(WithReads(ctx, kr), kept.ref, 1, []Key{kept.key}, out)
	if err != nil {
		t.Fatalf("kept fetch: %v", err)
	}
	release()
	wantVMState(t, out, kept)
	noRoleReads(t, f, b)
}

// A chain another region's host stored in its own bucket (A48) wakes from that bucket with GETs presigned for it.
func TestScopedReadsACrossBucketWakeReadsWithThatBucketsGets(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	c := storeA128Chain(t, f, iamEast, Ref{Team: "team-a", ID: "sb-east", Template: "default", Base: "z1"}, 2, 81)
	own, east := f.store(iamBucket, c.pub), f.store(iamEast, c.pub)
	s := a128Host(t, own, map[string]*BlinkStore{iamEast: east}, c.base)
	reads := NewReads(iamEast, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamEast, HeadKey(c.ref), 10*time.Minute)},
		f.controller(iamEast, "state/team-a/sb-east/"))
	out := filepath.Join(t.TempDir(), "woken")
	_, release, _, err := s.FetchHeldTimedFrom(WithReads(ctx, reads), iamEast, c.ref, 3, "nonce-b", []Key{c.key}, out)
	if err != nil {
		t.Fatalf("cross-bucket wake: %v", err)
	}
	release()
	wantVMState(t, out, c)
	noRoleReads(t, f, own, east)
	// GETs presigned for the east bucket are never used for the host's own.
	if _, ok := own.presignedGet(WithReads(ctx, reads), HeadKey(c.ref)); ok {
		t.Fatal("a GET presigned for another bucket was used")
	}
}

// The controller's delete reads the head with the GET it carried before it marks the head deleted.
func TestScopedReadsADeleteReadsTheHeadWithItsGet(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-del", Template: "default", Base: "z1"}, 2, 91)
	b := f.store(iamBucket, c.pub)
	s := a128Host(t, b, nil, c.base)
	reads := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamBucket, HeadKey(c.ref), 10*time.Minute)}, nil)
	if err := s.DeleteDirected(WithReads(ctx, reads), c.ref, 3); err != nil {
		t.Fatalf("delete: %v", err)
	}
	f.inner.mu.Lock()
	raw := f.inner.objs[iamBucket+"/"+HeadKey(c.ref)].data
	f.inner.mu.Unlock()
	var h Head
	if err := json.Unmarshal(raw, &h); err != nil || !h.Deleted || h.Epoch != 3 {
		t.Fatalf("head after the delete = %+v (%v)", h, err)
	}
	noRoleReads(t, f, b)
}

// Lab-1 (A128): a sandbox that woke here from S3 and ends by its owner's delete or expiry has no grant here (the
// controller refuses one for a sandbox it deleted). Its own end is a best-effort mark the controller's delete repeats:
// its role reads are not counted, and once S3 refuses them (part B) it leaves the head to the controller's delete and
// drops this host's copy and keys. Before part B it still marks the head with the role, as on main.
func TestScopedReadsAnOwnEndIsUncountedAndUnderPartBLeavesTheHeadToTheController(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	headOf := func(r Ref) Head {
		t.Helper()
		f.inner.mu.Lock()
		raw := f.inner.objs[iamBucket+"/"+HeadKey(r)].data
		f.inner.mu.Unlock()
		var h Head
		if err := json.Unmarshal(raw, &h); err != nil {
			t.Fatalf("head of %s: %v", r.ID, err)
		}
		return h
	}
	roleGets := func() (n int) {
		for _, r := range f.requests("role") {
			if r.method == http.MethodGet {
				n++
			}
		}
		return n
	}
	refused := func(context.Context, string, Ref) (WriteGrant, error) {
		return WriteGrant{}, errors.New("sandbox was deleted")
	}

	// Part B (newIAMS3): S3 refuses the role every read under state/.
	c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-end", Template: "default", Base: "z1"}, 1, 93)
	b := f.store(iamBucket, c.pub)
	b.ReadGrant = refused
	s := a128Host(t, b, nil, c.base)
	reads := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamBucket, HeadKey(c.ref), 10*time.Minute)},
		f.controller(iamBucket, "state/team-a/sb-end/"))
	_, release, _, err := s.FetchHeldTimed(WithReads(ctx, reads), c.ref, 2, "nonce-b", []Key{c.key}, filepath.Join(t.TempDir(), "woken"))
	if err != nil {
		t.Fatalf("wake: %v", err)
	}
	release()
	if !s.HasState(c.ref.ID) || s.KeyEpoch(c.ref.ID) == 0 {
		t.Fatal("the wake left no state or keys here")
	}
	f.forget()
	if err := s.Delete(ctx, c.ref, 3); err != nil {
		t.Fatalf("own end: %v", err)
	}
	if h := headOf(c.ref); h.Deleted {
		t.Fatalf("the own end marked the head it could not read: %+v", h)
	}
	if s.HasState(c.ref.ID) || s.KeyEpoch(c.ref.ID) != 0 {
		t.Fatalf("the own end kept this host's copy (%v) or keys (epoch %d)", s.HasState(c.ref.ID), s.KeyEpoch(c.ref.ID))
	}
	if n := roleGets(); n != 1 {
		t.Fatalf("role GETs = %d, want the 1 S3 refused", n)
	}
	if n := b.RoleReads(); n != 0 {
		t.Fatalf("the own end's role read was counted: %d", n)
	}
	dreads := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamBucket, HeadKey(c.ref), 10*time.Minute)}, nil)
	if err := s.DeleteDirected(WithReads(ctx, dreads), c.ref, 3); err != nil {
		t.Fatalf("the controller's delete: %v", err)
	}
	if h := headOf(c.ref); !h.Deleted || h.Epoch != 3 {
		t.Fatalf("head after the controller's delete = %+v", h)
	}

	// Before part B the role may read: the own end marks the head with it, and the read is not counted.
	f.forget()
	f.mu.Lock()
	f.principals[roleAKID] = iamPrincipal{name: "role", secret: roleSecret,
		get: []string{iamBucket + "/state/"}, put: []string{iamBucket + "/state/"}}
	f.mu.Unlock()
	u := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-end-before", Template: "default", Base: "z1"}, 2, 94)
	ub := f.store(iamBucket, u.pub)
	ub.ReadGrant = refused
	us := a128Host(t, ub, nil, u.base)
	if err := us.Delete(ctx, u.ref, 3); err != nil {
		t.Fatalf("own end before part B: %v", err)
	}
	if h := headOf(u.ref); !h.Deleted || h.Epoch != 3 {
		t.Fatalf("head after the own end before part B = %+v", h)
	}
	if roleGets() == 0 {
		t.Fatal("the own end before part B did not read with the role")
	}
	if n := ub.RoleReads(); n != 0 {
		t.Fatalf("the own end's role read was counted: %d", n)
	}
}

// The own end's quiet exit (review round 3 of #2467): a grant S3 refuses falls back to the role and still exits quietly,
// uncounted; unscoped reads return S3's refusal and keep this host's copy and keys, as on main; and a copy at the
// delete's own epoch (newer than the one that ended) is never dropped.
func TestScopedReadsAnOwnEndQuietExitGuards(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t) // part B: S3 refuses the role every read under state/
	wake := func(id string, seed byte, epoch int64, grant func(context.Context, string, Ref) (WriteGrant, error)) (*Stored, *BlinkStore, a128Chain) {
		t.Helper()
		c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: id, Template: "default", Base: "z1"}, 1, seed)
		b := f.store(iamBucket, c.pub)
		b.ReadGrant = grant
		s := a128Host(t, b, nil, c.base)
		reads := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamBucket, HeadKey(c.ref), 10*time.Minute)},
			f.controller(iamBucket, "state/team-a/"+id+"/"))
		_, release, _, err := s.FetchHeldTimed(WithReads(ctx, reads), c.ref, epoch, "nonce-b", []Key{c.key}, filepath.Join(t.TempDir(), "woken"))
		if err != nil {
			t.Fatalf("wake %s: %v", id, err)
		}
		release()
		return s, b, c
	}
	refused := func(context.Context, string, Ref) (WriteGrant, error) {
		return WriteGrant{}, errors.New("sandbox was deleted")
	}

	// A held grant that S3 refuses (its writer role may not read): the role fallback is refused too, and the end is quiet.
	unknown := func(_ context.Context, bucket string, r Ref) (WriteGrant, error) {
		return WriteGrant{Bucket: bucket, Team: r.Team, ID: r.ID, AccessKeyID: "AKIDNOTKNOWNTOS3", SecretAccessKey: "x",
			SessionToken: "t", Expires: time.Now().Add(time.Hour), Read: true}, nil
	}
	s, b, c := wake("sb-end-grant", 95, 2, unknown)
	if err := s.Delete(ctx, c.ref, 3); err != nil {
		t.Fatalf("own end with a refused grant: %v", err)
	}
	if s.HasState(c.ref.ID) || s.KeyEpoch(c.ref.ID) != 0 || b.RoleReads() != 0 {
		t.Fatalf("refused grant: state %v, key epoch %d, role reads %d; want dropped and uncounted",
			s.HasState(c.ref.ID), s.KeyEpoch(c.ref.ID), b.RoleReads())
	}

	// Unscoped: S3's refusal is the error it was on main, and this host's copy and keys stay.
	s, b, c = wake("sb-end-unscoped", 96, 2, refused)
	b.SetReadsScoped(false)
	err := s.Delete(ctx, c.ref, 3)
	if err == nil || errors.Is(err, errEndLeftToController) {
		t.Fatalf("unscoped own end = %v, want S3's refusal", err)
	}
	if !s.HasState(c.ref.ID) || s.KeyEpoch(c.ref.ID) != 2 {
		t.Fatalf("unscoped: state %v, key epoch %d; want kept", s.HasState(c.ref.ID), s.KeyEpoch(c.ref.ID))
	}

	// A copy here at the delete's epoch is newer than the one that ended: the quiet exit keeps it.
	s, _, c = wake("sb-end-newer", 97, 3, refused)
	if err := s.Delete(ctx, c.ref, 3); err != nil {
		t.Fatalf("own end over a newer copy: %v", err)
	}
	if !s.HasState(c.ref.ID) || s.KeyEpoch(c.ref.ID) != 3 {
		t.Fatalf("newer copy: state %v, key epoch %d; want kept", s.HasState(c.ref.ID), s.KeyEpoch(c.ref.ID))
	}
}

// A presigned GET is used only for the object it names in its own bucket; one about to end is asked for again.
func TestScopedReadsUseAGetOnlyForItsObjectAndRenewOneAboutToEnd(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-url", Base: "z1"}, 1, 101)
	other := storeA128Chain(t, f, iamBucket, Ref{Team: "team-b", ID: "sb-other", Base: "z1"}, 1, 111)
	b := f.store(iamBucket, c.pub)

	// Another object's GET, given as this head's, is never sent: the read is signed, and the role is refused.
	swapped := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamBucket, HeadKey(other.ref), 10*time.Minute)}, nil)
	if _, _, err := b.GetHead(WithReads(ctx, swapped), c.ref); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("a head read with another object's GET: err = %v, want the role's 403", err)
	}
	for _, r := range f.requests("writer") {
		if r.key == HeadKey(other.ref) {
			t.Fatal("another object's presigned GET was sent")
		}
	}

	// A GET with less than its margin left is asked for again before the read.
	f.forget()
	short := f.presign(iamBucket, HeadKey(c.ref), 10*time.Minute)
	short.ExpiresMs = time.Now().Add(readURLMargin / 2).UnixMilli()
	var asked int
	more := f.controller(iamBucket, "state/team-a/sb-url/")
	renew := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): short}, func(ctx context.Context, keys []string) (map[string]PresignedGet, error) {
		asked++
		return more(ctx, keys)
	})
	b2 := f.store(iamBucket, c.pub)
	if _, etag, err := b2.GetHead(WithReads(ctx, renew), c.ref); err != nil || etag == "" || asked != 1 {
		t.Fatalf("head read with a GET about to end: etag=%q err=%v asked=%d", etag, err, asked)
	}
	noRoleReads(t, f, b2)
}

// A missing head is a 404 through a presigned GET (its signer may list state/), which a fresh claim and a first upload
// rely on; a grant whose policy does not list its prefix gets 403 instead, which is why read grants list it.
func TestScopedReadsAMissingHeadIsNotFoundOnlyWhereTheSignerMayList(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	r := Ref{Team: "team-a", ID: "sb-new", Base: "z1"}
	b := f.store(iamBucket, "")
	reads := NewReads(iamBucket, map[string]PresignedGet{HeadKey(r): f.presign(iamBucket, HeadKey(r), 10*time.Minute)}, nil)
	if _, etag, err := b.GetHead(WithReads(ctx, reads), r); err != nil || etag != "" {
		t.Fatalf("missing head through a presigned GET: etag=%q err=%v, want none and no error", etag, err)
	}
	withList := f.grant(iamBucket, r, true)
	b.ReadGrant = func(context.Context, string, Ref) (WriteGrant, error) { return withList, nil }
	if _, etag, err := b.GetHead(ctx, r); err != nil || etag != "" {
		t.Fatalf("missing head with a listing grant: etag=%q err=%v", etag, err)
	}
	r2 := Ref{Team: "team-a", ID: "sb-new2", Base: "z1"}
	noRoleReads(t, f, b)
	withoutList := f.grant(iamBucket, r2, false)
	b.ReadGrant = func(context.Context, string, Ref) (WriteGrant, error) { return withoutList, nil }
	// Refused (403), the read goes to the role once (counted), which part B refuses too.
	if _, _, err := b.GetHead(ctx, r2); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("missing head with a grant that does not list: err = %v, want 403", err)
	}
	if b.RoleReads() == 0 {
		t.Fatal("the grant's 403 was not tried with the role")
	}
}

// The role probe asks for an object no sandbox has with the host's own role: 404 while the role may read and list
// state/ (before part B), 403 once the bucket denies it (after), reported as storedRoleReadable.
func TestScopedReadsTheRoleProbeTellsWhetherTheRoleMayStillRead(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	b := f.store(iamBucket, "")
	if readable, err := b.ProbeRoleRead(ctx); err != nil || readable {
		t.Fatalf("role denied every read: readable=%v err=%v, want false", readable, err)
	}
	f.mu.Lock()
	p := f.principals[roleAKID]
	p.get, p.list = []string{iamBucket + "/state/"}, []string{iamBucket + "/state/"}
	f.principals[roleAKID] = p
	f.mu.Unlock()
	if readable, err := b.ProbeRoleRead(ctx); err != nil || !readable {
		t.Fatalf("role that reads and lists state/: readable=%v err=%v, want true", readable, err)
	}
	if n := b.RoleReads(); n != 0 {
		t.Fatalf("the probe counted as %d role reads", n)
	}
}

// Review round 1 (A128): a presigned GET's URL never reaches an error (it carries the session's token and the object's
// signature), whether the connection drops or S3 answers an error that echoes the query.
func TestScopedReadsErrorsCarryNoPresignedURL(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-redact", Base: "z1"}, 1, 121)
	for name, hook := range map[string]func(http.ResponseWriter, *http.Request) bool{
		"dropped connection": func(w http.ResponseWriter, r *http.Request) bool {
			hj, ok := w.(http.Hijacker)
			if !ok {
				return false
			}
			conn, _, err := hj.Hijack()
			if err == nil {
				conn.Close()
			}
			return true
		},
		"S3 error echoing the query": func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "<Error><Code>AuthorizationQueryParametersError</Code><Message>%s</Message></Error>", r.URL.RawQuery)
			return true
		},
	} {
		t.Run(name, func(t *testing.T) {
			f.mu.Lock()
			f.presigned = hook
			f.mu.Unlock()
			defer func() {
				f.mu.Lock()
				f.presigned = nil
				f.mu.Unlock()
			}()
			b := f.store(iamBucket, c.pub)
			reads := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamBucket, HeadKey(c.ref), 10*time.Minute)}, nil)
			_, _, err := b.GetHead(WithReads(ctx, reads), c.ref)
			if err == nil {
				t.Fatal("the head read did not fail")
			}
			for _, secret := range []string{"X-Amz-Signature", "X-Amz-Security-Token", writerToken, writerAKID} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error carries %q: %v", secret, err)
				}
			}
		})
	}
}

// A long chain's GETs are asked for in batches the controller answers (at most readMoreBatch keys each), and a key it
// gave none for is not asked for again for readMoreBackoff, however many reads of it follow.
func TestScopedReadsAskInBatchesAndBackOffAMissingKey(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	var batches []int
	refuse := map[string]bool{"state/t/s/head": true}
	more := func(_ context.Context, keys []string) (map[string]PresignedGet, error) {
		mu.Lock()
		batches = append(batches, len(keys))
		mu.Unlock()
		out := map[string]PresignedGet{}
		for _, k := range keys {
			if !refuse[k] {
				out[k] = PresignedGet{URL: "https://b.s3.us-east-2.amazonaws.com/" + k + "?X-Amz-Signature=x", ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}
			}
		}
		return out, nil
	}
	rd := NewReads("b", nil, more)
	var keys []string
	for i := 0; i < 4500; i++ {
		keys = append(keys, fmt.Sprintf("state/t/s/r%d-%032x/blob", i, i))
	}
	rd.Ensure(ctx, keys)
	mu.Lock()
	got := append([]int(nil), batches...)
	mu.Unlock()
	if len(got) != 3 || got[0] != readMoreBatch || got[1] != readMoreBatch || got[2] != 500 {
		t.Fatalf("batches = %v, want [2000 2000 500]", got)
	}
	for _, k := range keys {
		if _, ok := rd.get(k); !ok {
			t.Fatalf("no GET for %s", k)
		}
	}
	for i := 0; i < 5; i++ {
		rd.Ensure(ctx, []string{"state/t/s/head"})
	}
	mu.Lock()
	n := len(batches)
	mu.Unlock()
	if n != 4 {
		t.Fatalf("a key given no GET was asked for %d times, want once", n-3)
	}
}

// A GET about to end mid-fetch is asked for again before the read, so a long fetch keeps reading with presigned GETs.
func TestScopedReadsRenewAGetAboutToEndDuringAFetch(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-renew", Template: "default", Base: "z1"}, 1, 131)
	b := f.store(iamBucket, c.pub)
	given := map[string]PresignedGet{}
	for _, k := range chainReadKeys(c.ref, c.chain) {
		g := f.presign(iamBucket, k, 10*time.Minute)
		g.ExpiresMs = time.Now().Add(readURLMargin / 2).UnixMilli() // about to end: never used as is
		given[k] = g
	}
	var asked int
	var mu sync.Mutex
	inner := f.controller(iamBucket, "state/team-a/sb-renew/")
	reads := NewReads(iamBucket, given, func(ctx context.Context, keys []string) (map[string]PresignedGet, error) {
		mu.Lock()
		asked++
		mu.Unlock()
		return inner(ctx, keys)
	})
	out := t.TempDir()
	if err := b.FetchVerifiedHead(WithReads(ctx, reads), c.ref, c.chain, []Key{c.key}, c.base, out); err != nil {
		t.Fatalf("fetch: %v", err)
	}
	wantVMState(t, out, c)
	if asked == 0 {
		t.Fatal("GETs about to end were not asked for again")
	}
	noRoleReads(t, f, b)
}

// Role reads count only while the controller scopes reads: before then every read is the role's and none is counted.
func TestScopedReadsCountRoleReadsOnlyWhileScoped(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	r := Ref{Team: "team-a", ID: "sb-count", Base: "z1"}
	b := f.store(iamBucket, "")
	b.SetReadsScoped(false)
	_, _, _ = b.GetHead(ctx, r)
	if n := b.RoleReads(); n != 0 {
		t.Fatalf("unscoped role reads counted: %d", n)
	}
	b.SetReadsScoped(true)
	_, _, _ = b.GetHead(ctx, r)
	if n := b.RoleReads(); n == 0 {
		t.Fatal("a scoped role read was not counted")
	}
}

// Review round 2 (A128): a presigned GET S3 refuses is not asked for again on every later read of the object.
func TestScopedReadsAGetS3RefusesIsNotAskedForAgainPerRead(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-refused", Template: "default", Base: "z1"}, 1, 141)
	// The signer may not read (its Terraform not applied): S3 refuses every presigned GET.
	f.mu.Lock()
	w := f.principals[writerAKID]
	w.get, w.list = nil, nil
	f.principals[writerAKID] = w
	p := f.principals[roleAKID]
	p.get, p.list = []string{iamBucket + "/state/"}, []string{iamBucket + "/state/"}
	f.principals[roleAKID] = p
	f.mu.Unlock()
	b := f.store(iamBucket, c.pub)
	var asked int
	var mu sync.Mutex
	inner := f.controller(iamBucket, "state/team-a/sb-refused/")
	reads := NewReads(iamBucket, map[string]PresignedGet{HeadKey(c.ref): f.presign(iamBucket, HeadKey(c.ref), 10*time.Minute)},
		func(ctx context.Context, keys []string) (map[string]PresignedGet, error) {
			mu.Lock()
			asked++
			mu.Unlock()
			return inner(ctx, keys)
		})
	rctx := WithReads(ctx, reads)
	for i := 0; i < 2; i++ {
		if err := b.FetchVerifiedHead(rctx, c.ref, c.chain, []Key{c.key}, c.base, t.TempDir()); err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
	}
	mu.Lock()
	n := asked
	mu.Unlock()
	if n > 1 {
		t.Fatalf("asked for GETs %d times across two fetches of a refused chain, want at most once", n)
	}
	refused := 0
	for _, r := range f.requests("writer") {
		if r.status == http.StatusForbidden {
			refused++
		}
	}
	if refused > len(chainReadKeys(c.ref, c.chain)) {
		t.Fatalf("%d refused presigned GETs for %d objects: each was sent again after S3 refused it", refused, len(chainReadKeys(c.ref, c.chain)))
	}
}

// A grant whose writer role may not read yet (Terraform behind the controller's flag) is refused; the read goes to the
// host's own role, counted, while the deployment still allows it.
func TestScopedReadsAGrantS3RefusesFallsBackToTheRole(t *testing.T) {
	ctx := context.Background()
	f := newIAMS3(t)
	c := storeA128Chain(t, f, iamBucket, Ref{Team: "team-a", ID: "sb-fallback", Base: "z1"}, 1, 151)
	g := f.grant(iamBucket, c.ref, true)
	f.mu.Lock()
	gp := f.principals[g.AccessKeyID]
	gp.get, gp.list = nil, nil // the writer role cannot read yet
	f.principals[g.AccessKeyID] = gp
	p := f.principals[roleAKID]
	p.get, p.list = []string{iamBucket + "/state/"}, []string{iamBucket + "/state/"} // before part B
	f.principals[roleAKID] = p
	f.mu.Unlock()
	b := f.store(iamBucket, c.pub)
	b.ReadGrant = func(context.Context, string, Ref) (WriteGrant, error) { return g, nil }
	h, etag, err := b.GetHead(ctx, c.ref)
	if err != nil || etag == "" || len(h.Chain) != 3 {
		t.Fatalf("head through the role after the grant's 403: %+v %q %v", h, etag, err)
	}
	if b.RoleReads() == 0 {
		t.Fatal("the role read was not counted")
	}
	// The rest of its reads go straight to the role for a while: one refused grant request, not one per read.
	if err := b.VerifyChain(ctx, c.ref, c.chain, []Key{c.key}); err != nil {
		t.Fatalf("chain through the role: %v", err)
	}
	refused := 0
	for _, r := range f.requests("grant:" + c.ref.Team + "/" + c.ref.ID) {
		if r.status == http.StatusForbidden {
			refused++
		}
	}
	if refused != 1 {
		t.Fatalf("%d refused grant requests, want 1", refused)
	}
}

// A refusal from the controller holds its keys back readMoreBackoff; a request that got no answer only readMoreRetry.
func TestScopedReadsARefusalHoldsKeysLongerThanNoAnswer(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	var asked int
	var refuse bool
	rd := NewReads("b", nil, func(context.Context, []string) (map[string]PresignedGet, error) {
		mu.Lock()
		defer mu.Unlock()
		asked++
		if refuse {
			return nil, fmt.Errorf("%w: not_lease_holder", ErrReadsRefused)
		}
		return nil, context.DeadlineExceeded
	})
	rd.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	count := func() int { mu.Lock(); defer mu.Unlock(); return asked }
	key := []string{"state/t/s/head"}
	rd.Ensure(ctx, key) // no answer: held 5 s
	advance(readMoreRetry + time.Second)
	rd.Ensure(ctx, key)
	if count() != 2 {
		t.Fatalf("a key with no answer was asked %d times after %s, want 2", count(), readMoreRetry)
	}
	mu.Lock()
	refuse = true
	mu.Unlock()
	advance(readMoreRetry + time.Second)
	rd.Ensure(ctx, key) // refused: held 30 s
	advance(readMoreRetry + time.Second)
	rd.Ensure(ctx, key)
	if count() != 3 {
		t.Fatalf("a refused key was asked again within %s (%d asks)", readMoreBackoff, count())
	}
	advance(readMoreBackoff)
	rd.Ensure(ctx, key)
	if count() != 4 {
		t.Fatalf("a refused key was not asked again after %s (%d asks)", readMoreBackoff, count())
	}
}

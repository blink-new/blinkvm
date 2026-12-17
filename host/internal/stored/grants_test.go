package stored

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// scopedS3 is an S3 stand-in that enforces what A106's IAM does: the host's own key ("HOSTKEY") may read anything and
// write nothing, and each grant's key may write only under its own state/<team>/<id>/ prefix. Requests sign with a
// SigV4 Authorization header or a presigned query; the key is read from either.
type scopedS3 struct {
	mu      sync.Mutex
	objs    map[string]fakeS3Obj
	seq     int
	writeOK map[string]string // access key → the only path prefix it may write
	puts    []string          // "<key> <path>" of every PUT, refused or not
	denied  atomic.Int64
	srv     *httptest.Server
}

func newScopedS3(t *testing.T) *scopedS3 {
	t.Helper()
	f := &scopedS3{objs: map[string]fakeS3Obj{}, writeOK: map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := accessKeyOf(r)
		if key == "" {
			http.Error(w, "<Error><Code>AccessDenied</Code></Error>", http.StatusForbidden)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodGet:
			f.mu.Lock()
			obj, ok := f.objs[path]
			f.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("ETag", obj.etag)
			_, _ = w.Write(obj.data)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			f.mu.Lock()
			defer f.mu.Unlock()
			f.puts = append(f.puts, key+" "+path)
			if prefix, ok := f.writeOK[key]; !ok || !strings.HasPrefix(path, prefix) {
				f.denied.Add(1)
				http.Error(w, "<Error><Code>AccessDenied</Code></Error>", http.StatusForbidden)
				return
			}
			cur, exists := f.objs[path]
			if r.Header.Get("If-None-Match") == "*" && exists {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			if im := r.Header.Get("If-Match"); im != "" && (!exists || cur.etag != im) {
				w.WriteHeader(http.StatusPreconditionFailed)
				return
			}
			f.seq++
			et := fmt.Sprintf(`"et-%d"`, f.seq)
			f.objs[path] = fakeS3Obj{data: body, etag: et}
			w.Header().Set("ETag", et)
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func accessKeyOf(r *http.Request) string {
	cred := r.URL.Query().Get("X-Amz-Credential")
	if a := r.Header.Get("Authorization"); cred == "" && strings.HasPrefix(a, "AWS4-HMAC-SHA256 ") {
		_, after, _ := strings.Cut(a, "Credential=")
		cred = after
	}
	k, _, _ := strings.Cut(cred, "/")
	return k
}

func (f *scopedS3) putsBy(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, p := range f.puts {
		if strings.HasPrefix(p, key+" ") {
			n++
		}
	}
	return n
}

func hostEnv(context.Context) ([]string, error) {
	return []string{"AWS_ACCESS_KEY_ID=HOSTKEY", "AWS_SECRET_ACCESS_KEY=hostsecret", "AWS_SESSION_TOKEN=hosttoken"}, nil
}

func testGrant(bucket string, r Ref, key string) WriteGrant {
	return WriteGrant{Bucket: bucket, Team: r.Team, ID: r.ID, AccessKeyID: key, SecretAccessKey: "s-" + key,
		SessionToken: "t-" + key, Expires: time.Now().Add(time.Hour)}
}

// A106: once host writes are scoped, a host writes a sandbox's head only with that sandbox's grant, and its own role
// cannot write another team's head at all.
func TestHeadWriteGoesWithTheSandboxGrantAndHostKeyIsRefused(t *testing.T) {
	f := newScopedS3(t)
	mine := Ref{Team: "teama", ID: "h-aaaa-1"}
	other := Ref{Team: "teamb", ID: "h-bbbb-2"}
	f.writeOK["GRANTA"] = "own/state/teama/h-aaaa-1/"
	var asked atomic.Int64
	b := &BlinkStore{Bucket: "own", Region: "us-east-2", NativeS3: true, Endpoint: f.srv.URL, Env: hostEnv,
		Grants: func(_ context.Context, bucket string, r Ref) (WriteGrant, error) {
			asked.Add(1)
			if r == mine {
				return testGrant(bucket, r, "GRANTA"), nil
			}
			return WriteGrant{}, errors.New("stored-grant refused: not this host's sandbox")
		}}
	ok, err := b.PutHead(context.Background(), mine, Head{Epoch: 1, Holder: "h1", Nonce: "n"}, "")
	if err != nil || !ok {
		t.Fatalf("own head with its grant: ok=%v err=%v", ok, err)
	}
	if f.putsBy("GRANTA") != 1 || f.putsBy("HOSTKEY") != 0 {
		t.Fatalf("own head not written with the sandbox's grant: %v", f.puts)
	}
	// Another team's head: no grant is given, the host's own key is tried and refused (AccessDenied).
	if _, err := b.PutHead(context.Background(), other, Head{Epoch: 9, Holder: "h1", Nonce: "evil"}, ""); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("another team's head written: %v", err)
	}
	// A grant for one sandbox cannot write another's head either.
	bad := &BlinkStore{Bucket: "own", Region: "us-east-2", NativeS3: true, Endpoint: f.srv.URL, Env: hostEnv,
		Grants: func(_ context.Context, bucket string, r Ref) (WriteGrant, error) {
			g := testGrant(bucket, mine, "GRANTA")
			return g, nil
		}}
	if _, err := bad.PutHead(context.Background(), other, Head{Epoch: 9}, ""); err == nil {
		t.Fatal("a grant for another sandbox was used")
	}
	if f.denied.Load() != 2 {
		t.Fatalf("want 2 refused writes, got %d: %v", f.denied.Load(), f.puts)
	}
	if _, found := f.objs["own/"+headObjectKey(other)]; found {
		t.Fatal("another team's head exists")
	}
}

// A wake's claim of the head goes through the controller's presigned head write: no grant is asked for, the head's
// precondition still holds, and a URL for another head is never used.
func TestWakeClaimWritesThroughPresignedHeadWrite(t *testing.T) {
	f := newScopedS3(t)
	r := Ref{Team: "teama", ID: "h-aaaa-1"}
	f.writeOK["PRESIGNED"] = "own/state/teama/h-aaaa-1/head"
	etag := func() string {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.seq++
		et := fmt.Sprintf(`"et-%d"`, f.seq)
		f.objs["own/"+headObjectKey(r)] = fakeS3Obj{data: []byte(`{"epoch":1,"holder":"h0","nonce":"n0","chain":[{"seq":1,"key":"k","digest":"d","bytes":1}]}`), etag: et}
		return et
	}()
	var asked atomic.Int64
	b := &BlinkStore{Bucket: "own", Region: "us-east-2", NativeS3: true, Endpoint: f.srv.URL, Env: hostEnv,
		Grants: func(context.Context, string, Ref) (WriteGrant, error) {
			asked.Add(1)
			return WriteGrant{}, errors.New("no grant on a wake")
		}}
	url := f.srv.URL + "/own/" + headObjectKey(r) + "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=PRESIGNED%2F20261217%2Fus-east-2%2Fs3%2Faws4_request&X-Amz-Signature=x"
	ctx := WithHeadWrite(context.Background(), HeadWrite{Bucket: "own", Team: r.Team, ID: r.ID, URL: url, Expires: time.Now().Add(5 * time.Minute)})
	s := &Stored{o: Options{HostID: "h1"}}
	h, tries, err := s.raiseFrom(ctx, b, r, 2, "n1", Head{}, "", false)
	if err != nil || h.Epoch != 2 || h.Holder != "h1" || tries != 1 {
		t.Fatalf("raise through the presigned head write: %+v tries=%d err=%v", h, tries, err)
	}
	if asked.Load() != 0 || f.putsBy("HOSTKEY") != 0 || f.putsBy("PRESIGNED") != 1 {
		t.Fatalf("the claim asked for a grant or used the host key: asked=%d puts=%v", asked.Load(), f.puts)
	}
	// Its precondition holds: a stale ETag is refused (412 → false), never overwritten.
	if ok, err := b.PutHead(ctx, r, Head{Epoch: 3}, etag); err != nil || ok {
		t.Fatalf("stale ETag through the presigned write: ok=%v err=%v", ok, err)
	}
	// The presigned write names one head: another sandbox's head write does not use it.
	other := Ref{Team: "teama", ID: "h-aaaa-9"}
	if _, ok := headWriteFor(ctx, "own", other, time.Now()); ok {
		t.Fatal("a head write for another sandbox matched")
	}
	if _, ok := headWriteFor(ctx, "elsewhere", r, time.Now()); ok {
		t.Fatal("a head write for another bucket matched")
	}
	if _, ok := headWriteFor(ctx, "own", r, time.Now().Add(10*time.Minute)); ok {
		t.Fatal("an ended head write matched")
	}
}

// A controller that mints no grants (ErrNoGrant) leaves every write on the host's own credentials, as before A106.
func TestNoGrantKeepsTheHostCredentials(t *testing.T) {
	f := newScopedS3(t)
	f.writeOK["HOSTKEY"] = "own/state/"
	r := Ref{Team: "teama", ID: "h-aaaa-1"}
	b := &BlinkStore{Bucket: "own", Region: "us-east-2", NativeS3: true, Endpoint: f.srv.URL, Env: hostEnv,
		Grants: func(context.Context, string, Ref) (WriteGrant, error) { return WriteGrant{}, ErrNoGrant }}
	if ok, err := b.PutHead(context.Background(), r, Head{Epoch: 1}, ""); err != nil || !ok {
		t.Fatalf("head with the host's own credentials: ok=%v err=%v", ok, err)
	}
	if f.putsBy("HOSTKEY") != 1 {
		t.Fatalf("puts %v", f.puts)
	}
}

// A grant is used only while it names this bucket and sandbox and has grantMargin left.
func TestWriteGrantUsable(t *testing.T) {
	r := Ref{Team: "teama", ID: "h-aaaa-1"}
	now := time.Now()
	g := testGrant("own", r, "K")
	if !g.Usable("own", r, now) {
		t.Fatal("a fresh grant is not usable")
	}
	for name, c := range map[string]struct {
		g      WriteGrant
		bucket string
		r      Ref
	}{
		"other bucket":  {g, "other", r},
		"other sandbox": {g, "own", Ref{Team: "teama", ID: "h-aaaa-2"}},
		"other team":    {g, "own", Ref{Team: "teamb", ID: r.ID}},
		"ending":        {WriteGrant{Bucket: "own", Team: r.Team, ID: r.ID, AccessKeyID: "K", SecretAccessKey: "s", SessionToken: "t", Expires: now.Add(grantMargin - time.Second)}, "own", r},
		"no token":      {WriteGrant{Bucket: "own", Team: r.Team, ID: r.ID, AccessKeyID: "K", SecretAccessKey: "s", Expires: now.Add(time.Hour)}, "own", r},
	} {
		if c.g.Usable(c.bucket, c.r, now) {
			t.Errorf("%s: usable", name)
		}
	}
}

// The presigned head write is checked against the message it rides: https, the bucket, exactly the sandbox's head.
func TestCheckHeadWriteURL(t *testing.T) {
	r := Ref{Team: "teama", ID: "h-aaaa-1"}
	q := "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIA%2F20261217%2Fus-east-2%2Fs3%2Faws4_request&X-Amz-Date=20261217T000000Z&X-Amz-Expires=600&X-Amz-SignedHeaders=host&X-Amz-Signature=abc"
	good := []string{
		"https://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/head" + q,
		"https://s3.us-east-2.amazonaws.com/own/state/teama/h-aaaa-1/head" + q,
	}
	for _, u := range good {
		if err := CheckHeadWriteURL(u, "own", r); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	bad := []string{
		"http://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/head" + q,
		"https://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-2/head" + q,
		"https://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/r1-abc/blob" + q,
		"https://other.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/head" + q,
		"https://own.s3.us-east-2.amazonaws.com.evil.example/state/teama/h-aaaa-1/head" + q,
		"https://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/head",
	}
	for _, u := range bad {
		if err := CheckHeadWriteURL(u, "own", r); err == nil {
			t.Errorf("%s: accepted", u)
		}
	}
}

// delta-push and head-put run blink-store with the sandbox's grant as its credential environment (A106).
func TestBlinkStoreCommandsRunWithTheGrant(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "env.log")
	bin := filepath.Join(dir, "blink-store")
	script := "#!/bin/sh\necho \"$1 $AWS_ACCESS_KEY_ID $AWS_SESSION_TOKEN\" >> " + log + "\ncase \"$1\" in head-put) echo '{\"ok\":true}';; esac\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Ref{Team: "teama", ID: "h-aaaa-1"}
	b := &BlinkStore{Bin: bin, Bucket: "own", Region: "us-east-2", Env: hostEnv,
		Grants: func(_ context.Context, bucket string, rr Ref) (WriteGrant, error) {
			return testGrant(bucket, rr, "GRANTA"), nil
		}}
	if _, err := b.Put(context.Background(), r, 3, strings.Repeat("a", 64), dir, Key{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := b.PutHead(context.Background(), r, Head{Epoch: 1}, ""); err != nil || !ok {
		t.Fatalf("head-put: ok=%v err=%v", ok, err)
	}
	got, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	want := "delta-push GRANTA t-GRANTA\nhead-put GRANTA t-GRANTA\n"
	if string(got) != want {
		t.Fatalf("blink-store ran with %q, want %q", got, want)
	}
}

// A presigned head write's signature and session token never reach an error or a log: a transport failure (*url.Error
// quotes the whole URL) and a URL that does not parse are both reported without them.
func TestPresignedHeadWriteSecretsNeverLogged(t *testing.T) {
	var logs strings.Builder
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)
	r := Ref{Team: "teama", ID: "h-aaaa-1"}
	secret := "&X-Amz-Security-Token=SECRETTOKEN&X-Amz-Signature=SECRETSIG"
	// Nothing listens on port 1: the PUT fails in transport.
	url := "http://127.0.0.1:1/own/" + headObjectKey(r) + "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIA%2Fx" + secret
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ctx = WithHeadWrite(ctx, HeadWrite{Bucket: "own", Team: r.Team, ID: r.ID, URL: url, Expires: time.Now().Add(5 * time.Minute)})
	b := &BlinkStore{Bucket: "own", Region: "us-east-2", NativeS3: true, Endpoint: "http://127.0.0.1:1", Env: hostEnv,
		Grants: func(context.Context, string, Ref) (WriteGrant, error) { return WriteGrant{}, errors.New("refused") }}
	_, err := b.presignedPutHead(ctx, HeadWrite{URL: url}, r, Head{Epoch: 1}, "")
	if err == nil {
		t.Fatal("a PUT to a closed port succeeded")
	}
	_, err2 := b.PutHead(ctx, r, Head{Epoch: 1}, "")
	for _, s := range []string{fmt.Sprint(err), fmt.Sprint(err2), logs.String()} {
		if strings.Contains(s, "SECRETTOKEN") || strings.Contains(s, "SECRETSIG") {
			t.Fatalf("a presigned URL's secrets leaked: %q", s)
		}
	}
	if err := CheckHeadWriteURL("https://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/head?%zz"+secret, "own", r); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("an unparsable URL: %v", err)
	}
}

// A106 review P1: after host writes are removed, a wake whose message carried no presigned head write still claims the
// head: the grant it asks for names the wake's epoch (its keys come only after the claim), which the controller's
// lease check takes, while the host's own role is refused.
func TestWakeWithoutHeadWriteClaimsWithAGrantAtTheWakeEpoch(t *testing.T) {
	f := newScopedS3(t)
	r := Ref{Team: "teama", ID: "h-aaaa-1"}
	f.writeOK["GRANTW"] = "own/state/teama/h-aaaa-1/"
	f.mu.Lock()
	f.seq++
	f.objs["own/"+headObjectKey(r)] = fakeS3Obj{data: []byte(`{"epoch":1,"holder":"h0","nonce":"n0","chain":[{"seq":1,"key":"k","digest":"d","bytes":1}]}`), etag: `"et-1"`}
	f.mu.Unlock()
	var asked []int64
	b := &BlinkStore{Bucket: "own", Region: "us-east-2", NativeS3: true, Endpoint: f.srv.URL, Env: hostEnv,
		Grants: func(ctx context.Context, bucket string, rr Ref) (WriteGrant, error) {
			asked = append(asked, WriteEpochOf(ctx))
			if WriteEpochOf(ctx) != 2 {
				return WriteGrant{}, errors.New("stored-grant refused: this host does not hold the sandbox's lease at that epoch")
			}
			return testGrant(bucket, rr, "GRANTW"), nil
		}}
	s := &Stored{o: Options{HostID: "h1"}}
	// Without the wake's epoch the grant is refused, the host key is denied, and the claim fails.
	if _, _, err := s.raiseFrom(context.Background(), b, r, 2, "n1", Head{}, "", false); err == nil {
		t.Fatal("a claim with no grant and a refused host key succeeded")
	}
	h, _, err := s.raiseFrom(WithWriteEpoch(context.Background(), 2), b, r, 2, "n1", Head{}, "", false)
	if err != nil || h.Epoch != 2 || h.Holder != "h1" {
		t.Fatalf("claim with the wake's epoch: %+v %v (asked %v)", h, err, asked)
	}
	if f.putsBy("GRANTW") != 1 || f.denied.Load() == 0 {
		t.Fatalf("puts %v denied %d", f.puts, f.denied.Load())
	}
}

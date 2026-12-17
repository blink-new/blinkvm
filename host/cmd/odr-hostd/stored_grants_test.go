package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

type sentMsgs struct {
	mu   sync.Mutex
	msgs []control.Msg
	ch   chan control.Msg
}

func (s *sentMsgs) send(_ context.Context, m control.Msg) error {
	s.mu.Lock()
	s.msgs = append(s.msgs, m)
	s.mu.Unlock()
	if s.ch != nil {
		s.ch <- m
	}
	return nil
}

func (s *sentMsgs) count(typ string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, m := range s.msgs {
		if m.Type == typ {
			n++
		}
	}
	return n
}

func grantBridge(t *testing.T, sent *sentMsgs) *storedBridge {
	t.Helper()
	return newStoredBridge(storedBridgeOptions{
		HostID:     "h1",
		Blink:      &stored.BlinkStore{Bucket: "own", Region: "us-east-2"},
		Readers:    map[string]*stored.BlinkStore{"usw2": {Bucket: "usw2", Region: "us-west-2"}},
		Send:       sent.send,
		LocalRoot:  t.TempDir(),
		ReqTimeout: time.Second,
	})
}

func grantReplyMsg(req control.Msg, key string, expires time.Time) control.Msg {
	return control.Msg{Type: "stored-grant", ReqID: req.ReqID, ID: req.ID, Team: req.Team, Bucket: req.Bucket,
		Grant: &control.StoredWriteGrant{AccessKeyID: key, SecretAccessKey: "s", SessionToken: "t", ExpiresMs: expires.UnixMilli()}}
}

// A106: a host asks for a sandbox's write grant only once the controller says it mints them, shares one request among
// concurrent writers, keeps the grant for its life, asks again when it nears its end, and drops grant mode on a reconnect.
func TestStoredGrantRequestCacheAndMode(t *testing.T) {
	sent := &sentMsgs{ch: make(chan control.Msg, 4)}
	b := grantBridge(t, sent)
	r := stored.Ref{Team: "teama", ID: "h-aaaa-1"}
	if _, err := b.Grant(context.Background(), "own", r); !errors.Is(err, stored.ErrNoGrant) {
		t.Fatalf("before stored-grants: %v", err)
	}
	if !b.HandleMessage(context.Background(), control.Msg{Type: "stored-grants", GrantsOn: true}) {
		t.Fatal("stored-grants not handled")
	}
	type result struct {
		g   stored.WriteGrant
		err error
	}
	results := make(chan result, 2)
	for i := 0; i < 2; i++ {
		go func() {
			g, err := b.Grant(context.Background(), "own", r)
			results <- result{g, err}
		}()
	}
	req := <-sent.ch
	if req.Type != "stored-grant-request" || req.ID != r.ID || req.Team != r.Team || req.Bucket != "own" || req.ReqID == "" {
		t.Fatalf("request %+v", req)
	}
	b.HandleMessage(context.Background(), grantReplyMsg(req, "GRANT1", time.Now().Add(time.Hour)))
	for i := 0; i < 2; i++ {
		res := <-results
		if res.err != nil || res.g.AccessKeyID != "GRANT1" || res.g.Bucket != "own" || res.g.Team != r.Team || res.g.ID != r.ID {
			t.Fatalf("grant %+v err %v", res.g, res.err)
		}
	}
	if n := sent.count("stored-grant-request"); n != 1 {
		t.Fatalf("concurrent writers sent %d requests", n)
	}
	// Held: no request while it lasts.
	if g, err := b.Grant(context.Background(), "own", r); err != nil || g.AccessKeyID != "GRANT1" || sent.count("stored-grant-request") != 1 {
		t.Fatalf("held grant: %+v %v (%d requests)", g, err, sent.count("stored-grant-request"))
	}
	// Near its end (inside the margin): asked again.
	b.grants.mu.Lock()
	b.grants.now = func() time.Time { return time.Now().Add(57 * time.Minute) }
	b.grants.mu.Unlock()
	go func() {
		g, err := b.Grant(context.Background(), "own", r)
		results <- result{g, err}
	}()
	req2 := <-sent.ch
	b.HandleMessage(context.Background(), grantReplyMsg(req2, "GRANT2", time.Now().Add(2*time.Hour)))
	if res := <-results; res.err != nil || res.g.AccessKeyID != "GRANT2" {
		t.Fatalf("renewed grant %+v %v", res.g, res.err)
	}
	// A reconnect ends grant mode until the next controller says it mints them.
	b.CancelPending(errors.New("reconnect"))
	if _, err := b.Grant(context.Background(), "own", r); !errors.Is(err, stored.ErrNoGrant) {
		t.Fatalf("after reconnect: %v", err)
	}
}

// A refusal, a grant for a bucket this host does not write and a reply for another sandbox are never used.
func TestStoredGrantRefusals(t *testing.T) {
	sent := &sentMsgs{ch: make(chan control.Msg, 4)}
	b := grantBridge(t, sent)
	b.HandleMessage(context.Background(), control.Msg{Type: "stored-grants", GrantsOn: true})
	r := stored.Ref{Team: "teama", ID: "h-aaaa-1"}
	errs := make(chan error, 1)
	go func() {
		_, err := b.Grant(context.Background(), "own", r)
		errs <- err
	}()
	req := <-sent.ch
	b.HandleMessage(context.Background(), control.Msg{Type: "stored-grant", ReqID: req.ReqID, ID: r.ID, Team: r.Team, Bucket: "own", Error: "not this host's sandbox"})
	if err := <-errs; err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("refusal: %v", err)
	}
	// A pushed grant for a bucket this host does not write is dropped.
	b.HandleMessage(context.Background(), control.Msg{Type: "stored-grant", ID: r.ID, Team: r.Team, Bucket: "someone-elses",
		Grant: &control.StoredWriteGrant{AccessKeyID: "X", SecretAccessKey: "s", SessionToken: "t", ExpiresMs: time.Now().Add(time.Hour).UnixMilli()}})
	b.grants.mu.Lock()
	n := len(b.grants.held)
	b.grants.mu.Unlock()
	if n != 0 {
		t.Fatalf("a grant for another bucket was kept (%d held)", n)
	}
	// A reply naming another sandbox does not answer this request.
	go func() {
		_, err := b.Grant(context.Background(), "usw2", r)
		errs <- err
	}()
	req = <-sent.ch
	if req.Bucket != "usw2" {
		t.Fatalf("read-bucket request names %q", req.Bucket)
	}
	wrong := grantReplyMsg(req, "Y", time.Now().Add(time.Hour))
	wrong.ID = "h-aaaa-2"
	b.HandleMessage(context.Background(), wrong)
	if err := <-errs; err == nil {
		t.Fatal("a grant for another sandbox answered the request")
	}
}

// A wake's or a delete's presigned head write is taken only when it names exactly that sandbox's head in the bucket
// the head is written to; anything else is ignored (the write then goes with the grant).
func TestHeadWriteIntake(t *testing.T) {
	b := grantBridge(t, &sentMsgs{})
	q := "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIA%2F20261217%2Fus-east-2%2Fs3%2Faws4_request&X-Amz-Signature=abc"
	exp := time.Now().Add(10 * time.Minute).UnixMilli()
	m := control.Msg{Type: "wake-stored", ID: "h-aaaa-1", Team: "teama",
		HeadWrite: &control.StoredHeadWrite{Bucket: "own", URL: "https://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/head" + q, ExpiresMs: exp}}
	hw, ok := stored.HeadWriteOf(b.withHeadWrite(context.Background(), m, ""))
	if !ok || hw.Bucket != "own" || hw.ID != "h-aaaa-1" || hw.Team != "teama" {
		t.Fatalf("own-bucket head write not taken: %+v %v", hw, ok)
	}
	// A wake from a read bucket takes a head write for that bucket only.
	if _, ok := stored.HeadWriteOf(b.withHeadWrite(context.Background(), m, "usw2")); ok {
		t.Fatal("a head write for the own bucket taken for a read-bucket wake")
	}
	for name, hw := range map[string]*control.StoredHeadWrite{
		"other sandbox":   {Bucket: "own", URL: "https://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-2/head" + q, ExpiresMs: exp},
		"unknown bucket":  {Bucket: "evil", URL: "https://evil.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/head" + q, ExpiresMs: exp},
		"not a head":      {Bucket: "own", URL: "https://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/r1-x/blob" + q, ExpiresMs: exp},
		"plain http":      {Bucket: "own", URL: "http://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/head" + q, ExpiresMs: exp},
		"bucket mismatch": {Bucket: "usw2", URL: "https://own.s3.us-east-2.amazonaws.com/state/teama/h-aaaa-1/head" + q, ExpiresMs: exp},
	} {
		mm := m
		mm.HeadWrite = hw
		if _, ok := stored.HeadWriteOf(b.withHeadWrite(context.Background(), mm, hw.Bucket)); ok {
			t.Errorf("%s: taken", name)
		}
	}
	// A delete names its bucket in the head write; one this host writes is taken.
	d := control.Msg{Type: "delete", ID: "h-aaaa-1", Team: "teama",
		HeadWrite: &control.StoredHeadWrite{Bucket: "usw2", URL: "https://usw2.s3.us-west-2.amazonaws.com/state/teama/h-aaaa-1/head" + q, ExpiresMs: exp}}
	if hw, ok := stored.HeadWriteOf(b.withHeadWrite(context.Background(), d, b.deleteHeadWriteBucket(d))); !ok || hw.Bucket != "usw2" {
		t.Fatalf("delete head write not taken: %+v %v", hw, ok)
	}
}

// The hello says the daemon writes with grants, and the wire names match the contract.
func TestStoredGrantWireNames(t *testing.T) {
	b, err := json.Marshal(control.Msg{Type: "hello", StoredState: true, StoredGrants: true})
	if err != nil || !strings.Contains(string(b), `"storedGrants":true`) {
		t.Fatalf("hello %s %v", b, err)
	}
	var m control.Msg
	raw := `{"type":"stored-grant","reqId":"grant-1","id":"h-a","team":"t","bucket":"own","grant":{"accessKeyId":"A","secretAccessKey":"S","sessionToken":"T","expiresMs":123}}`
	if err := json.Unmarshal([]byte(raw), &m); err != nil || m.Grant == nil || m.Grant.AccessKeyID != "A" || m.Grant.ExpiresMs != 123 || m.Bucket != "own" {
		t.Fatalf("stored-grant %+v %v", m, err)
	}
	raw = `{"type":"wake-stored","id":"h-a","headWrite":{"bucket":"own","url":"https://x","expiresMs":5}}`
	if err := json.Unmarshal([]byte(raw), &m); err != nil || m.HeadWrite == nil || m.HeadWrite.Bucket != "own" || m.HeadWrite.ExpiresMs != 5 {
		t.Fatalf("headWrite %+v %v", m.HeadWrite, err)
	}
	if err := json.Unmarshal([]byte(`{"type":"stored-grants","grantsOn":true}`), &m); err != nil || !m.GrantsOn {
		t.Fatalf("stored-grants %+v %v", m, err)
	}
}

// A wake's fallback grant request names the wake's epoch (stored.WithWriteEpoch), not the epoch of keys the host does
// not hold yet.
func TestGrantRequestNamesTheWakeEpoch(t *testing.T) {
	sent := &sentMsgs{ch: make(chan control.Msg, 2)}
	b := grantBridge(t, sent)
	b.HandleMessage(context.Background(), control.Msg{Type: "stored-grants", GrantsOn: true})
	r := stored.Ref{Team: "teama", ID: "h-aaaa-7"}
	done := make(chan error, 1)
	go func() {
		_, err := b.Grant(stored.WithWriteEpoch(context.Background(), 7), "own", r)
		done <- err
	}()
	req := <-sent.ch
	if req.Epoch != 7 {
		t.Fatalf("the wake's grant request names epoch %d, want 7", req.Epoch)
	}
	b.HandleMessage(context.Background(), grantReplyMsg(req, "GW", time.Now().Add(time.Hour)))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

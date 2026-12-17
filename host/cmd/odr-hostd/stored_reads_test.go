package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

const readsQuery = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=ASIAW%2F20261217%2Fus-east-2%2Fs3%2Faws4_request" +
	"&X-Amz-Date=20261217T090000Z&X-Amz-Expires=600&X-Amz-Security-Token=tok&X-Amz-SignedHeaders=host"

func storedReadsOf(bucket string, sigs map[string]string) *control.StoredReads {
	return &control.StoredReads{Bucket: bucket, Query: readsQuery, ExpiresMs: time.Now().Add(10 * time.Minute).UnixMilli(), Sigs: sigs}
}

// A128: reads are scoped only while the controller says so on this connection. An operation that reads with presigned
// GETs (a wake, a prefetch, a delete, a restore) never asks for a grant, and reads with one only if it is held already;
// any other read asks for the sandbox's grant, which reads once the controller's reply says it does.
func TestScopedReadsModeAndReadGrants(t *testing.T) {
	sent := &sentMsgs{ch: make(chan control.Msg, 4)}
	b := grantBridge(t, sent)
	r := stored.Ref{Team: "teama", ID: "h-aaaa-1"}
	ctx := context.Background()
	if _, err := b.ReadGrant(ctx, "own", r); !errors.Is(err, stored.ErrNoGrant) || b.readsScoped() {
		t.Fatalf("before stored-grants: err %v, scoped %v", err, b.readsScoped())
	}
	b.HandleMessage(ctx, control.Msg{Type: "stored-grants", GrantsOn: true})
	if b.readsScoped() {
		t.Fatal("writes alone scoped reads")
	}
	b.HandleMessage(ctx, control.Msg{Type: "stored-grants", GrantsOn: true, ReadsOn: true})
	if !b.readsScoped() || !b.blink.ReadsScoped() || !b.readers["usw2"].ReadsScoped() {
		t.Fatal("readsOn did not scope reads on every backend")
	}
	presigned := stored.WithReads(ctx, stored.NewReads("own", nil, nil))
	if _, err := b.ReadGrant(presigned, "own", r); !errors.Is(err, stored.ErrNoGrant) {
		t.Fatalf("a presigned operation with no grant held: %v", err)
	}
	if n := sent.count("stored-grant-request"); n != 0 {
		t.Fatalf("a presigned operation asked for a grant (%d requests)", n)
	}
	got := make(chan stored.WriteGrant, 1)
	go func() {
		g, err := b.ReadGrant(ctx, "own", r)
		if err != nil {
			t.Error(err)
		}
		got <- g
	}()
	req := <-sent.ch
	if req.Type != "stored-grant-request" || req.ID != r.ID || req.Bucket != "own" {
		t.Fatalf("request = %+v", req)
	}
	rep := grantReplyMsg(req, "AKREAD", time.Now().Add(time.Hour))
	rep.Grant.Read = true
	b.HandleMessage(ctx, rep)
	if g := <-got; !g.Read || g.AccessKeyID != "AKREAD" {
		t.Fatalf("grant = %+v, want one that reads", g)
	}
	if g, err := b.ReadGrant(presigned, "own", r); err != nil || !g.Read {
		t.Fatalf("a presigned operation with the grant held: %+v %v", g, err)
	}
	b.CancelPending(errors.New("reconnect"))
	if b.readsScoped() || b.blink.ReadsScoped() {
		t.Fatal("a reconnect kept reads scoped")
	}
}

// A wake's GETs are only for its own sandbox's objects in the bucket it reads: those for any other object, or another
// bucket, are dropped. The chain's GETs it asks for come back for the keys of that sandbox alone, and a reply that does
// not match its request, or a refusal, gives none.
func TestStoredReadRequestsGiveOnlyTheSandboxsObjects(t *testing.T) {
	sent := &sentMsgs{ch: make(chan control.Msg, 4)}
	b := grantBridge(t, sent)
	ctx := context.Background()
	b.HandleMessage(ctx, control.Msg{Type: "stored-grants", GrantsOn: true, ReadsOn: true})
	head := "state/teama/h-aaaa-1/head"
	m := control.Msg{Type: "wake-stored", ID: "h-aaaa-1", Team: "teama", Epoch: 4, Nonce: "n4",
		Reads: storedReadsOf("own", map[string]string{head: "aa11", "state/teamb/h-bbbb-1/head": "bb22"})}
	rd := b.readsFor(m, "", true)
	if rd == nil || rd.Bucket != "own" {
		t.Fatalf("reads = %+v", rd)
	}
	if other := b.readsFor(control.Msg{ID: m.ID, Team: m.Team, Reads: storedReadsOf("usw2", map[string]string{head: "cc"})}, "", false); other != nil {
		t.Fatal("GETs for another bucket were taken for the host's own")
	}

	chainKey := "state/teama/h-aaaa-1/r1-0123456789abcdef0123456789abcdef/delta.json"
	type res struct {
		got map[string]stored.PresignedGet
		err error
	}
	done := make(chan res, 1)
	go func() {
		got, err := rd.More(ctx, []string{chainKey})
		done <- res{got, err}
	}()
	req := <-sent.ch
	if req.Type != "stored-read-request" || req.ID != m.ID || req.Team != m.Team || req.Bucket != "own" ||
		req.Epoch != 4 || req.Nonce != "n4" || len(req.ReadKeys) != 1 || req.ReadKeys[0] != chainKey {
		t.Fatalf("stored-read-request = %+v", req)
	}
	b.HandleMessage(ctx, control.Msg{Type: "stored-read", ReqID: req.ReqID, ID: req.ID, Team: req.Team, Bucket: "own",
		Reads: storedReadsOf("own", map[string]string{chainKey: "dd33", "state/teamb/h-bbbb-1/r1-x/blob": "ee44"})})
	out := <-done
	if out.err != nil || len(out.got) != 1 {
		t.Fatalf("answer = %+v %v, want only the sandbox's object", out.got, out.err)
	}
	want := "https://own.s3.us-east-2.amazonaws.com/" + chainKey + "?" + readsQuery + "&X-Amz-Signature=dd33"
	if g := out.got[chainKey]; g.URL != want {
		t.Fatalf("url = %s\nwant  %s", g.URL, want)
	}

	for _, reply := range []func(control.Msg) control.Msg{
		func(q control.Msg) control.Msg {
			return control.Msg{Type: "stored-read", ReqID: q.ReqID, ID: "h-other-1", Team: q.Team, Bucket: "own", Reads: storedReadsOf("own", nil)}
		},
		func(q control.Msg) control.Msg {
			return control.Msg{Type: "stored-read", ReqID: q.ReqID, ID: q.ID, Team: q.Team, Bucket: "own", Error: "not_lease_holder"}
		},
	} {
		go func() {
			got, err := rd.More(ctx, []string{chainKey})
			done <- res{got, err}
		}()
		q := <-sent.ch
		b.HandleMessage(ctx, reply(q))
		if out := <-done; out.err == nil || len(out.got) != 0 {
			t.Fatalf("a mismatched or refused reply gave %+v %v", out.got, out.err)
		}
	}
}

// A host snapshot's GETs pushed before its keys serve its restore or adoption on this host: only a kept checkpoint's,
// only in the host's own bucket, and only for that snapshot's objects.
func TestPushedReadsServeAHostSnapshotsRestore(t *testing.T) {
	sent := &sentMsgs{}
	b := grantBridge(t, sent)
	ctx := context.Background()
	b.HandleMessage(ctx, control.Msg{Type: "stored-grants", GrantsOn: true, ReadsOn: true})
	kept := "h-zzzz-1-k0123456789abcdef"
	head := "state/teama/" + kept + "/head"
	b.HandleMessage(ctx, control.Msg{Type: "stored-read", ID: kept, Team: "teama",
		Reads: storedReadsOf("own", map[string]string{head: "aa11", "state/teama/h-aaaa-1/head": "bb22"})})
	b.HandleMessage(ctx, control.Msg{Type: "stored-read", ID: "h-aaaa-1", Team: "teama",
		Reads: storedReadsOf("own", map[string]string{"state/teama/h-aaaa-1/head": "cc33"})})
	b.HandleMessage(ctx, control.Msg{Type: "stored-read", ID: "h-yyyy-1-k0123456789abcdef", Team: "teama",
		Reads: storedReadsOf("usw2", map[string]string{"state/teama/h-yyyy-1-k0123456789abcdef/head": "dd44"})})

	start := time.Now()
	rd := b.keptReads(ctx, "teama", kept)
	if time.Since(start) > time.Second {
		t.Fatal("a pushed snapshot's GETs were waited for")
	}
	if u, ok := presignedHas(rd, b.blink, head); !ok || !strings.HasSuffix(u, "X-Amz-Signature=aa11") {
		t.Fatalf("the snapshot's head GET = %q %v", u, ok)
	}
	if _, ok := presignedHas(rd, b.blink, "state/teama/h-aaaa-1/head"); ok {
		t.Fatal("a GET for another object rode the snapshot's")
	}
	b.reads.mu.Lock()
	n := len(b.reads.pushed)
	b.reads.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d pushed sets held, want only the kept checkpoint's in the host's own bucket", n)
	}
}

// presignedHas is the URL rd holds for key in be's bucket, as a read would use it.
func presignedHas(rd *stored.Reads, be *stored.BlinkStore, key string) (string, bool) {
	if rd == nil {
		return "", false
	}
	return stored.PresignedFor(stored.WithReads(context.Background(), rd), be, key)
}

// Review round 1 (A128): a restore of a host snapshot whose head alone was pushed (its record names no chain yet) asks
// for the rest of its GETs, for that snapshot, at epoch 1, in the host's own bucket.
func TestKeptReadsAskForTheSnapshotsChain(t *testing.T) {
	sent := &sentMsgs{ch: make(chan control.Msg, 4)}
	b := grantBridge(t, sent)
	ctx := context.Background()
	b.HandleMessage(ctx, control.Msg{Type: "stored-grants", GrantsOn: true, ReadsOn: true})
	kept := "h-zzzz-1-k0123456789abcdef"
	b.HandleMessage(ctx, control.Msg{Type: "stored-read", ID: kept, Team: "teama",
		Reads: storedReadsOf("own", map[string]string{"state/teama/" + kept + "/head": "aa11"})})
	rd := b.keptReads(ctx, "teama", kept)
	if rd == nil || rd.More == nil {
		t.Fatal("kept reads cannot ask for more")
	}
	key := "state/teama/" + kept + "/r1-0123456789abcdef0123456789abcdef/blob"
	done := make(chan error, 1)
	go func() {
		_, err := rd.More(ctx, []string{key})
		done <- err
	}()
	req := <-sent.ch
	if req.Type != "stored-read-request" || req.ID != kept || req.Team != "teama" || req.Bucket != "own" || req.Epoch != 1 {
		t.Fatalf("request = %+v", req)
	}
	b.HandleMessage(ctx, control.Msg{Type: "stored-read", ReqID: req.ReqID, ID: kept, Team: "teama", Bucket: "own",
		Reads: storedReadsOf("own", map[string]string{key: "bb22"})})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A grant minted before reads were scoped only writes: a read asks for it again, and the controller's new one reads.
func TestAWriteOnlyGrantIsAskedForAgainOnceReadsAreScoped(t *testing.T) {
	sent := &sentMsgs{ch: make(chan control.Msg, 4)}
	b := grantBridge(t, sent)
	r := stored.Ref{Team: "teama", ID: "h-aaaa-2"}
	ctx := context.Background()
	b.HandleMessage(ctx, control.Msg{Type: "stored-grants", GrantsOn: true})
	got := make(chan stored.WriteGrant, 1)
	go func() {
		g, _ := b.Grant(ctx, "own", r)
		got <- g
	}()
	req := <-sent.ch
	b.HandleMessage(ctx, grantReplyMsg(req, "AKWRITE", time.Now().Add(time.Hour)))
	if g := <-got; g.Read {
		t.Fatal("a write-only grant read")
	}
	b.HandleMessage(ctx, control.Msg{Type: "stored-grants", GrantsOn: true, ReadsOn: true})
	go func() {
		g, _ := b.ReadGrant(ctx, "own", r)
		got <- g
	}()
	req2 := <-sent.ch
	if req2.Type != "stored-grant-request" || req2.ID != r.ID {
		t.Fatalf("not asked again: %+v", req2)
	}
	rep := grantReplyMsg(req2, "AKREAD2", time.Now().Add(time.Hour))
	rep.Grant.Read = true
	b.HandleMessage(ctx, rep)
	if g := <-got; !g.Read || g.AccessKeyID != "AKREAD2" {
		t.Fatalf("grant after asking again = %+v", g)
	}
}

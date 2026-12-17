package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

// Write grants (A106). Once the controller says it mints them (stored-grants with grantsOn, after each hello), every
// write of a sandbox's stored state goes with that sandbox's grant: temporary credentials limited to
// state/<team>/<id>/ of one bucket, asked for with stored-grant-request when an upload or a head write needs one and
// none is held, and kept until grantMargin before they end. A wake's claim and an owner's delete mark write the head
// through the presigned head write their message carries, so neither waits on a grant. A connection starts with
// grants off: until the controller says otherwise, writes use the host's own role.

// grantRequestTimeout bounds one stored-grant-request: an upload that cannot get its grant fails and is tried again.
const grantRequestTimeout = 15 * time.Second

type grantKey struct{ bucket, team, id string }

type grantCall struct {
	done  chan struct{}
	grant stored.WriteGrant
	err   error
}

type grantWaiter struct {
	key grantKey
	ch  chan grantReply
}

type grantReply struct {
	grant stored.WriteGrant
	err   error
}

// storedGrants is this host's write grants, by bucket and sandbox.
type storedGrants struct {
	mu       sync.Mutex
	on       bool
	held     map[grantKey]stored.WriteGrant
	inflight map[grantKey]*grantCall
	waiters  map[string]grantWaiter
	now      func() time.Time
}

func (g *storedGrants) init() {
	if g.held == nil {
		g.held = map[grantKey]stored.WriteGrant{}
		g.inflight = map[grantKey]*grantCall{}
		g.waiters = map[string]grantWaiter{}
	}
	if g.now == nil {
		g.now = time.Now
	}
}

// setOn records the controller's stored-grants answer for this connection.
func (b *storedBridge) setGrantsOn(on bool) {
	b.grants.mu.Lock()
	b.grants.init()
	was := b.grants.on
	b.grants.on = on
	b.grants.mu.Unlock()
	if was != on {
		log.Printf("stored: write grants %s by the controller", map[bool]string{true: "on", false: "off"}[on])
	}
}

// resetGrants ends this connection's grant mode and fails waiting requests (a reconnect): grants held stay held, and
// are used again once the next connection's controller says it mints grants.
func (b *storedBridge) resetGrants(err error) {
	b.grants.mu.Lock()
	b.grants.init()
	b.grants.on = false
	waiters := b.grants.waiters
	b.grants.waiters = map[string]grantWaiter{}
	b.grants.mu.Unlock()
	for _, w := range waiters {
		select {
		case w.ch <- grantReply{err: err}:
		default:
		}
	}
}

// Grant is r's write grant in bucket (stored.BlinkStore.Grants): one held with time left, or one asked of the
// controller now, concurrent callers for the same sandbox and bucket sharing one request. stored.ErrNoGrant while the
// controller mints none.
func (b *storedBridge) Grant(ctx context.Context, bucket string, r stored.Ref) (stored.WriteGrant, error) {
	k := grantKey{bucket: bucket, team: r.Team, id: r.ID}
	b.grants.mu.Lock()
	b.grants.init()
	if !b.grants.on {
		b.grants.mu.Unlock()
		return stored.WriteGrant{}, stored.ErrNoGrant
	}
	if g, ok := b.grants.held[k]; ok && g.Usable(bucket, r, b.grants.now()) {
		b.grants.mu.Unlock()
		return g, nil
	}
	call := b.grants.inflight[k]
	if call == nil {
		call = &grantCall{done: make(chan struct{})}
		b.grants.inflight[k] = call
		b.grants.mu.Unlock()
		go b.runGrantRequest(k, call, stored.WriteEpochOf(ctx))
	} else {
		b.grants.mu.Unlock()
	}
	select {
	case <-call.done:
		return call.grant, call.err
	case <-ctx.Done():
		return stored.WriteGrant{}, ctx.Err()
	}
}

// runGrantRequest asks for k's grant at epoch: the wake's (stored.WithWriteEpoch), whose keys come only after its
// claim, else the epoch of the keys this host holds (1 for a kept checkpoint).
func (b *storedBridge) runGrantRequest(k grantKey, call *grantCall, epoch int64) {
	reqID := b.newReqID("grant")
	ch := make(chan grantReply, 1)
	b.grants.mu.Lock()
	b.grants.waiters[reqID] = grantWaiter{key: k, ch: ch}
	b.grants.mu.Unlock()
	defer func() {
		b.grants.mu.Lock()
		delete(b.grants.waiters, reqID)
		if b.grants.inflight[k] == call {
			delete(b.grants.inflight, k)
		}
		b.grants.mu.Unlock()
		close(call.done)
	}()
	if sto := b.getStore(); epoch < 1 && sto != nil {
		epoch = sto.KeyEpoch(k.id)
	}
	if epoch < 1 && sbx.IsKeptID(k.id) {
		epoch = 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), grantRequestTimeout)
	defer cancel()
	if err := b.send(ctx, control.Msg{Type: "stored-grant-request", ReqID: reqID, ID: k.id, Team: k.team, Bucket: k.bucket, Epoch: epoch}); err != nil {
		call.err = fmt.Errorf("stored-grant-request %s: %w", k.id, err)
		return
	}
	select {
	case rep := <-ch:
		call.grant, call.err = rep.grant, rep.err
	case <-ctx.Done():
		call.err = fmt.Errorf("stored-grant-request %s: timed out waiting for controller", k.id)
	}
}

// handleStoredGrant takes a stored-grant: the reply to a request (ReqID) or a grant the controller pushed. A grant
// that does not name a bucket this host writes, or that has ended, is dropped.
func (b *storedBridge) handleStoredGrant(m control.Msg) {
	k := grantKey{bucket: strings.TrimSpace(m.Bucket), team: m.Team, id: m.ID}
	var (
		g   stored.WriteGrant
		err error
	)
	switch {
	case m.Error != "":
		err = fmt.Errorf("stored-grant %s refused: %s", m.ID, m.Error)
	case m.Grant == nil:
		err = fmt.Errorf("stored-grant %s: no grant", m.ID)
	case !validStoreToken(m.ID, 80) || !validStoreToken(m.Team, 64) || !b.writesBucket(k.bucket):
		err = fmt.Errorf("stored-grant %s: names a sandbox or bucket this host does not write", m.ID)
	default:
		g = stored.WriteGrant{
			Bucket:          k.bucket,
			Team:            m.Team,
			ID:              m.ID,
			AccessKeyID:     m.Grant.AccessKeyID,
			SecretAccessKey: m.Grant.SecretAccessKey,
			SessionToken:    m.Grant.SessionToken,
			Expires:         time.UnixMilli(m.Grant.ExpiresMs),
			Read:            m.Grant.Read,
		}
		b.grants.mu.Lock()
		b.grants.init()
		now := b.grants.now()
		b.grants.mu.Unlock()
		if !g.Usable(k.bucket, stored.Ref{Team: m.Team, ID: m.ID}, now) {
			err = fmt.Errorf("stored-grant %s: incomplete or ending grant", m.ID)
			g = stored.WriteGrant{}
		}
	}
	b.grants.mu.Lock()
	b.grants.init()
	w, waited := b.grants.waiters[m.ReqID]
	if waited {
		delete(b.grants.waiters, m.ReqID)
	}
	if err == nil {
		b.grants.held[k] = g
		b.pruneGrantsLocked()
	}
	b.grants.mu.Unlock()
	if err != nil {
		log.Printf("%v", err)
	}
	if !waited {
		return
	}
	if err == nil && w.key != k {
		err = errors.New("stored-grant reply does not match its request")
		g = stored.WriteGrant{}
	}
	select {
	case w.ch <- grantReply{grant: g, err: err}:
	default:
	}
}

// pruneGrantsLocked drops grants that have ended. Caller holds grants.mu.
func (b *storedBridge) pruneGrantsLocked() {
	now := b.grants.now()
	for k, g := range b.grants.held {
		if !now.Before(g.Expires) {
			delete(b.grants.held, k)
		}
	}
}

// writesBucket says whether this host writes stored state in bucket: its own, or one of its read buckets (a chain
// woken from one stays there).
func (b *storedBridge) writesBucket(bucket string) bool {
	if bucket == "" {
		return false
	}
	if b.blink != nil && bucket == b.blink.Bucket {
		return true
	}
	return b.readers[bucket] != nil
}

// withHeadWrite gives ctx the presigned head write m carries for its sandbox's head in bucket ("" is the host's own),
// when it names exactly that head; anything else is ignored, and the head write goes with the grant.
func (b *storedBridge) withHeadWrite(ctx context.Context, m control.Msg, bucket string) context.Context {
	if m.HeadWrite == nil {
		return ctx
	}
	if bucket == "" && b.blink != nil {
		bucket = b.blink.Bucket
	}
	hw := m.HeadWrite
	r := stored.Ref{Team: m.Team, ID: m.ID}
	if hw.Bucket != bucket || !b.writesBucket(bucket) {
		log.Printf("stored %s: %s head write names bucket %q, not %q: ignored", m.ID, m.Type, hw.Bucket, bucket)
		return ctx
	}
	if err := stored.CheckHeadWriteURL(hw.URL, bucket, r); err != nil {
		log.Printf("stored %s: %s head write ignored: %v", m.ID, m.Type, err)
		return ctx
	}
	return stored.WithHeadWrite(ctx, stored.HeadWrite{Bucket: bucket, Team: m.Team, ID: m.ID, URL: hw.URL, Expires: time.UnixMilli(hw.ExpiresMs)})
}

// deleteHeadWriteBucket is the bucket a delete's presigned head write names when this host writes it, else "".
func (b *storedBridge) deleteHeadWriteBucket(m control.Msg) string {
	if m.HeadWrite == nil || !b.writesBucket(m.HeadWrite.Bucket) {
		return ""
	}
	return m.HeadWrite.Bucket
}

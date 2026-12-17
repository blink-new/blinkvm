package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/blink-new/blinkvm/host/internal/control"
	"github.com/blink-new/blinkvm/host/internal/sbx"
	"github.com/blink-new/blinkvm/host/internal/stored"
)

// Scoped reads (A128). Once the controller says it scopes this host's reads (stored-grants with readsOn), the host
// reads each sandbox's stored state only with what the controller gave it for that sandbox: a wake, a prefetch or a
// delete reads its head with the GET its message carries and asks for its chain's GETs (stored-read-request) as soon as
// it has read the head; a restore or adoption of a host snapshot reads with the GETs the controller pushed right behind the
// snapshot's keys; uploads, re-reports and evictions read with the sandbox's grant, which then reads as well as writes.
// None of it waits on STS. Until the deployment denies host roles every read, a read with neither falls back to the
// host's own role, and each such read is counted and reported (storedRoleReads).

// pushedReadsTTL bounds how long a host snapshot's pushed GETs wait for the restore they were sent for; they end
// sooner when their own lifetime does.
const pushedReadsTTL = 5 * time.Minute

// pushedReadsMax bounds the host snapshots whose pushed GETs are held at once.
const pushedReadsMax = 256

// pushedReadsWait is how long a restore whose keys came waits for its pushed GETs: the controller sends them right behind.
const pushedReadsWait = 2 * time.Second

type readWaiter struct {
	key grantKey
	ch  chan readReply
}

type readReply struct {
	got map[string]stored.PresignedGet
	err error
}

type pushedReads struct {
	reads *control.StoredReads
	at    time.Time
}

// storedReads is the bridge's scoped-read state: whether the controller scopes reads on this connection, the
// stored-read-requests waiting for an answer, and host snapshots' pushed GETs.
type storedReads struct {
	mu      sync.Mutex
	on      bool
	waiters map[string]readWaiter
	pushed  map[grantKey]pushedReads
	// reasked is when a held grant that only writes was last asked for again so it reads (readGrantReask).
	reasked map[grantKey]time.Time
	// roleReadable is the role probe's answer (0 unknown, 1 readable, 2 denied).
	roleReadable atomic.Int32
}

func (r *storedReads) init() {
	if r.waiters == nil {
		r.waiters = map[string]readWaiter{}
		r.pushed = map[grantKey]pushedReads{}
		r.reasked = map[grantKey]time.Time{}
	}
}

// probeEvery is how often the role probe asks again once it has an answer: the deployment may deny (or restore) the
// role's reads at any time.
const probeEvery = 10 * time.Minute

// readGrantReask is how long a held grant that only writes (minted before reads were scoped) is used as is before it is
// asked for again: the controller's answer then reads too.
const readGrantReask = 5 * time.Minute

// setReadsOn records whether the controller scopes this host's reads on this connection.
func (b *storedBridge) setReadsOn(on bool) {
	b.reads.mu.Lock()
	b.reads.init()
	was := b.reads.on
	b.reads.on = on
	b.reads.mu.Unlock()
	for _, s := range b.blinkStores() {
		s.SetReadsScoped(on)
	}
	if was != on {
		log.Printf("stored: scoped reads %s by the controller", map[bool]string{true: "on", false: "off"}[on])
	}
}

func (b *storedBridge) readsScoped() bool {
	b.reads.mu.Lock()
	defer b.reads.mu.Unlock()
	return b.reads.on
}

// resetReads ends this connection's scoped reads and fails the requests waiting on it (a reconnect); pushed GETs go.
func (b *storedBridge) resetReads(err error) {
	b.reads.mu.Lock()
	b.reads.init()
	b.reads.on = false
	waiters := b.reads.waiters
	b.reads.waiters = map[string]readWaiter{}
	b.reads.pushed = map[grantKey]pushedReads{}
	b.reads.mu.Unlock()
	for _, s := range b.blinkStores() {
		s.SetReadsScoped(false)
	}
	for _, w := range waiters {
		select {
		case w.ch <- readReply{err: err}:
		default:
		}
	}
}

// blinkStores are this host's stored-state backends: its own bucket's and its read buckets'.
func (b *storedBridge) blinkStores() []*stored.BlinkStore {
	var out []*stored.BlinkStore
	if b.blink != nil {
		out = append(out, b.blink)
	}
	for _, r := range b.readers {
		out = append(out, r)
	}
	return out
}

// storeFor is the backend of bucket ("" is the host's own), or nil when this host does not read it.
func (b *storedBridge) storeFor(bucket string) *stored.BlinkStore {
	bucket = strings.TrimSpace(bucket)
	if b.blink != nil && (bucket == "" || bucket == b.blink.Bucket) {
		return b.blink
	}
	return b.readers[bucket]
}

// roleReads is how many reads of stored state this host signed with its own role since it started.
func (b *storedBridge) roleReads() int64 {
	var n int64
	for _, s := range b.blinkStores() {
		n += s.RoleReads()
	}
	return n
}

// roleReadable is the role probe's answer, nil until it has one.
func (b *storedBridge) roleReadable() *bool {
	switch b.reads.roleReadable.Load() {
	case 1:
		v := true
		return &v
	case 2:
		v := false
		return &v
	}
	return nil
}

// probeRole asks S3, with this host's own role, for an object under state/ that no sandbox has, every probeEvery (sooner
// after an error): whether the role may still read stored state, reported in the host's state as storedRoleReadable.
func (b *storedBridge) probeRole(ctx context.Context) {
	if b.blink == nil {
		return
	}
	retry := 5 * time.Second
	var last int32
	for {
		pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		readable, err := b.blink.ProbeRoleRead(pctx)
		cancel()
		wait := probeEvery
		if err == nil {
			v := int32(2)
			if readable {
				v = 1
			}
			b.reads.roleReadable.Store(v)
			if v != last {
				log.Printf("stored: this host's own role %s stored state", map[bool]string{true: "may read", false: "is denied reading"}[readable])
			}
			last, retry = v, 5*time.Second
		} else {
			log.Printf("stored: role probe: %v (again in %s)", err, retry)
			wait, retry = retry, min(2*retry, 5*time.Minute)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// ReadGrant is r's grant in bucket for its reads (stored.BlinkStore.ReadGrant): none while the controller does not scope
// reads; only one already held for an operation that reads with presigned GETs (a wake, a prefetch, a delete or a
// restore never asks for a grant); else one held or asked for now (Grant), which reads when the controller says so.
func (b *storedBridge) ReadGrant(ctx context.Context, bucket string, r stored.Ref) (stored.WriteGrant, error) {
	if !b.readsScoped() {
		return stored.WriteGrant{}, stored.ErrNoGrant
	}
	k := grantKey{bucket: bucket, team: r.Team, id: r.ID}
	if stored.ReadsFrom(ctx) != nil {
		b.grants.mu.Lock()
		b.grants.init()
		g, ok := b.grants.held[k]
		b.grants.mu.Unlock()
		if !ok {
			return stored.WriteGrant{}, stored.ErrNoGrant
		}
		return g, nil
	}
	g, err := b.Grant(ctx, bucket, r)
	if err != nil || g.Read {
		return g, err
	}
	// A grant minted before reads were scoped only writes: drop it and ask again (at most every readGrantReask), so the
	// controller's answer reads too. The write path keeps working on the new one.
	b.reads.mu.Lock()
	b.reads.init()
	now := time.Now()
	ask := now.Sub(b.reads.reasked[k]) >= readGrantReask
	if ask {
		if len(b.reads.reasked) >= 1024 {
			for rk, at := range b.reads.reasked {
				if now.Sub(at) >= readGrantReask {
					delete(b.reads.reasked, rk)
				}
			}
		}
		b.reads.reasked[k] = now
	}
	b.reads.mu.Unlock()
	if !ask {
		return g, nil
	}
	b.grants.mu.Lock()
	if h, ok := b.grants.held[k]; ok && !h.Read {
		delete(b.grants.held, k)
	}
	b.grants.mu.Unlock()
	return b.Grant(ctx, bucket, r)
}

// presignedGets turns the GETs sr carries into URLs this host reads at, keeping only those for objects of the given
// sandboxes (team, ids) in be's bucket: anything else is dropped.
func presignedGets(be *stored.BlinkStore, sr *control.StoredReads, team string, ids ...string) map[string]stored.PresignedGet {
	if be == nil || sr == nil || sr.Bucket != be.Bucket || sr.Query == "" || !validStoreToken(team, 64) {
		return nil
	}
	out := map[string]stored.PresignedGet{}
	for key, sig := range sr.Sigs {
		ok := false
		for _, id := range ids {
			if validStoreToken(id, 80) && strings.HasPrefix(key, "state/"+team+"/"+id+"/") {
				ok = true
				break
			}
		}
		if !ok || strings.Contains(key, "..") {
			continue
		}
		u, err := be.PresignedURL(key, sr.Query, sig)
		if err != nil {
			continue
		}
		out[key] = stored.PresignedGet{URL: u, ExpiresMs: sr.ExpiresMs}
	}
	return out
}

// readsFor are the presigned GETs operation m carries for its sandbox in bucket ("" is the host's own), with more of
// its sandbox's objects asked for (stored-read-request) when ask is set and the controller scopes reads, on this
// connection or for this operation (it carries GETs: a wake that crossed the connection's stored-grants): a wake and a
// prefetch, which read the chain they find in the head. nil when there are none to give and none to ask for.
func (b *storedBridge) readsFor(m control.Msg, bucket string, ask bool) *stored.Reads {
	be := b.storeFor(bucket)
	if be == nil {
		return nil
	}
	given := presignedGets(be, m.Reads, m.Team, m.ID)
	var more func(context.Context, []string) (map[string]stored.PresignedGet, error)
	if ask && (b.readsScoped() || len(given) > 0) {
		k := grantKey{bucket: be.Bucket, team: m.Team, id: m.ID}
		epoch, nonce := m.Epoch, m.Nonce
		more = func(ctx context.Context, keys []string) (map[string]stored.PresignedGet, error) {
			return b.requestReads(ctx, k, epoch, nonce, keys)
		}
	}
	if len(given) == 0 && more == nil {
		return nil
	}
	return stored.NewReads(be.Bucket, given, more)
}

// requestReads asks the controller to presign GETs of keys of k's sandbox (stored-read-request) and answers them.
func (b *storedBridge) requestReads(ctx context.Context, k grantKey, epoch int64, nonce string, keys []string) (map[string]stored.PresignedGet, error) {
	reqID := b.newReqID("read")
	ch := make(chan readReply, 1)
	b.reads.mu.Lock()
	b.reads.init()
	b.reads.waiters[reqID] = readWaiter{key: k, ch: ch}
	b.reads.mu.Unlock()
	defer func() {
		b.reads.mu.Lock()
		delete(b.reads.waiters, reqID)
		b.reads.mu.Unlock()
	}()
	msg := control.Msg{Type: "stored-read-request", ReqID: reqID, ID: k.id, Team: k.team, Bucket: k.bucket, Epoch: epoch,
		Nonce: nonce, ReadKeys: keys}
	if err := b.send(ctx, msg); err != nil {
		return nil, fmt.Errorf("stored-read-request %s: %w", k.id, err)
	}
	select {
	case rep := <-ch:
		return rep.got, rep.err
	case <-ctx.Done():
		return nil, fmt.Errorf("stored-read-request %s: %w", k.id, ctx.Err())
	}
}

// handleStoredRead takes a stored-read: the answer to a stored-read-request (ReqID), or a host snapshot's GETs the
// controller pushed right behind its keys (no ReqID), held for its restore or adoption here.
func (b *storedBridge) handleStoredRead(m control.Msg) {
	if m.ReqID == "" {
		b.holdPushedReads(m)
		return
	}
	b.reads.mu.Lock()
	b.reads.init()
	w, ok := b.reads.waiters[m.ReqID]
	if ok {
		delete(b.reads.waiters, m.ReqID)
	}
	b.reads.mu.Unlock()
	if !ok {
		return
	}
	var rep readReply
	switch {
	case m.Error != "":
		rep.err = fmt.Errorf("%w: stored-read %s: %s", stored.ErrReadsRefused, w.key.id, m.Error)
	case m.ID != w.key.id || m.Team != w.key.team || strings.TrimSpace(m.Bucket) != w.key.bucket:
		rep.err = fmt.Errorf("%w: stored-read reply does not match its request", stored.ErrReadsRefused)
	default:
		rep.got = presignedGets(b.storeFor(w.key.bucket), m.Reads, w.key.team, w.key.id)
	}
	select {
	case w.ch <- rep:
	default:
	}
}

// holdPushedReads holds a host snapshot's pushed GETs: only a kept checkpoint's, in this host's own bucket (a kept
// checkpoint restores only from there).
func (b *storedBridge) holdPushedReads(m control.Msg) {
	if m.Reads == nil || !sbx.IsKeptID(m.ID) || !validStoreToken(m.Team, 64) || b.blink == nil || m.Reads.Bucket != b.blink.Bucket {
		log.Printf("stored-read %s: pushed GETs for a host snapshot this host does not restore from: ignored", m.ID)
		return
	}
	now := time.Now()
	k := grantKey{bucket: m.Reads.Bucket, team: m.Team, id: m.ID}
	b.reads.mu.Lock()
	defer b.reads.mu.Unlock()
	b.reads.init()
	for pk, p := range b.reads.pushed {
		if now.Sub(p.at) > pushedReadsTTL || !now.Before(time.UnixMilli(p.reads.ExpiresMs)) {
			delete(b.reads.pushed, pk)
		}
	}
	if _, ok := b.reads.pushed[k]; !ok && len(b.reads.pushed) >= pushedReadsMax {
		log.Printf("stored-read %s: %d host snapshots' GETs held already: ignored", m.ID, pushedReadsMax)
		return
	}
	b.reads.pushed[k] = pushedReads{reads: m.Reads, at: now}
}

// keptReads are the GETs pushed for host snapshot id of team in this host's own bucket, waiting pushedReadsWait for
// them while the controller scopes reads, and asking for any other of the snapshot's objects it reads (its chain, when
// the controller pushed only its head: a record that names no chain yet), which the controller signs for the host it
// gave the snapshot's keys. An operation with none reads with no presigned GET (a grant, or the role).
func (b *storedBridge) keptReads(ctx context.Context, team, id string) *stored.Reads {
	if b.blink == nil {
		return nil
	}
	k := grantKey{bucket: b.blink.Bucket, team: team, id: id}
	var more func(context.Context, []string) (map[string]stored.PresignedGet, error)
	if b.readsScoped() {
		more = func(ctx context.Context, keys []string) (map[string]stored.PresignedGet, error) {
			return b.requestReads(ctx, k, 1, "", keys)
		}
	}
	deadline := time.Now().Add(pushedReadsWait)
	for {
		b.reads.mu.Lock()
		b.reads.init()
		p, ok := b.reads.pushed[k]
		on := b.reads.on
		b.reads.mu.Unlock()
		if ok {
			return stored.NewReads(b.blink.Bucket, presignedGets(b.blink, p.reads, team, id), more)
		}
		if !on || !time.Now().Before(deadline) {
			return stored.NewReads(b.blink.Bucket, nil, more)
		}
		select {
		case <-ctx.Done():
			return stored.NewReads(b.blink.Bucket, nil, more)
		case <-time.After(25 * time.Millisecond):
		}
	}
}

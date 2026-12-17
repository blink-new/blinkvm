package sbx

import (
	"sync"
	"time"
)

// sandboxLock is a sandbox's lock (sandbox.mu): a mutex that also lets one slow operation on the sandbox, a move of its
// paused VM to local disk or a durable checkpoint of it, run its disk I/O with the lock released (design audit #11,
// Dec 15 2026). While that I/O runs:
//
//   - Lock waits for the operation's end and TryLock fails, as they would on a held lock: code that uses the
//     sandbox's VM, or decides from state the operation is about to change, sees the state it leaves. Nothing but the
//     operation touches the VM meanwhile.
//   - LockState does not wait. It is for the few callers that read the sandbox's own fields or change ones nobody was
//     promised are on disk, never its VM: a listing, the host's report, the meter, the lifetime sweep, a pause of a
//     sandbox its owner paused already. So none of them waits on a move's fsyncs. A call that acknowledges a change
//     the sandbox's record must hold (a lifetime) uses Lock, so its answer comes once the record holds it.
//
// The operation begins under the lock (beginOp releases it) and takes it back for its result (endOp, then finishOp
// once the result is applied): a caller that waited sees the result, and the operation's caller holds the lock again
// when it returns, as before.
type sandboxLock struct {
	mu sync.Mutex
	op *sandboxOp // the slow operation running with mu released; guarded by mu
}

// sandboxOp is one slow operation running on a sandbox with its lock released.
type sandboxOp struct {
	kind  string        // opToLocal or opCheckpointPaused
	since time.Time     // when its I/O began
	done  chan struct{} // closed once its result is applied
}

// Kinds of sandboxOp.
const (
	opToLocal          = "to_local"
	opCheckpointPaused = "checkpoint_paused"
	opStorePaused      = "store_paused"
)

// Lock takes the lock once it is free and no slow operation runs on the sandbox.
func (l *sandboxLock) Lock() {
	l.mu.Lock()
	for l.op != nil {
		done := l.op.done
		l.mu.Unlock()
		<-done
		l.mu.Lock()
	}
}

// TryLock takes the lock only when it is free and no slow operation runs on the sandbox.
func (l *sandboxLock) TryLock() bool {
	if !l.mu.TryLock() {
		return false
	}
	if l.op != nil {
		l.mu.Unlock()
		return false
	}
	return true
}

// Unlock releases the lock.
func (l *sandboxLock) Unlock() { l.mu.Unlock() }

// LockState takes the lock without waiting for a slow operation, and says whether one runs. While busy, the caller
// must leave the sandbox's VM alone and may change only fields the operation does not decide from (its result
// re-saves the sandbox's record when the caller changed what the record holds).
func (l *sandboxLock) LockState() (busy bool) {
	l.mu.Lock()
	return l.op != nil
}

// busy says whether a slow operation runs; the caller holds the lock.
func (l *sandboxLock) busy() bool { return l.op != nil }

// opDone is the running slow operation's end, or nil when none runs; the caller holds the lock.
func (l *sandboxLock) opDone() <-chan struct{} {
	if l.op == nil {
		return nil
	}
	return l.op.done
}

// beginOp marks a slow operation of kind on the sandbox and releases the lock; the caller holds it and no other
// operation runs. The caller must then call endOp and finishOp, in that order, on every path.
func (l *sandboxLock) beginOp(kind string) *sandboxOp {
	if l.op != nil {
		panic("sbx: a second slow operation on one sandbox")
	}
	op := &sandboxOp{kind: kind, since: time.Now(), done: make(chan struct{})}
	l.op = op
	l.mu.Unlock()
	return op
}

// endOp takes the lock back for op's result. The operation stays marked until finishOp, so Lock still waits for it
// and TryLock still fails.
func (l *sandboxLock) endOp(op *sandboxOp) {
	l.mu.Lock()
	if l.op != op {
		panic("sbx: endOp of an operation that is not the sandbox's")
	}
}

// finishOp ends op once its result is applied; the caller holds the lock (endOp) and keeps holding it.
func (l *sandboxLock) finishOp(op *sandboxOp) {
	if l.op != op {
		panic("sbx: finishOp of an operation that is not the sandbox's")
	}
	l.op = nil
	close(op.done)
}

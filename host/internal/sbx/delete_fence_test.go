package sbx

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// gatedRuntime holds every restore until release is closed, so a test can act while a create runs.
type gatedRuntime struct {
	fakeRuntime
	entered chan struct{}
	release chan struct{}
}

func (r *gatedRuntime) Restore(ctx context.Context, template, id string) (Clone, error) {
	select {
	case r.entered <- struct{}{}:
	default:
	}
	<-r.release
	return r.fakeRuntime.Restore(ctx, template, id)
}

func newGatedRuntime() *gatedRuntime {
	return &gatedRuntime{entered: make(chan struct{}, 1), release: make(chan struct{})}
}

// A29: the controller's delete of a sandbox whose create is still running never answers not found. It waits for the
// create, then ends the sandbox the create made, so the controller can take its answer as the host's word.
func TestACarriedDeleteDuringACreateWaitsAndEndsTheSandbox(t *testing.T) {
	rt := newGatedRuntime()
	m := New(rt, Options{Max: 4}, "h1")
	ctx := context.Background()
	id := "h1-00000000000000a1"
	created := make(chan error, 1)
	go func() {
		_, err := m.CreateAs(ctx, me, "t2", false, id)
		created <- err
	}()
	<-rt.entered
	// Before this change a delete in this window answered not found, and the create then made the sandbox.
	if err := m.Destroy(me, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a plain delete while the create runs: %v, want ErrNotFound (unchanged)", err)
	}
	deleted := make(chan error, 1)
	go func() { deleted <- m.DestroyCarried(ctx, me, id) }()
	select {
	case err := <-deleted:
		t.Fatalf("the carried delete answered before the create ended: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(rt.release)
	if err := <-created; err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := <-deleted; err != nil {
		t.Fatalf("the carried delete after the create ended: %v", err)
	}
	if _, err := m.get(me, id); err == nil {
		t.Fatal("the sandbox the create made survived the delete")
	}
	if got := rt.destroyed.Load(); got != 1 {
		t.Fatalf("clones destroyed: %d, want 1", got)
	}
	// Its ID stays taken.
	if _, err := m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("a create under the deleted ID: %v", err)
	}
}

// A create that fails while the carried delete waits: the delete then answers not found, and nothing is left.
func TestACarriedDeleteDuringACreateThatFailsAnswersNotFound(t *testing.T) {
	rt := newGatedRuntime()
	rt.fail.Store(true)
	m := New(rt, Options{Max: 4}, "h1")
	ctx := context.Background()
	id := "h1-00000000000000a2"
	created := make(chan error, 1)
	go func() {
		_, err := m.CreateAs(ctx, me, "t2", false, id)
		created <- err
	}()
	<-rt.entered
	deleted := make(chan error, 1)
	go func() { deleted <- m.DestroyCarried(ctx, me, id) }()
	close(rt.release)
	if err := <-created; err == nil {
		t.Fatal("the create should fail")
	}
	if err := <-deleted; !errors.Is(err, ErrNotFound) {
		t.Fatalf("the carried delete of a failed create: %v, want ErrNotFound", err)
	}
	if len(m.List(me)) != 0 {
		t.Fatalf("sandboxes left: %+v", m.List(me))
	}
}

// The controller's delete of an ID the host has never seen spends it: a create of it that arrives later (its POST
// still on its way when the delete got here) is refused, so the not found holds for good.
func TestACarriedDeleteOfAnUnseenIDFencesALaterCreate(t *testing.T) {
	m := New(&fakeRuntime{}, Options{Max: 4}, "h1")
	ctx := context.Background()
	id := "h1-00000000000000a3"
	if err := m.DestroyCarried(ctx, me, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("carried delete of an unseen ID: %v, want ErrNotFound", err)
	}
	if _, err := m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("a create arriving after the delete: %v, want ErrIDTaken", err)
	}
	if len(m.List(me)) != 0 {
		t.Fatalf("sandboxes: %+v", m.List(me))
	}
	// A plain delete fences nothing (and an ID that is not this host's is never spent).
	other := "h1-00000000000000a4"
	if err := m.Destroy(me, other); !errors.Is(err, ErrNotFound) {
		t.Fatalf("plain delete: %v", err)
	}
	if _, err := m.CreateAs(ctx, me, "t2", false, other); err != nil {
		t.Fatalf("a create after a plain delete of an unseen ID: %v", err)
	}
	if err := m.DestroyCarried(ctx, me, "not-an-id"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("carried delete of a malformed ID: %v", err)
	}
	m.mu.Lock()
	spentMalformed := m.spent["not-an-id"]
	m.mu.Unlock()
	if spentMalformed {
		t.Fatal("a malformed ID was spent")
	}
}

// A create that outlasts the wait: the carried delete answers 409 creating, retryable, never not found.
func TestACarriedDeletePastTheCreateWaitAnswersCreating(t *testing.T) {
	prev := createWaitMax
	createWaitMax = 30 * time.Millisecond
	defer func() { createWaitMax = prev }()
	rt := newGatedRuntime()
	m := New(rt, Options{Max: 4}, "h1")
	ctx := context.Background()
	id := "h1-00000000000000a5"
	created := make(chan error, 1)
	go func() {
		_, err := m.CreateAs(ctx, me, "t2", false, id)
		created <- err
	}()
	<-rt.entered
	err := m.DestroyCarried(ctx, me, id)
	if !errors.Is(err, ErrCreating) {
		t.Fatalf("carried delete past the wait: %v, want ErrCreating", err)
	}
	rr := httptest.NewRecorder()
	fail(rr, err)
	if rr.Code != http.StatusConflict || !strings.Contains(rr.Body.String(), `"code":"creating"`) ||
		!strings.Contains(rr.Body.String(), `"retryable":true`) || rr.Header().Get("Retry-After") != "1" {
		t.Fatalf("the answer: %d %s %v", rr.Code, rr.Body.String(), rr.Header())
	}
	close(rt.release)
	if err := <-created; err != nil {
		t.Fatalf("create: %v", err)
	}
	// Asked again once the create ended, the delete ends it.
	if err := m.DestroyCarried(ctx, me, id); err != nil {
		t.Fatalf("carried delete after the create: %v", err)
	}
	if _, err := m.get(me, id); err == nil {
		t.Fatal("the sandbox survived")
	}
}

// A first-create create that fails because its golden went retries under the same ID (reuseFirstCreateID frees it).
// A carried delete that answered not found for the ID in between, or while waiting for the first try, keeps it taken:
// the retry is refused, so the not found holds.
func TestACarriedDeleteNotFoundStopsAFirstCreateRetryUnderTheID(t *testing.T) {
	ctx := context.Background()
	// The delete waits for the first try, which fails; the retry is refused.
	rt := newGatedRuntime()
	rt.fail.Store(true)
	m := New(rt, Options{Max: 4}, "h1")
	id := "h1-00000000000000b1"
	created := make(chan error, 1)
	go func() {
		_, err := m.CreateAs(ctx, me, "t2", false, id)
		created <- err
	}()
	<-rt.entered
	deleted := make(chan error, 1)
	go func() { deleted <- m.DestroyCarried(ctx, me, id) }()
	close(rt.release)
	if err := <-created; err == nil {
		t.Fatal("the first try should fail")
	}
	if err := <-deleted; !errors.Is(err, ErrNotFound) {
		t.Fatalf("the carried delete: %v, want ErrNotFound", err)
	}
	rt.fail.Store(false)
	m.reuseFirstCreateID(id)
	if _, err := m.CreateAs(ctx, me, "t2", false, id); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("the fallback's retry under the deleted ID: %v, want ErrIDTaken", err)
	}
	// The delete arrives after the first try failed and before the fallback frees the ID.
	m2 := New(&fakeRuntime{}, Options{Max: 4}, "h1")
	rt2 := m2.rt.(*fakeRuntime)
	rt2.fail.Store(true)
	id2 := "h1-00000000000000b2"
	if _, err := m2.CreateAs(ctx, me, "t2", false, id2); err == nil {
		t.Fatal("the first try should fail")
	}
	if err := m2.DestroyCarried(ctx, me, id2); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the carried delete: %v", err)
	}
	rt2.fail.Store(false)
	m2.reuseFirstCreateID(id2)
	if _, err := m2.CreateAs(ctx, me, "t2", false, id2); !errors.Is(err, ErrIDTaken) {
		t.Fatalf("the fallback's retry: %v, want ErrIDTaken", err)
	}
	if len(m.List(me))+len(m2.List(me)) != 0 {
		t.Fatal("a sandbox was made under a deleted ID")
	}
}

// Only the fence's own not found carries "fenced": true. Another session's delete of a live sandbox is answered not found
// by the access check, and says nothing about the ID, so the controller must not take it as proof.
func TestOnlyTheFencedNotFoundSaysFenced(t *testing.T) {
	ctx := context.Background()
	m := New(&fakeRuntime{}, Options{Max: 4}, "h1")
	id := "h1-00000000000000c1"
	err := m.DestroyCarried(ctx, me, id)
	if !errors.Is(err, ErrNotFoundFenced) || !errors.Is(err, ErrNotFound) {
		t.Fatalf("carried delete of an unseen ID: %v, want ErrNotFoundFenced", err)
	}
	rr := httptest.NewRecorder()
	replyDestroyError(rr, ctx, err)
	if rr.Code != http.StatusNotFound || !strings.Contains(rr.Body.String(), `"fenced":true`) {
		t.Fatalf("the fenced answer: %d %s", rr.Code, rr.Body.String())
	}
	live := "h1-00000000000000c2"
	if _, err := m.CreateAs(ctx, me, "t2", false, live); err != nil {
		t.Fatal(err)
	}
	err = m.DestroyCarried(ctx, sibling, live)
	if !errors.Is(err, ErrNotFound) || errors.Is(err, ErrNotFoundFenced) {
		t.Fatalf("another session's carried delete of a live sandbox: %v, want a plain not found", err)
	}
	rr = httptest.NewRecorder()
	replyDestroyError(rr, ctx, err)
	if rr.Code != http.StatusNotFound || strings.Contains(rr.Body.String(), "fenced") {
		t.Fatalf("the access check's answer: %d %s", rr.Code, rr.Body.String())
	}
	if _, err := m.get(me, live); err != nil {
		t.Fatalf("the live sandbox: %v", err)
	}
}

package sbx

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
)

// The second manager gets only the stored record and the guest's live sessions.
// The guest test exercises its deadline timer, including an expiry before the wake RPC.
func TestBackgroundCommandPauseOnAnotherHost(t *testing.T) {
	ctx := context.Background()
	opts := Options{Idle: 30 * time.Second, LocalAfter: 60 * time.Second}
	src := newIdleHarness(t, t.TempDir(), opts)
	id, c := src.create()
	defer c.guest.KillSessions()
	api := Server{M: src.m}
	r := httptest.NewRequest("POST", "/", strings.NewReader(`{"cmd":"cat","background":true,"timeoutMs":10000}`))
	r.SetPathValue("id", id)
	r.Header.Set("X-Odr-Team", me.Team)
	r.Header.Set("X-Odr-Session", me.Session)
	w := httptest.NewRecorder()
	api.exec(w, r)
	var started struct{ PID int }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &started) != nil || started.PID <= 0 {
		t.Fatalf("start: %d %s", w.Code, w.Body)
	}
	if err := src.m.Pause(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	src.advance(61 * time.Second)
	src.step()
	root := t.TempDir()
	dst := newIdleHarness(t, root, opts)
	dst.advance(70 * time.Second)
	dir := filepath.Join(root, ".fetch")
	copyTree(t, c.LocalDir(), dir)
	if err := dst.m.AdoptLocal(me, id, dir, 3); err != nil {
		t.Fatal(err)
	}
	clone := dst.rt.clones[0]
	clone.once.Do(func() {
		host, guest := net.Pipe()
		clone.pipe = guest
		clone.guest = c.guest.Reconnect(guest)
		clone.mc, clone.err = guestmux.New(host)
	})
	if clone.err != nil {
		t.Fatal(clone.err)
	}
	if _, err := dst.m.RecoverAdopted(ctx, me, id, RecoverOptions{Activate: true, Epoch: 3}); err != nil {
		t.Fatal(err)
	}
	procs, err := ndjson(ctx, clone.mc, "proc.list")
	alive := false
	for _, p := range procs {
		alive = alive || int(num(p["pid"])) == started.PID
	}
	if err != nil || !alive {
		t.Fatalf("background pid %d after restore: %v %v", started.PID, procs, err)
	}
	prepared, _ := c.guest.DeadlinePause()
	_, paused := clone.guest.DeadlinePause()
	if !prepared || paused != 70*time.Second {
		t.Fatalf("source prepared=%t, new host credited %v, want 70s", prepared, paused)
	}
}

func TestBackgroundCommandPauseInMemory(t *testing.T) {
	ctx := context.Background()
	h := newIdleHarness(t, t.TempDir(), Options{Idle: 30 * time.Second, LocalAfter: time.Hour})
	id, c := h.create()
	c.sid = id
	h.warmUp(id, c)
	h.advance(7 * time.Second) // idle, still on the command's clock
	if err := h.m.Pause(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	h.advance(12 * time.Second)
	if err := h.m.Resume(ctx, me, id); err != nil {
		t.Fatal(err)
	}
	if ready, paused := c.guest.DeadlinePause(); !ready || paused != 12*time.Second {
		t.Fatalf("prepared=%t, credited %v, want just the 12s owner pause", ready, paused)
	}
}

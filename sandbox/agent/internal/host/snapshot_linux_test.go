package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/blink-new/blinkvm/sandbox/agent/internal/guest"
	"github.com/klauspost/compress/zstd"
)

func TestPauseSnapshotRestoresRegularFile(t *testing.T) {
	const contents = "written before pause"
	p := filepath.Join(t.TempDir(), "file.txt")
	if err := os.WriteFile(p, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	old := run
	t.Cleanup(func() { run = old })
	run = func(_ context.Context, name string, args ...string) (string, error) {
		switch strings.Join(append([]string{name}, args...), " ") {
		case "docker inspect --format {{.State.Pid}} " + containerName:
			return strconv.Itoa(os.Getpid()), nil
		case "docker inspect --format {{.State.Running}} {{.State.Paused}} " + containerName:
			return "true false", nil
		case "docker diff " + containerName:
			return "A " + p, nil
		}
		return "", nil
	}
	uploaded := make(chan []byte, 1)
	bucket := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		uploaded <- data
		w.Header().Set("ETag", `"part-1"`)
	}))
	defer bucket.Close()

	req, err := json.Marshal(map[string]any{
		"stop":  true,
		"parts": UploadParts{Size: 1 << 20, URLs: []string{bucket.URL}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Config{RunDir: t.TempDir()})
	h.network = NetworkPolicy{Mode: "none"}
	rec := httptest.NewRecorder()
	h.mux.ServeHTTP(rec, httptest.NewRequest("POST", "/_host/snapshot", bytes.NewReader(req)))
	if rec.Code != http.StatusOK {
		t.Fatalf("pause returned %d: %s", rec.Code, rec.Body)
	}
	var data []byte
	select {
	case data = <-uploaded:
	default:
		t.Fatal("pause uploaded no archive")
	}
	zr, err := zstd.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	root := t.TempDir()
	if _, err := guest.ExtractRestore(zr, root, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(root, p)); err != nil || string(got) != contents {
		t.Fatalf("restored file = %q, %v", got, err)
	}
}

// snapshotWith runs a pause (stop: true) whose upload the bucket refuses, with every command recorded; thawFails makes
// `docker unpause` fail too.
func snapshotWith(t *testing.T, thawFails bool) (calls []string, code int, body string) {
	return snapshotIn(t, thawFails, "true false")
}

// snapshotIn is snapshotWith with the container's state as docker reports it ("running paused").
func snapshotIn(t *testing.T, thawFails bool, state string) (calls []string, code int, body string) {
	t.Helper()
	old := run
	t.Cleanup(func() { run = old })
	var mu sync.Mutex
	run = func(_ context.Context, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		mu.Lock()
		calls = append(calls, line)
		mu.Unlock()
		switch {
		case strings.HasPrefix(line, "docker inspect --format {{.State.Pid}}"):
			// The test's own process: its root is readable without privileges.
			return strconv.Itoa(os.Getpid()), nil
		case strings.HasPrefix(line, "docker inspect --format {{.State.Running}} {{.State.Paused}}"):
			return state, nil
		case strings.HasPrefix(line, "docker unpause") && thawFails:
			return "", fmt.Errorf("docker unpause: cannot unpause")
		}
		return "", nil
	}
	bucket := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "SlowDown", 503)
	}))
	t.Cleanup(bucket.Close)
	req, _ := json.Marshal(map[string]any{
		"stop":  true,
		"parts": map[string]any{"size": 1 << 20, "urls": []string{bucket.URL + "/k?partNumber=1"}},
	})
	h := New(Config{RunDir: t.TempDir()})
	rec := httptest.NewRecorder()
	h.handleSnapshot(rec, httptest.NewRequest("POST", "/_host/snapshot", bytes.NewReader(req)))
	return calls, rec.Code, rec.Body.String()
}

// A pause whose upload fails leaves the container running: thawed on the failed return, never killed, so the sandbox
// is billed only for time it ran and the next attempt can work (issue 543).
func TestAFailedPauseThawsTheContainer(t *testing.T) {
	calls, code, body := snapshotWith(t, false)
	if code != 500 || !strings.Contains(body, `"snapshot_failed"`) {
		t.Fatalf("want a failed snapshot, got %d %s", code, body)
	}
	paused, thawed := -1, -1
	for i, c := range calls {
		if c == "docker pause "+containerName {
			paused = i
		}
		if c == "docker unpause "+containerName {
			thawed = i
		}
		if strings.HasPrefix(c, "docker kill") {
			t.Fatalf("a failed pause must not stop the container: %v", calls)
		}
	}
	if paused < 0 || thawed < paused {
		t.Fatalf("the container must be thawed after the failure: %v", calls)
	}
}

// A thaw that fails too is reported as such, so the controller stops billing and ends the machine at once.
func TestAFailedThawIsReportedAsFrozen(t *testing.T) {
	_, code, body := snapshotWith(t, true)
	if code != 500 || !strings.Contains(body, `"snapshot_failed_frozen"`) {
		t.Fatalf("want snapshot_failed_frozen, got %d %s", code, body)
	}
}

// A container already paused when a pause starts was frozen by an attempt whose agent died before its thaw: it is
// reported frozen, never paused again or killed, so the controller bills nothing more and ends the machine (issue 543).
func TestAnAlreadyPausedContainerIsReportedFrozen(t *testing.T) {
	calls, code, body := snapshotIn(t, false, "true true")
	if code != 500 || !strings.Contains(body, `"snapshot_failed_frozen"`) {
		t.Fatalf("want a frozen failure, got %d %s", code, body)
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "docker pause") || strings.HasPrefix(c, "docker kill") || strings.HasPrefix(c, "docker unpause") {
			t.Fatalf("an already paused container must be left as it is, ran %q", c)
		}
	}
}

// The controller asks the container's state after a failed pause: running and not paused is the only state billed again.
func TestContainerStateReportsRunningAndPaused(t *testing.T) {
	old := run
	t.Cleanup(func() { run = old })
	for _, c := range []struct {
		out  string
		err  error
		want ContainerState
	}{
		{"true false", nil, ContainerState{Running: true}},
		{"true true", nil, ContainerState{Running: true, Paused: true}},
		{"false false", nil, ContainerState{}},
		{"", fmt.Errorf("no such container"), ContainerState{}},
	} {
		run = func(context.Context, string, ...string) (string, error) { return c.out, c.err }
		h := New(Config{RunDir: t.TempDir()})
		rec := httptest.NewRecorder()
		h.handleContainer(rec, httptest.NewRequest("GET", "/_host/container", nil))
		var got ContainerState
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Running != c.want.Running || got.Paused != c.want.Paused || len(got.Recent) != 0 {
			t.Fatalf("%q: got %+v (%v), want %+v", c.out, got, err, c.want)
		}
	}
}

// fakeDocker replaces the agent's commands with a recorder: the container's state as docker reports it ("running
// paused"), and a thaw that fails when asked.
func fakeDocker(t *testing.T, state *string, thawFails bool) *[]string {
	t.Helper()
	old := run
	t.Cleanup(func() { run = old })
	var mu sync.Mutex
	calls := []string{}
	run = func(_ context.Context, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		mu.Lock()
		calls = append(calls, line)
		mu.Unlock()
		switch {
		case strings.HasPrefix(line, "docker inspect --format {{.State.Pid}}"):
			return strconv.Itoa(os.Getpid()), nil
		case strings.HasPrefix(line, "docker inspect --format {{.State.Running}} {{.State.Paused}}"):
			return *state, nil
		case strings.HasPrefix(line, "docker pause"):
			*state = "true true"
		case strings.HasPrefix(line, "docker unpause"):
			if thawFails {
				return "", fmt.Errorf("docker unpause: cannot unpause")
			}
			*state = "true false"
		}
		return "", nil
	}
	return &calls
}

func pauseRequest(t *testing.T, h *Host, bucket string) (int, map[string]any) {
	t.Helper()
	req, _ := json.Marshal(map[string]any{
		"stop":  true,
		"parts": map[string]any{"size": 1 << 20, "urls": []string{bucket + "/k?partNumber=1"}},
	})
	rec := httptest.NewRecorder()
	h.handleSnapshot(rec, httptest.NewRequest("POST", "/_host/snapshot", bytes.NewReader(req)))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func refusingBucket(t *testing.T) string {
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "SlowDown", 503) }))
	t.Cleanup(b.Close)
	return b.URL
}

// A pause never waits behind the owner's snapshot or fork, which holds the lock through its upload: it answers busy at
// once, having frozen nothing, so the controller counts no free time for it (issue 543).
func TestAPauseNeverWaitsBehindAnotherSnapshot(t *testing.T) {
	state := "true false"
	calls := fakeDocker(t, &state, false)
	h := New(Config{RunDir: t.TempDir()})
	h.snapshots.Lock()
	defer h.snapshots.Unlock()
	code, out := pauseRequest(t, h, refusingBucket(t))
	if code != 409 || out["error"].(map[string]any)["code"] != "snapshot_busy" {
		t.Fatalf("want 409 snapshot_busy, got %d %v", code, out)
	}
	if v, ok := out["frozeAt"]; !ok || v != nil {
		t.Fatalf("a busy answer must say it never froze (frozeAt null), got %v", out)
	}
	if len(*calls) != 0 {
		t.Fatalf("a busy pause must not touch the container: %v", *calls)
	}
}

// Every failed answer says when the container froze and when it thawed, or null: the controller frees only that.
func TestEveryAnswerSaysWhenItFrozeAndThawed(t *testing.T) {
	state := "true false"
	fakeDocker(t, &state, false)
	before := time.Now().UnixMilli()
	code, out := pauseRequest(t, New(Config{RunDir: t.TempDir()}), refusingBucket(t))
	froze, _ := out["frozeAt"].(float64)
	thawed, _ := out["thawedAt"].(float64)
	if code != 500 || int64(froze) < before || thawed < froze {
		t.Fatalf("want frozeAt and a later thawedAt, got %d %v", code, out)
	}
	state = "true false"
	fakeDocker(t, &state, true)
	code, out = pauseRequest(t, New(Config{RunDir: t.TempDir()}), refusingBucket(t))
	if code != 500 || out["frozeAt"] == nil || out["thawedAt"] != nil {
		t.Fatalf("a thaw that failed has frozeAt and no thawedAt, got %d %v", code, out)
	}
}

// An agent that restarts while the container is paused still reports when it froze: to the state the controller asks
// after an unanswered pause, and to the next pause, which finds the container already paused.
func TestARestartedAgentStillKnowsWhenItFroze(t *testing.T) {
	state := "true false"
	fakeDocker(t, &state, false)
	dir := t.TempDir()
	first := New(Config{RunDir: dir})
	rec := httptest.NewRecorder()
	first.handleFreeze(rec, httptest.NewRequest("POST", "/_host/freeze", nil))
	var froze map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &froze)
	at, _ := froze["frozeAt"].(float64)
	if froze["paused"] != true || at <= 0 {
		t.Fatalf("the freeze says when: %v", froze)
	}
	again := New(Config{RunDir: dir})
	rec = httptest.NewRecorder()
	again.handleContainer(rec, httptest.NewRequest("GET", "/_host/container", nil))
	var st ContainerState
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || !st.Paused || st.FrozeAt != int64(at) {
		t.Fatalf("a restarted agent reports the freeze: %+v (%v), want frozeAt %v", st, err, at)
	}
	// The agent that froze it reports its freezes, each with its thaw, so a pause whose answer was lost is settled.
	state = "true true"
	rec = httptest.NewRecorder()
	first.handleContainer(rec, httptest.NewRequest("GET", "/_host/container", nil))
	var mine ContainerState
	if err := json.Unmarshal(rec.Body.Bytes(), &mine); err != nil || len(mine.Recent) != 1 || mine.Recent[0].FrozeAt != int64(at) {
		t.Fatalf("the agent reports its recent freezes: %+v (%v)", mine, err)
	}
	code, out := pauseRequest(t, again, refusingBucket(t))
	if code != 500 || out["error"].(map[string]any)["code"] != "snapshot_failed_frozen" || out["frozeAt"] != at {
		t.Fatalf("the next pause finds it frozen since then: %d %v", code, out)
	}
}

// Once the hard end froze the container, a pause still under way that fails leaves it frozen: its thaw is refused, and
// it reports the container frozen, so nothing runs (or is billed) until the machine ends.
func TestTheHardEndsFreezeIsNotUndoneByAFailingPause(t *testing.T) {
	state := "true false"
	calls := fakeDocker(t, &state, false)
	h := New(Config{RunDir: t.TempDir()})
	// The bucket answers only once the hard end has frozen the container.
	froze := make(chan struct{})
	bucket := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-froze
		http.Error(w, "SlowDown", 503)
	}))
	t.Cleanup(bucket.Close)
	done := make(chan map[string]any)
	go func() {
		_, out := pauseRequest(t, h, bucket.URL)
		done <- out
	}()
	for h.lastFreezeReport() == nil {
		time.Sleep(time.Millisecond)
	}
	rec := httptest.NewRecorder()
	h.handleFreeze(rec, httptest.NewRequest("POST", "/_host/freeze", nil))
	close(froze)
	out := <-done
	if out["error"].(map[string]any)["code"] != "snapshot_failed_frozen" || out["thawedAt"] != nil {
		t.Fatalf("a held container is reported frozen, never thawed: %v", out)
	}
	for _, c := range *calls { // the pause has answered: no command runs any more
		if strings.HasPrefix(c, "docker unpause") {
			t.Fatalf("the hard end's freeze must not be undone: %v", *calls)
		}
	}
}

// Nothing the sandbox's code can write feeds a billing fact: a freeze record planted in the folder mounted into the
// container is never read, the agent's own record lives outside it, and it is read only while docker says the
// container is paused (issue 543).
func TestAPlantedFreezeRecordIsNeverRead(t *testing.T) {
	state := "true false"
	fakeDocker(t, &state, false)
	dir := t.TempDir()
	h := New(Config{RunDir: dir})
	// The container's code writes a record where it can: the run folder it sees as /.odr/run.
	if err := os.WriteFile(dir+"/frozen.json", []byte(`{"frozeAt": 1, "reason": "pause"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	read := func() ContainerState {
		rec := httptest.NewRecorder()
		h.handleContainer(rec, httptest.NewRequest("GET", "/_host/container", nil))
		var st ContainerState
		_ = json.Unmarshal(rec.Body.Bytes(), &st)
		return st
	}
	if st := read(); st.FrozeAt != 0 || st.Last != nil || len(st.Recent) != 0 {
		t.Fatalf("a running container reports no freeze, planted or not: %+v", st)
	}
	state = "true true"
	if st := read(); st.FrozeAt != 0 || st.Last != nil {
		t.Fatalf("a paused container with no freeze of the agent's reports no time: %+v", st)
	}
	// The agent's own record of the hard end's freeze is in its state folder, with why it froze.
	state = "true false"
	rec := httptest.NewRecorder()
	h.handleFreeze(rec, httptest.NewRequest("POST", "/_host/freeze", nil))
	if _, err := os.Stat(h.cfg.StateDir + "/frozen.json"); err != nil || strings.HasPrefix(h.cfg.StateDir, dir+"/") {
		t.Fatalf("the record lives outside the mounted folder: %s (%v)", h.cfg.StateDir, err)
	}
	if st := read(); st.Last == nil || st.Last.Reason != "hard_end" || st.FrozeAt != st.Last.FrozeAt {
		t.Fatalf("the hard end's freeze is reported with its reason: %+v", st)
	}
}

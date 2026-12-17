package hostlink

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

// tokenFor is a host token for team that testAuth accepts; badTokenFor claims team but fails the check.
func tokenFor(team string) string    { return token(team, "sig") }
func badTokenFor(team string) string { return token(team, "forged") }

func token(team, sig string) string {
	b, _ := json.Marshal(map[string]any{"team": team, "session": "s", "scope": "sandbox", "exp": 1})
	return "Bearer v1." + base64.RawURLEncoding.EncodeToString(b) + "." + sig
}

// testAuth stands in for sbx.LinkAuth (tested with the real verifier there): a token signed "sig" verifies, any
// other is refused as the handler refuses it. A call without a token is admitted as team "" so the older tests'
// plain calls pass. The handler sees the verified team in its context.
func testAuth(authorization string) Admission {
	if authorization == "" {
		return Admission{}
	}
	parts := strings.Split(strings.TrimPrefix(authorization, "Bearer "), ".")
	if len(parts) != 3 || parts[2] != "sig" {
		return Admission{Status: http.StatusUnauthorized, Body: []byte(`{"error":"unauthorized"}`)}
	}
	b, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct{ Team string }
	_ = json.Unmarshal(b, &c)
	return Admission{Team: c.Team, Bind: func(ctx context.Context) context.Context {
		return context.WithValue(ctx, verifiedTeam{}, c.Team)
	}}
}

type verifiedTeam struct{}

// captureBudget hands the test the body budget of the next link that opens.
func captureBudget(t *testing.T) chan *bodyBudget {
	ch := make(chan *bodyBudget, 1)
	f := func(b *bodyBudget) { ch <- b }
	linkOpened.Store(&f)
	t.Cleanup(func() { linkOpened.Store(nil) })
	return ch
}

// outcome is one call's answer as the controller sees it.
type outcome struct {
	id     uint32
	status int
	h      map[string]string
	body   string
	err    string
}

func (o outcome) code() string {
	var e struct {
		Error struct {
			Code      string `json:"code"`
			Fix       string `json:"fix"`
			Retryable bool   `json:"retryable"`
		} `json:"error"`
	}
	_ = json.Unmarshal([]byte(o.body), &e)
	return e.Error.Code
}

// watch turns the host's frames into one outcome per call, at its "end" or "err".
func watch(events chan event) chan outcome {
	out := make(chan outcome, 2048)
	go func() {
		open := map[uint32]*outcome{}
		get := func(id uint32) *outcome {
			if open[id] == nil {
				open[id] = &outcome{id: id}
			}
			return open[id]
		}
		for e := range events {
			if e.ctl == nil {
				o := get(e.id)
				o.body += string(e.data)
				continue
			}
			switch e.ctl.T {
			case "res":
				o := get(e.ctl.S)
				o.status, o.h = e.ctl.St, e.ctl.H
			case "end", "err":
				o := get(e.ctl.S)
				o.err = e.ctl.E
				delete(open, e.ctl.S)
				out <- *o
			}
		}
		close(out)
	}()
	return out
}

// await takes n outcomes; the deadline only stops a hang, no step waits on the clock.
func await(t *testing.T, outs chan outcome, n int) map[uint32]outcome {
	t.Helper()
	got := map[uint32]outcome{}
	hang := time.After(120 * time.Second)
	for len(got) < n {
		select {
		case o, ok := <-outs:
			if !ok {
				t.Fatalf("the link closed after %d of %d answers", len(got), n)
			}
			got[o.id] = o
		case <-hang:
			t.Fatalf("%d of %d answers", len(got), n)
		}
	}
	return got
}

// ping waits for the host's pong: the host's one read loop answers it only after every frame sent before it, so on
// return the host has handled all of them.
func ping(t *testing.T, c *websocket.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Ping(ctx); err != nil {
		t.Fatalf("keepalive: %v", err)
	}
}

func put(c *websocket.Conn, t *testing.T, id uint32, team string, length int64) {
	h := map[string]string{"authorization": tokenFor(team)}
	if length >= 0 {
		h["content-length"] = strconv.FormatInt(length, 10)
	}
	send(t, c, tunnel.Control{T: "req", S: id, M: "PUT", P: "/v1/sandboxes/h1-ab/files?path=/f" + strconv.Itoa(int(id)), H: h, W: MaxChunk})
}

func body(t *testing.T, c *websocket.Conn, id uint32, n int) {
	frame := tunnel.Frame(tunnel.KindReqBody, id, make([]byte, MaxChunk))
	for i := 0; i < n/MaxChunk; i++ {
		if err := c.Write(context.Background(), websocket.MessageBinary, frame); err != nil {
			t.Fatal(err)
		}
	}
}

// uploads is a sandbox whose PUTs never take their body (a sandbox waking from local), whose POSTs read theirs
// and answer its length, and whose GETs answer at once. started gets each PUT's call.
func uploads(started chan<- string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			if started != nil {
				started <- r.URL.Query().Get("path")
			}
			<-r.Context().Done()
		case http.MethodPost:
			n, _ := io.Copy(io.Discard, r.Body)
			_, _ = w.Write([]byte(itoa(n)))
		default:
			_, _ = w.Write([]byte("ok"))
		}
	})
}

// 256 calls each send an 8 MiB body their handler never reads: the daemon holds at most the link's budget, the
// calls past it are refused before their bytes count, the keepalive is answered and another call is served.
func TestTheBodyBudgetHolds256UnreadUploads(t *testing.T) {
	budgets := captureBudget(t)
	c, events := start(t, uploads(nil))
	bud := <-budgets
	outs := watch(events)
	const calls, size = MaxStreams, 8 << 20
	team := func(id uint32) string { return []string{"a", "b", "c", "d"}[id%4] }
	for id := uint32(1); id <= calls; id++ {
		put(c, t, id, team(id), size)
	}
	// Every call sends its whole body, one chunk per call in turn, ignoring the window as a broken controller would.
	frames := make([][]byte, calls+1)
	for id := uint32(1); id <= calls; id++ {
		frames[id] = tunnel.Frame(tunnel.KindReqBody, id, make([]byte, MaxChunk))
	}
	for round := 0; round < size/MaxChunk; round++ {
		for id := uint32(1); id <= calls; id++ {
			if err := c.Write(context.Background(), websocket.MessageBinary, frames[id]); err != nil {
				t.Fatal(err)
			}
		}
	}
	ping(t, c)
	reserved, buffered, peakReserved, peakBuffered, peakTeam := bud.use()
	if peakBuffered > LinkBodyBudget || peakReserved > LinkBodyBudget || peakTeam > TeamBodyBudget {
		t.Fatalf("the daemon held %d bytes of bodies (%d reserved, %d for one team): budget %d, team %d",
			peakBuffered, peakReserved, peakTeam, LinkBodyBudget, TeamBodyBudget)
	}
	if peakReserved != LinkBodyBudget {
		t.Fatalf("the calls reserved at most %d bytes, want the whole budget %d", peakReserved, LinkBodyBudget)
	}
	if reserved != 0 || buffered != 0 {
		t.Fatalf("after every call ended the link still holds %d reserved, %d buffered", reserved, buffered)
	}
	got := await(t, outs, calls)
	admitted := LinkBodyBudget / ReqWindow
	refused, cut := 0, 0
	for _, o := range got {
		switch {
		case o.status == http.StatusTooManyRequests && o.code() == "link_body_budget" && o.h["retry-after"] == "1":
			refused++
		case strings.Contains(o.err, "request_body_unread"):
			cut++
		default:
			t.Fatalf("call %d: %+v", o.id, o)
		}
	}
	if cut != admitted || refused != calls-admitted {
		t.Fatalf("%d calls cut past their window and %d refused, want %d and %d", cut, refused, admitted, calls-admitted)
	}
	// The link reads on: the keepalive, a call without a body and an upload that is read are all served.
	ping(t, c)
	send(t, c, tunnel.Control{T: "req", S: 900, M: "GET", P: "/v1/sandboxes/h1-ab", H: map[string]string{"authorization": tokenFor("a")}})
	send(t, c, tunnel.Control{T: "req", S: 901, M: "POST", P: "/v1/sandboxes/h1-ab/exec", H: map[string]string{"authorization": tokenFor("a")}})
	body(t, c, 901, ReqWindow) // one window, as the controller sends before the host's first ack
	send(t, c, tunnel.Control{T: "end", S: 901})
	more := await(t, outs, 2)
	if o := more[900]; o.status != 200 || o.body != "ok" {
		t.Fatalf("another call: %+v", o)
	}
	if o := more[901]; o.status != 200 || o.body != itoa(ReqWindow) {
		t.Fatalf("an upload that is read: %+v", o)
	}
}

// One team holding its whole share cannot take the budget from another: the other team's upload is admitted and
// served while every further call of the first is refused.
func TestOneTeamCannotTakeAnotherTeamsBodyBudget(t *testing.T) {
	budgets := captureBudget(t)
	started := make(chan string, MaxStreams)
	c, events := start(t, uploads(started))
	bud := <-budgets
	outs := watch(events)
	const calls = MaxStreams - 8
	held := TeamBodyBudget / ReqWindow
	for id := uint32(1); id <= calls; id++ {
		put(c, t, id, "a", -1)
	}
	// The admitted calls fill their windows exactly, as the controller does, and wait for acks that never come.
	for id := uint32(1); id <= uint32(held); id++ {
		body(t, c, id, ReqWindow)
	}
	refused := await(t, outs, calls-held)
	for id, o := range refused {
		if int(id) <= held || o.status != http.StatusTooManyRequests || o.code() != "link_body_budget" {
			t.Fatalf("call %d: %+v", id, o)
		}
	}
	// Team b's upload is admitted and read in full.
	send(t, c, tunnel.Control{T: "req", S: 1000, M: "POST", P: "/v1/sandboxes/h1-cd/exec", H: map[string]string{"authorization": tokenFor("b")}})
	body(t, c, 1000, ReqWindow)
	send(t, c, tunnel.Control{T: "end", S: 1000})
	if o := await(t, outs, 1)[1000]; o.status != 200 || o.body != itoa(ReqWindow) {
		t.Fatalf("team b's upload: %+v", o)
	}
	// Team a is still at its share.
	put(c, t, 1001, "a", 1024)
	if o := await(t, outs, 1)[1001]; o.status != http.StatusTooManyRequests || o.code() != "link_body_budget" ||
		!strings.Contains(o.body, "this team") {
		t.Fatalf("team a past its share: %+v", o)
	}
	ping(t, c)
	if _, _, peakReserved, peakBuffered, peakTeam := bud.use(); peakTeam != TeamBodyBudget ||
		peakReserved > LinkBodyBudget || peakBuffered > LinkBodyBudget {
		t.Fatalf("peaks: %d reserved, %d buffered, %d one team", peakReserved, peakBuffered, peakTeam)
	}
	for i := 0; i < held; i++ {
		<-started
	}
	select {
	case p := <-started:
		t.Fatalf("a refused call reached the handler: %s", p)
	default:
	}
}

// A call that would pass its team's share is refused with link_body_budget, a fix and Retry-After, while the calls
// holding the share wait for their windows uncut; once one ends, its share is free for the next.
func TestACallOverItsShareIsRefusedAndTheHeldOnesWait(t *testing.T) {
	budgets := captureBudget(t)
	started := make(chan string, 16)
	c, events := start(t, uploads(started))
	bud := <-budgets
	outs := watch(events)
	held := TeamBodyBudget / ReqWindow
	for id := uint32(1); id <= uint32(held); id++ {
		put(c, t, id, "a", -1)
		body(t, c, id, ReqWindow)
	}
	put(c, t, 50, "a", 1024)
	o := await(t, outs, 1)[50]
	var e struct {
		Error struct {
			Code, Message, Fix string
			Retryable          bool
		} `json:"error"`
	}
	if json.Unmarshal([]byte(o.body), &e); o.status != http.StatusTooManyRequests || e.Error.Code != "link_body_budget" ||
		e.Error.Fix != LinkBodyBudgetFix || !e.Error.Retryable || o.h["retry-after"] != "1" {
		t.Fatalf("over the share: %d %v %+v", o.status, o.h, e)
	}
	// The held calls are not cut, and the link answers its keepalive while they wait.
	ping(t, c)
	if r, b, _, _, _ := bud.use(); r != TeamBodyBudget || b != TeamBodyBudget {
		t.Fatalf("the held calls hold %d reserved, %d buffered; want their whole share %d", r, b, TeamBodyBudget)
	}
	select {
	case o := <-outs:
		t.Fatalf("a held call ended: %+v", o)
	default:
	}
	for i := 0; i < held; i++ {
		<-started
	}
	// One held call is cancelled by the controller: its share goes back, and the next upload is admitted.
	send(t, c, tunnel.Control{T: "cancel", S: 1})
	put(c, t, 51, "a", -1)
	select {
	case p := <-started:
		if p != "/f51" {
			t.Fatalf("started %s", p)
		}
	case o := <-outs:
		t.Fatalf("the call after a cancel: %+v", o)
	case <-time.After(30 * time.Second):
		t.Fatal("the call after a cancel never started")
	}
}

// A body's reservation shrinks to what it holds once it ends, and every byte goes back as the handler takes it.
func TestABodyReturnsItsBudgetAsItIsTaken(t *testing.T) {
	bud := newBodyBudget(100, 50)
	if why := bud.take("a", 10); why != "" {
		t.Fatal(why)
	}
	if why := bud.take("a", 41); !strings.Contains(why, "this team") {
		t.Fatalf("past the share: %q", why)
	}
	q := newBodyQueue(bud, "a", 10)
	if _, ok := q.push(make([]byte, 4)); !ok {
		t.Fatal("refused within the reservation")
	}
	if limit, ok := q.push(make([]byte, 7)); ok || limit != 10 {
		t.Fatalf("past the reservation: %d %v", limit, ok)
	}
	q.end()
	if r, b, _, _, _ := bud.use(); r != 4 || b != 4 {
		t.Fatalf("after end: %d reserved, %d buffered", r, b)
	}
	if _, err := q.pop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := q.pop(context.Background()); err != io.EOF {
		t.Fatalf("after the body: %v", err)
	}
	q.close()
	q.close()
	if r, b, _, _, _ := bud.use(); r != 0 || b != 0 {
		t.Fatalf("after close: %d reserved, %d buffered", r, b)
	}
	// A cut body is never read as complete.
	if why := bud.take("a", 10); why != "" {
		t.Fatal(why)
	}
	q = newBodyQueue(bud, "a", 10)
	q.push(make([]byte, 3))
	q.close()
	if _, err := q.pop(context.Background()); err != errBodyClosed {
		t.Fatalf("a cut body reads %v", err)
	}
	if r, b, _, _, _ := bud.use(); r != 0 || b != 0 {
		t.Fatalf("after a cut: %d reserved, %d buffered", r, b)
	}
}

// A call whose token does not verify is refused as the handler refuses it, before it reserves anything: whatever team
// it claims, that team's share and every other's stay as they were, and its handler is never reached.
func TestACallWithABadTokenReservesNothing(t *testing.T) {
	budgets := captureBudget(t)
	started := make(chan string, 64)
	c, events := start(t, uploads(started))
	bud := <-budgets
	outs := watch(events)
	held := TeamBodyBudget / ReqWindow
	// Team a holds all but one window of its share.
	for id := uint32(1); id < uint32(held); id++ {
		put(c, t, id, "a", -1)
		body(t, c, id, ReqWindow)
	}
	ping(t, c)
	before, _, _, _, _ := bud.use()
	// Forged calls claiming team a and team b, with and without a body, and a call with no token at all.
	for id := uint32(100); id < 100+2*MaxStreams; id++ {
		h := map[string]string{"authorization": badTokenFor([]string{"a", "b"}[id%2])}
		send(t, c, tunnel.Control{T: "req", S: id, M: "PUT", P: "/v1/sandboxes/h1-ab/files?path=/x", H: h, W: MaxChunk})
		body(t, c, id, MaxChunk)
	}
	ping(t, c)
	if after, buffered, _, _, _ := bud.use(); after != before || buffered != before {
		t.Fatalf("forged calls moved the budget from %d to %d reserved (%d buffered)", before, after, buffered)
	}
	for id, o := range await(t, outs, 2*MaxStreams) {
		if o.status != http.StatusUnauthorized || o.body != `{"error":"unauthorized"}` {
			t.Fatalf("forged call %d: %+v", id, o)
		}
	}
	// Team a's last window is still free, and team b's whole share is.
	put(c, t, 1000, "a", -1)
	for id := uint32(2000); id < 2000+uint32(held); id++ {
		put(c, t, id, "b", -1)
	}
	ping(t, c)
	if r, _, _, _, _ := bud.use(); r != 2*TeamBodyBudget {
		t.Fatalf("after the forged calls the two teams reserve %d, want both shares %d", r, 2*TeamBodyBudget)
	}
	for i := 0; i < held-1+1+held; i++ {
		if p := <-started; p == "/x" {
			t.Fatal("a forged call reached the handler")
		}
	}
}

// The handler runs in the context the check bound: the verified team, never one read from the token again.
func TestTheHandlerGetsTheVerifiedClaims(t *testing.T) {
	seen := make(chan string, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		team, _ := r.Context().Value(verifiedTeam{}).(string)
		seen <- team
	})
	c, events := start(t, h)
	outs := watch(events)
	send(t, c, tunnel.Control{T: "req", S: 1, M: "GET", P: "/v1/sandboxes", H: map[string]string{"authorization": tokenFor("t7")}})
	if o := await(t, outs, 1)[1]; o.status != 200 {
		t.Fatalf("%+v", o)
	}
	if team := <-seen; team != "t7" {
		t.Fatalf("the handler saw team %q", team)
	}
}

// serveDirect runs Serve on one connection, so a test can end the link and wait for Serve to return.
func serveDirect(t *testing.T, h http.Handler) (*websocket.Conn, chan event, *bodyBudget, chan error) {
	t.Helper()
	budgets := captureBudget(t)
	f := newFakeController(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	hostEnd, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, hostEnd, h, testAuth) }()
	c := <-f.conn
	<-f.auth
	bud := <-budgets
	events := make(chan event, 1024)
	go func() {
		defer close(events)
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			if typ == websocket.MessageBinary {
				_, id, p, _ := tunnel.Parse(data)
				events <- event{id: id, data: p}
				continue
			}
			var m tunnel.Control
			_ = json.Unmarshal(data, &m)
			events <- event{ctl: &m}
		}
	}()
	return c, events, bud, done
}

// No path leaks a reservation: a seeded random sequence of calls (both teams and forged tokens; bodies with and
// without a length; handlers that read their body, leave it, or wait; bodies past their reservation; ends, cancels
// and ids reused while open) keeps the budget within its limits and never shows more held than reserved; once every
// call is cancelled nothing is reserved or held, and once the link ends neither is anything that came after.
func TestNoPathLeaksAReservation(t *testing.T) {
	for seed := int64(1); seed <= 8; seed++ {
		t.Run(strconv.FormatInt(seed, 10), func(t *testing.T) {
			rng := rand.New(rand.NewSource(seed))
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Query().Get("do") {
				case "read":
					n, _ := io.Copy(io.Discard, r.Body)
					_, _ = w.Write([]byte(itoa(n)))
				case "wait":
					<-r.Context().Done()
				case "some":
					_, _ = io.ReadFull(r.Body, make([]byte, 1000))
				}
			})
			c, events, bud, done := serveDirect(t, h)
			go func() {
				for range events {
				}
			}()
			const ids = 48
			for op := 0; op < 600; op++ {
				id := uint32(rng.Intn(ids) + 1)
				switch k := rng.Intn(10); {
				case k < 3:
					tok := []string{tokenFor("a"), tokenFor("b"), badTokenFor("a"), ""}[rng.Intn(4)]
					hd := map[string]string{"authorization": tok}
					if rng.Intn(2) == 0 {
						hd["content-length"] = strconv.Itoa([]int{0, 10, 5000, MaxChunk, 8 << 20}[rng.Intn(5)])
					}
					do := []string{"read", "none", "wait", "some"}[rng.Intn(4)]
					m := []string{"PUT", "POST", "GET", "DELETE"}[rng.Intn(4)]
					send(t, c, tunnel.Control{T: "req", S: id, M: m, P: "/v1/sandboxes/x?do=" + do, H: hd, W: MaxChunk})
				case k < 7:
					n := rng.Intn(MaxChunk) + 1
					if err := c.Write(context.Background(), websocket.MessageBinary, tunnel.Frame(tunnel.KindReqBody, id, make([]byte, n))); err != nil {
						t.Fatal(err)
					}
				case k < 8:
					send(t, c, tunnel.Control{T: "end", S: id})
				case k < 9:
					send(t, c, tunnel.Control{T: "cancel", S: id})
				default:
					ping(t, c)
					r, b, pr, pb, pt := bud.use()
					if b > r || pr > LinkBodyBudget || pb > LinkBodyBudget || pt > TeamBodyBudget {
						t.Fatalf("op %d: %d held of %d reserved; peaks %d reserved, %d held, %d one team", op, b, r, pr, pb, pt)
					}
				}
			}
			for id := uint32(1); id <= ids; id++ {
				send(t, c, tunnel.Control{T: "cancel", S: id})
			}
			ping(t, c)
			if r, b, _, _, _ := bud.use(); r != 0 || b != 0 {
				t.Fatalf("with every call cancelled the link still holds %d reserved, %d buffered", r, b)
			}
			// Calls open when the link ends give everything back with it.
			for id := uint32(1); id <= 8; id++ {
				put(c, t, id, []string{"a", "b"}[id%2], -1)
				body(t, c, id, ReqWindow)
			}
			ping(t, c)
			_ = c.Close(websocket.StatusNormalClosure, "")
			<-done
			if r, b, _, _, _ := bud.use(); r != 0 || b != 0 {
				t.Fatalf("after the link ended it still holds %d reserved, %d buffered", r, b)
			}
		})
	}
}

// A call that waits for its window, with the whole link's budget held by waiting calls of four teams, stalls neither
// the read loop nor the keepalive: pings are answered, a refused call is answered and a call without a body is served.
func TestWaitingCallsStallNeitherTheReadLoopNorPings(t *testing.T) {
	c, events := start(t, uploads(nil))
	outs := watch(events)
	n := uint32(LinkBodyBudget / ReqWindow)
	for id := uint32(1); id <= n; id++ {
		put(c, t, id, []string{"a", "b", "c", "d"}[id%4], -1)
		body(t, c, id, ReqWindow)
	}
	for i := 0; i < 5; i++ {
		ping(t, c)
	}
	put(c, t, 500, "a", 1)
	send(t, c, tunnel.Control{T: "req", S: 501, M: "GET", P: "/v1/sandboxes/h1-ab", H: map[string]string{"authorization": tokenFor("a")}})
	got := await(t, outs, 2)
	if o := got[500]; o.status != http.StatusTooManyRequests || o.code() != "link_body_budget" {
		t.Fatalf("a call over the budget: %+v", o)
	}
	if o := got[501]; o.status != 200 || o.body != "ok" {
		t.Fatalf("a call without a body: %+v", o)
	}
}

// teamHolds is what team reserves of the link's budget now.
func teamHolds(bud *bodyBudget, team string) int64 {
	bud.mu.Lock()
	defer bud.mu.Unlock()
	return bud.teams[team]
}

// fillShare opens a team's whole share as uploads that fill their windows and wait, ids from first on.
func fillShare(t *testing.T, c *websocket.Conn, first uint32, team string) {
	for id := first; id < first+uint32(TeamBodyBudget/ReqWindow); id++ {
		put(c, t, id, team, -1)
		body(t, c, id, ReqWindow)
	}
}

// admitted checks that call id was admitted, from the budget and its handler starting, never the clock: the ping
// returns once the host has handled every frame before it, and admission reserves in the read loop itself.
func admitted(t *testing.T, c *websocket.Conn, bud *bodyBudget, started chan string, id uint32, team string,
	wantTeam, wantLink int64) {
	t.Helper()
	ping(t, c)
	if r, _, _, _, _ := bud.use(); r != wantLink || teamHolds(bud, team) != wantTeam {
		t.Fatalf("call %d of team %s: the link reserves %d (want %d), the team %d (want %d)",
			id, team, r, wantLink, teamHolds(bud, team), wantTeam)
	}
	want := "/f" + strconv.Itoa(int(id))
	for {
		select {
		case p := <-started:
			if p == want {
				return
			}
		case <-time.After(120 * time.Second): // only stops a hang
			t.Fatalf("call %d of team %s never started", id, team)
		}
	}
}

// Two teams at their whole share cannot stop a third: its upload is admitted, and it can take its own whole share,
// while each full team's next call is refused for its share.
func TestTwoTeamsAtTheirShareLeaveRoomForAThird(t *testing.T) {
	budgets := captureBudget(t)
	started := make(chan string, MaxStreams)
	c, events := start(t, uploads(started))
	bud := <-budgets
	outs := watch(events)
	held := uint32(TeamBodyBudget / ReqWindow)
	fillShare(t, c, 1, "a")
	fillShare(t, c, 100, "b")
	ping(t, c)
	if r, _, _, _, _ := bud.use(); r != 2*TeamBodyBudget || teamHolds(bud, "a") != TeamBodyBudget ||
		teamHolds(bud, "b") != TeamBodyBudget {
		t.Fatalf("two full teams reserve %d (a %d, b %d)", r, teamHolds(bud, "a"), teamHolds(bud, "b"))
	}
	for _, team := range []string{"a", "b"} {
		id := map[string]uint32{"a": 50, "b": 150}[team]
		put(c, t, id, team, 1024)
		if o := await(t, outs, 1)[id]; o.status != http.StatusTooManyRequests || o.code() != "link_body_budget" ||
			!strings.Contains(o.body, "this team") {
			t.Fatalf("team %s past its share: %+v", team, o)
		}
	}
	// Team c's whole share is admitted, one window at a time.
	for i := uint32(0); i < held; i++ {
		id := 200 + i
		put(c, t, id, "c", -1)
		admitted(t, c, bud, started, id, "c", int64(i+1)*ReqWindow, 2*TeamBodyBudget+int64(i+1)*ReqWindow)
		body(t, c, id, ReqWindow)
	}
}

// A call cut with body_unread or cancelled returns its reservation to the link and to its team's share at once: the
// very next frame, a call that fits only in what the cut freed, is admitted. With the link full (four teams at their
// share), the first cut frees room for a fifth team's call, which only the link's budget could refuse; the second
// frees room for the cut team's own next call, which its share and the link would both refuse. A link that drops
// gives back everything its calls held by the time Serve returns.
func TestACutCallsReservationComesBackAtOnce(t *testing.T) {
	full := int64(LinkBodyBudget)
	for _, cut := range []string{"body_unread", "cancel"} {
		t.Run(cut, func(t *testing.T) {
			budgets := captureBudget(t)
			started := make(chan string, MaxStreams)
			c, events := start(t, uploads(started))
			bud := <-budgets
			outs := watch(events)
			for i, team := range []string{"a", "b", "c", "d"} {
				fillShare(t, c, uint32(1+100*i), team)
			}
			ping(t, c)
			if r, b, _, _, _ := bud.use(); r != full || b != full {
				t.Fatalf("four full teams: %d reserved, %d held; want the whole link %d", r, b, full)
			}
			cutCall := func(id uint32) {
				if cut == "cancel" {
					send(t, c, tunnel.Control{T: "cancel", S: id})
					return
				}
				body(t, c, id, MaxChunk) // one chunk past the window it filled
			}
			// Team a's call 1 is cut; the next frame is team e's call, which needs only the link's room.
			cutCall(1)
			put(c, t, 500, "e", -1)
			admitted(t, c, bud, started, 500, "e", ReqWindow, full)
			if teamHolds(bud, "a") != TeamBodyBudget-ReqWindow {
				t.Fatalf("team a holds %d after its cut, want %d", teamHolds(bud, "a"), TeamBodyBudget-ReqWindow)
			}
			// Team a's call 2 is cut; the next frame is team a's own call, which needs its share and the link.
			cutCall(2)
			put(c, t, 501, "a", -1)
			admitted(t, c, bud, started, 501, "a", TeamBodyBudget-ReqWindow, full)
			if cut == "body_unread" {
				got := await(t, outs, 2)
				for _, id := range []uint32{1, 2} {
					if o := got[id]; !strings.Contains(o.err, "request_body_unread") {
						t.Fatalf("cut call %d: %+v", id, o)
					}
				}
			}
		})
	}
	t.Run("link_drop", func(t *testing.T) {
		c, events, bud, done := serveDirect(t, uploads(nil))
		go func() {
			for range events {
			}
		}()
		for i, team := range []string{"a", "b", "c", "d"} {
			fillShare(t, c, uint32(1+100*i), team)
		}
		ping(t, c)
		if r, b, _, _, _ := bud.use(); r != full || b != full {
			t.Fatalf("four full teams: %d reserved, %d held; want the whole link %d", r, b, full)
		}
		_ = c.Close(websocket.StatusNormalClosure, "")
		<-done
		if r, b, _, _, _ := bud.use(); r != 0 || b != 0 {
			t.Fatalf("after the link dropped: %d reserved, %d held", r, b)
		}
		for _, team := range []string{"a", "b", "c", "d"} {
			if n := teamHolds(bud, team); n != 0 {
				t.Fatalf("after the link dropped team %s holds %d", team, n)
			}
		}
	})
}

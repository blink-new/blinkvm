package sbx

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/blink-new/blinkvm/host/internal/redact"
)

// The sandbox's values from `secrets` never come back in clear: not in a command's answer, its streamed output, a
// background process's output or a terminal, as on the relay (issue 1214).

const (
	maskedValue = "hunter2-secret-value"
	// printSplit prints the value in two writes with a pause between, so the guest sends it in two chunks.
	printSplit = `v="$API_TOKEN"; printf '%s' "${v%%-*}-"; sleep 0.2; printf '%s\n' "${v#*-}"`
)

func secretSandbox(t *testing.T) (dpClient, string, *muxRuntime, *Server) {
	t.Helper()
	rt := &muxRuntime{t: t}
	srv, priv, api := dpServerS(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2",
		"env": map[string]string{"API_TOKEN": maskedValue, "PLAIN": "plain-visible-value"}, "secretNames": []string{"API_TOKEN"}})
	if code != 200 && code != 201 {
		t.Fatalf("create: %d %v", code, sb)
	}
	return c, "/v1/sandboxes/" + sb["id"].(string), rt, api
}

func assertMasked(t *testing.T, what, out string) {
	t.Helper()
	for _, part := range []string{maskedValue, "secret-value", "hunter2-secret"} {
		if strings.Contains(out, part) {
			t.Fatalf("%s shows %q in clear: %q", what, part, out)
		}
	}
	if !strings.Contains(out, redact.Marker) {
		t.Fatalf("%s has no %s: %q", what, redact.Marker, out)
	}
}

func TestSecretValuesAreMaskedInCommandOutput(t *testing.T) {
	c, base, _, _ := secretSandbox(t)

	// Buffered: stdout, stderr and the combined output; a plain variable stays as it is; base64 of the value is masked.
	code, res := c.json("POST", base+"/exec", map[string]any{
		"cmd": `echo "token=$API_TOKEN"; echo "$API_TOKEN" >&2; echo "$PLAIN"; printf '%s\n' "$API_TOKEN" | base64`})
	if code != 200 {
		t.Fatalf("exec: %d %v", code, res)
	}
	stdout, stderr, output := res["stdout"].(string), res["stderr"].(string), res["output"].(string)
	if !strings.HasPrefix(stdout, "token="+redact.Marker+"\nplain-visible-value\n"+redact.Marker) || stderr != redact.Marker+"\n" {
		t.Fatalf("exec answer %q %q", stdout, stderr)
	}
	assertMasked(t, "output", output)

	// Streamed: the value split across two chunks is masked whole, and the exit's seq still counts the guest's bytes.
	_, _, b := c.do("POST", base+"/exec?stream=1", strings.NewReader(`{"cmd":`+strconv.Quote(printSplit)+`}`))
	ev := events(t, b)
	streamed := ""
	for _, e := range ev {
		if d, ok := e["data"].(string); ok {
			streamed += d
		}
	}
	assertMasked(t, "streamed output", streamed)
	if last := ev[len(ev)-1]; last["type"] != "exit" || last["seq"] != float64(len(maskedValue)+1) || streamed != redact.Marker+"\n" {
		t.Fatalf("stream: %s", b)
	}

	// stdout and stderr are each masked on their own, as on the relay: a value within stdout is masked however stderr
	// interleaves with it.
	const within = `v="$API_TOKEN"; printf '%s' "${v%%-*}-"; sleep 0.2; printf 'err\n' >&2; sleep 0.2; printf '%s\n' "${v#*-}"`
	_, res = c.json("POST", base+"/exec", map[string]any{"cmd": within})
	if res["stdout"] != redact.Marker+"\n" || res["stderr"] != "err\n" {
		t.Fatalf("a value within stdout around stderr: %v", res)
	}

	// stderr written while stdout holds the possible start of a value comes after it, with a seq past it.
	const behind = `v="$API_TOKEN"; printf '%s' "${v%%2-*}"; sleep 0.2; printf 'err\n' >&2; sleep 0.2; printf '%s\n' "2-${v#*2-}"`
	_, _, b = c.do("POST", base+"/exec?stream=1", strings.NewReader(`{"cmd":`+strconv.Quote(behind)+`}`))
	ev = events(t, b)
	var order []string
	last := -1.0
	for _, e := range ev[1 : len(ev)-1] {
		order = append(order, e["type"].(string)+":"+e["data"].(string))
		if e["seq"].(float64) < last {
			t.Fatalf("seq went back: %s", b)
		}
		last = e["seq"].(float64)
	}
	// Each event's seq is exact: the stdout Marker stands for "hunter" (6 bytes), stderr's line ends at 10, and stdout's
	// newline at the end of the output.
	if strings.Join(order, ",") != "stdout:"+redact.Marker+",stderr:err\n,stdout:\n" || ev[1]["seq"] != float64(6) ||
		ev[2]["seq"] != float64(10) || ev[3]["seq"] != float64(25) {
		t.Fatalf("order behind held bytes: %s", b)
	}

	// A background process's output, read after it ended, from the start and from inside the value.
	_, bg := c.json("POST", base+"/exec", map[string]any{"cmd": printSplit, "background": true})
	p := base + "/processes/" + strconv.Itoa(int(bg["pid"].(float64)))
	waitFor(t, func() bool { _, info := c.json("GET", p, nil); return info["running"] == false })
	_, _, b = c.do("GET", p+"/output?from=0", nil)
	got := ""
	for _, e := range events(t, b) {
		if d, ok := e["data"].(string); ok {
			got += d
		}
	}
	assertMasked(t, "process output", got)
	// From inside the value: the bytes before from are read again as context, so its tail is masked, not shown.
	_, _, b = c.do("GET", p+"/output?from=5", nil)
	ev = events(t, b)
	got = ""
	for _, e := range ev {
		if d, ok := e["data"].(string); ok {
			got += d
		}
	}
	if ev[0]["offset"] != float64(5) || ev[0]["dropped"] != float64(0) || got != redact.Marker+"\n" {
		t.Fatalf("output from inside the value: %s", b)
	}
}

func TestSecretValuesSetLaterAreMaskedAndStayMaskedOnceRemoved(t *testing.T) {
	c, base, _, _ := secretSandbox(t)
	const later = "later-secret-0042"
	if code, r := c.json("PUT", base+"/env", map[string]any{"set": map[string]string{"LATER": later}, "secret": []string{"LATER"}}); code != 200 {
		t.Fatalf("set: %d %v", code, r)
	}
	_, res := c.json("POST", base+"/exec", map[string]any{"cmd": `echo "$LATER"`})
	if res["stdout"] != redact.Marker+"\n" {
		t.Fatalf("a value set later: %v", res)
	}
	// Removed from the environment, the value may still be in a process started with it: it stays masked.
	if code, r := c.json("PUT", base+"/env", map[string]any{"unset": []string{"LATER"}}); code != 200 {
		t.Fatalf("unset: %d %v", code, r)
	}
	_, res = c.json("POST", base+"/exec", map[string]any{"cmd": "echo " + later})
	if res["stdout"] != redact.Marker+"\n" {
		t.Fatalf("a removed value: %v", res)
	}
}

func TestSecretValuesAreMaskedInATerminalWhichReattachesFromTheBytesItGot(t *testing.T) {
	keep := ptyKeepMs.Load()
	ptyKeepMs.Store(int64(5 * time.Second / time.Millisecond))
	t.Cleanup(func() { ptyKeepMs.Store(keep) })
	c, base, _, _ := secretSandbox(t)
	url := strings.Replace(c.url, "http", "ws", 1) + base + "/pty"
	opts := &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	ws, _, err := websocket.Dial(ctx, url+"?cmd=cat", opts)
	if err != nil {
		t.Fatal(err)
	}
	// Typed in two pieces with a pause, then a line after it.
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("hunter2-"))
	time.Sleep(200 * time.Millisecond)
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("secret-value\nafter-marker\n"))
	hello, out := readTerm(t, ctx, ws, "after-marker\n")
	time.Sleep(200 * time.Millisecond) // anything cat still writes after the marker is read below on the re-attach
	assertMasked(t, "terminal", out)
	id := hello["id"].(string)
	_ = ws.CloseNow()

	// The client re-attaches from the bytes it received, fewer than the guest wrote: it gets what follows, nothing again.
	ws2, _, err := websocket.Dial(ctx, url+"?session="+id+"&from="+strconv.Itoa(len(out)), opts)
	if err != nil {
		t.Fatal(err)
	}
	_ = ws2.Write(ctx, websocket.MessageBinary, []byte("two\n"))
	hello2, out2 := readTerm(t, ctx, ws2, "two\n")
	if hello2["offset"] != float64(len(out)) || strings.Contains(out2, "after-marker") || strings.Contains(out2, "secret") ||
		strings.Contains(out2, redact.Marker) {
		t.Fatalf("re-attach %v %q after %q", hello2, out2, out)
	}
	_ = ws2.CloseNow()

	// A shell that prints the value and exits: what was held back is sent before the exit.
	ws3, _, err := websocket.Dial(ctx, url+"?cmd="+neturl.QueryEscape(printSplit), opts)
	if err != nil {
		t.Fatal(err)
	}
	got := ""
	for {
		typ, b, err := ws3.Read(ctx)
		if err != nil {
			break
		}
		if typ == websocket.MessageBinary {
			got += string(b)
		}
	}
	assertMasked(t, "terminal before its exit", got)
}

func TestTermOffsetsMapTheClientsBytesToTheGuests(t *testing.T) {
	var o termOffsets
	o.start(0, 0)
	o.sent(10, 10) // plain output
	o.sent(20, 30) // a 20-byte value sent as a 10-byte marker
	o.sent(25, 35) // plain again
	o.sent(28, 39) // 1 byte held back
	for masked, raw := range map[int64]int64{0: 0, 5: 5, 10: 10, 20: 30, 22: 32, 25: 35, 28: 39, 30: 41} {
		if got, ok := o.raw(masked); !ok || got != raw {
			t.Fatalf("raw(%d) = %d %v, want %d", masked, got, ok, raw)
		}
	}
	// A re-attach from 25 that the guest answers from 37 (2 bytes dropped): later offsets follow from there.
	o.start(27, 37)
	o.sent(30, 40)
	if a, _ := o.raw(26); a != 36 {
		t.Fatalf("before the re-attach: %d", a)
	}
	if a, _ := o.raw(30); a != 40 {
		t.Fatalf("after the re-attach: %d", a)
	}
	// With nothing masked the map is the identity, past the end too, as before masking.
	var id termOffsets
	id.start(0, 0)
	id.sent(100, 100)
	if a, ok := id.raw(150); !ok || a != 150 {
		t.Fatalf("identity past the end: %d %v", a, ok)
	}
	// Points older than the map keeps are not known.
	var old termOffsets
	old.start(0, 0)
	for i := int64(1); i <= maxTermMarks+10; i++ {
		old.sent(i*10, i*11)
	}
	if _, ok := old.raw(5); ok {
		t.Fatal("an evicted point was mapped")
	}
}

// The masking history keeps a fork's inherited values and every current one, and drops the oldest past values first
// once it is over its bounds.
func TestMaskingHistoryIsBounded(t *testing.T) {
	s := &sandbox{env: map[string]string{"K": "current-value-0"}, secretKeys: map[string]struct{}{"K": {}}}
	s.noteSecretsLocked([]string{"inherited-value"}, nil)
	for i := 1; i <= maxMaskedPast+5; i++ {
		s.env["K"] = "current-value-" + strconv.Itoa(i)
		s.noteSecretsLocked(nil, nil)
	}
	if len(s.maskedOrder) != maxMaskedPast+1 || s.maskedOrder[len(s.maskedOrder)-1] != s.env["K"] {
		t.Fatalf("history %d values, newest %q", len(s.maskedOrder), s.maskedOrder[len(s.maskedOrder)-1])
	}
	if _, ok := s.masked["inherited-value"]; ok {
		t.Fatal("the oldest past value was kept past the bound")
	}
	r := s.redactor.Load()
	if r.String("x "+s.env["K"]) != "x "+redact.Marker || r.String("current-value-1") != "current-value-1" {
		t.Fatal("the redactor does not follow the history")
	}
}

// A fork keeps masking a value its parent still had, however long its parent's past: it is pinned, never dropped.
func TestAForkKeepsItsParentsCurrentValuesPastTheBound(t *testing.T) {
	parent := &sandbox{env: map[string]string{"KEEP": "unchanged-value", "ROT": "rotated-0"},
		secretKeys: map[string]struct{}{"KEEP": {}, "ROT": {}}}
	parent.noteSecretsLocked(nil, nil)
	for i := 1; i <= maxMaskedPast+3; i++ {
		parent.env["ROT"] = "rotated-" + strconv.Itoa(i)
		parent.noteSecretsLocked(nil, nil)
	}
	child := &sandbox{env: map[string]string{}}
	child.noteSecretsLocked(parent.maskedLocked(), parent.currentMaskedLocked())
	r := child.redactor.Load()
	if r.String("x unchanged-value") != "x "+redact.Marker || r.String(parent.env["ROT"]) != redact.Marker {
		t.Fatal("the fork dropped a value its parent still had")
	}
}

// A chain of forks keeps the newest generations' values pinned, within one environment's bounds.
func TestForkPinsStayBoundedAlongAChain(t *testing.T) {
	parent := &sandbox{env: map[string]string{"S": "generation-value-0"}, secretKeys: map[string]struct{}{"S": {}}}
	parent.noteSecretsLocked(nil, nil)
	for g := 1; g <= maxSandboxEnvVars+50; g++ {
		child := &sandbox{env: map[string]string{"S": "generation-value-" + strconv.Itoa(g)}, secretKeys: map[string]struct{}{"S": {}}}
		child.noteSecretsLocked(parent.maskedLocked(), parent.currentMaskedLocked())
		parent = child
	}
	if len(parent.pinned) > maxSandboxEnvVars || len(parent.maskedOrder) > maxSandboxEnvVars+maxMaskedPast+1 {
		t.Fatalf("pins %d, history %d", len(parent.pinned), len(parent.maskedOrder))
	}
	r := parent.redactor.Load()
	last := "generation-value-" + strconv.Itoa(maxSandboxEnvVars+49)
	if r.String(last) != redact.Marker {
		t.Fatal("the parent's value was not pinned")
	}
}

func TestAForkMasksItsParentsValues(t *testing.T) {
	rt := newForkTestRuntime(t)
	m := New(rt, Options{Max: 8, Idle: -1}, "h1")
	ctx := context.Background()
	parent, _, err := m.CreateWithOptions(ctx, me, "t2", false, CreateOptions{Env: map[string]string{"K": maskedValue}, SecretNames: []string{"K"}})
	if err != nil {
		t.Fatal(err)
	}
	child, err := m.Fork(ctx, me, parent.ID, ForkOptions{WithSecrets: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := m.Redactor(child.ID)().String("out " + maskedValue); got != "out "+redact.Marker {
		t.Fatalf("child output %q", got)
	}
}

func TestWatchLinesKeepTheirJSONWithValuesMasked(t *testing.T) {
	r := redact.New([]string{maskedValue})
	l := &lineMask{src: func() *redact.Redactor { return r }}
	in := `{"type":"create","path":"/work/` + maskedValue + `.txt"}` + "\n" + `{"type":"write","path":"/wo`
	out := string(l.push([]byte(in)))
	out += string(l.push([]byte(`rk/plain.txt"}` + "\n")))
	want := `{"path":"/work/` + redact.Marker + `.txt","type":"create"}` + "\n" + `{"type":"write","path":"/work/plain.txt"}` + "\n"
	if out != want {
		t.Fatalf("got %q, want %q", out, want)
	}
	// The type is protocol, never masked; a value's escaped form in a path is masked once decoded.
	r2 := redact.New([]string{"remove", "alpha\nomega"})
	l2 := &lineMask{src: func() *redact.Redactor { return r2 }}
	got := string(l2.push([]byte(`{"type":"remove","path":"/x/remove/alpha\\nomega"}` + "\n")))
	if got != `{"path":"/x/`+redact.Marker+"/"+redact.Marker+`","type":"remove"}`+"\n" {
		t.Fatalf("protocol field or escaped value: %q", got)
	}
}

// A read past the end of a process's output goes on from where its output is, as before masking, with values to mask
// or not.
func TestAReadPastTheEndGetsNewOutput(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	plain := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := plain.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	secret, secretBase, _, _ := secretSandbox(t)
	for _, tc := range []struct {
		c    dpClient
		base string
	}{{plain, "/v1/sandboxes/" + sb["id"].(string)}, {secret, secretBase}} {
		_, bg := tc.c.json("POST", tc.base+"/exec", map[string]any{"cmd": "printf 0123456789; sleep 0.5; printf abc", "background": true})
		p := tc.base + "/processes/" + strconv.Itoa(int(bg["pid"].(float64)))
		time.Sleep(200 * time.Millisecond)
		_, _, b := tc.c.do("GET", p+"/output?from=100", nil)
		ev := events(t, b)
		got := ""
		for _, e := range ev {
			if d, ok := e["data"].(string); ok {
				got += d
			}
		}
		if got != "abc" || ev[0]["offset"] != float64(10) {
			t.Fatalf("read past the end (%s): %s", tc.base, b)
		}
	}
}

// A read past the end goes on from where the output ends with the context before that end, however far back a value's
// start is: stdout holds the start of a value, more than a rewind's worth of stderr follows, then stdout ends it.
func TestAReadPastTheEndMasksAValueBegunBeforeIt(t *testing.T) {
	c, base, _, _ := secretSandbox(t)
	cmd := `v="$API_TOKEN"; printf '%s' "${v%%-*}-"; head -c 5000 /dev/zero | tr '\0' x >&2; sleep 0.8; printf '%s\n' "${v#*-}"`
	_, bg := c.json("POST", base+"/exec", map[string]any{"cmd": cmd, "background": true})
	p := base + "/processes/" + strconv.Itoa(int(bg["pid"].(float64)))
	time.Sleep(300 * time.Millisecond)
	_, _, b := c.do("GET", p+"/output?from=100000", nil)
	got := ""
	for _, e := range events(t, b) {
		if d, ok := e["data"].(string); ok {
			got += d
		}
	}
	assertMasked(t, "a read past the end", got)
	if got != redact.Marker+"\n" {
		t.Fatalf("read past the end: %q", got)
	}
}

// A negative from reads from the start, with the context of the whole output: never an offset that overflows past
// the start of a value.
func TestANegativeFromReadsFromTheStart(t *testing.T) {
	c, base, _, _ := secretSandbox(t)
	cmd := `v="$API_TOKEN"; printf '%s' "${v%%-*}-"; sleep 0.8; printf '%s\n' "${v#*-}"`
	_, bg := c.json("POST", base+"/exec", map[string]any{"cmd": cmd, "background": true})
	p := base + "/processes/" + strconv.Itoa(int(bg["pid"].(float64)))
	time.Sleep(300 * time.Millisecond)
	_, _, b := c.do("GET", p+"/output?from=-9223372036854775808", nil)
	got := ""
	for _, e := range events(t, b) {
		if d, ok := e["data"].(string); ok {
			got += d
		}
	}
	assertMasked(t, "a read from a negative offset", got)
}

// Past the collection cap an output is no longer collected: a later, smaller piece never joins the kept bytes into a
// value.
func TestTheCollectionCapNeverJoinsAValue(t *testing.T) {
	keep := maxCollected
	maxCollected = 20
	t.Cleanup(func() { maxCollected = keep })
	rt := &muxRuntime{t: t}
	srv, priv, _ := dpServerS(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2",
		"env": map[string]string{"T": "abcdef"}, "secretNames": []string{"T"}})
	base := "/v1/sandboxes/" + sb["id"].(string)
	_, res := c.json("POST", base+"/exec", map[string]any{"cmd": "printf 0123456789012abc; sleep 0.2; printf ZZZZZ; sleep 0.2; printf def"})
	if strings.Contains(fmt.Sprint(res["stdout"]), "abcdef") || res["truncated"] != true {
		t.Fatalf("past the cap: %v", res)
	}
}

// A terminal client that re-attaches claiming more than it was sent resumes from what it was sent, with the context
// before it: a value the shell began before the cut is masked whole.
func TestATerminalReattachPastWhatItWasSentMasksAValue(t *testing.T) {
	keep := ptyKeepMs.Load()
	ptyKeepMs.Store(int64(5 * time.Second / time.Millisecond))
	t.Cleanup(func() { ptyKeepMs.Store(keep) })
	c, base, _, _ := secretSandbox(t)
	url := strings.Replace(c.url, "http", "ws", 1) + base + "/pty"
	opts := &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := `v="$API_TOKEN"; printf '%s' "${v%%-*}-"; sleep 1.5; printf '%s\n' "${v#*-}"; sleep 3`
	ws, _, err := websocket.Dial(ctx, url+"?cmd="+neturl.QueryEscape(cmd), opts)
	if err != nil {
		t.Fatal(err)
	}
	_, hello, err := ws.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	_ = json.Unmarshal(hello, &h)
	id, _ := h["id"].(string)
	time.Sleep(300 * time.Millisecond)
	_ = ws.CloseNow()
	ws2, _, err := websocket.Dial(ctx, url+"?session="+id+"&from=100000", opts)
	if err != nil {
		t.Fatal(err)
	}
	_, out := readTerm(t, ctx, ws2, "\n")
	assertMasked(t, "a terminal re-attached past what it was sent", out)
	_ = ws2.CloseNow()
}

// A read that starts after output the guest no longer has masks the first bytes that could end a value begun in what
// was dropped: the rest of a value cut by the drop never shows.
func TestAReadAfterDroppedOutputMasksAValueCutByTheDrop(t *testing.T) {
	c, base, rt, _ := secretSandbox(t)
	_, bg := c.json("POST", base+"/exec", map[string]any{"cmd": `printf 'start %s end\n' "$API_TOKEN"`, "background": true})
	p := base + "/processes/" + strconv.Itoa(int(bg["pid"].(float64)))
	// The first reader reads it to the exit: the guest keeps a record for other readers.
	if _, _, b := c.do("GET", p+"/output?from=0", nil); !strings.Contains(string(b), `"exit"`) {
		t.Fatalf("first read: %s", b)
	}
	// The record gives up its output up to the middle of the value: "start hunter2-" is gone.
	rt.guest().DropRecordOutputBefore(int64(len("start hunter2-")))
	_, _, b := c.do("GET", p+"/output?from=0&follow=0", nil)
	ev := events(t, b)
	got := ""
	for _, e := range ev {
		if d, ok := e["data"].(string); ok {
			got += d
		}
	}
	if ev[0]["dropped"] != float64(len("start hunter2-")) || got != redact.Marker+" end\n" {
		t.Fatalf("a read after dropped output: %s", b)
	}
}

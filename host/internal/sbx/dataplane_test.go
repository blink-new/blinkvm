package sbx

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/blink-new/blinkvm/host/internal/guestmux"
	"github.com/blink-new/blinkvm/host/internal/guestmux/fakeguest"
)

// muxClone is a clone whose template runs the data-plane agent: a fake guest serving a temporary directory.
type muxClone struct {
	fakeClone
	root  string
	once  sync.Once
	mc    *guestmux.Client
	err   error
	guest *fakeguest.Guest
	// pipe is the guest's end of the connection.
	pipe net.Conn
	// clockBehind is how far the guest's wall clock starts behind the host's: a snapshot's clock (clock_test.go).
	clockBehind time.Duration
}

var errFakeVMEnded = errors.New("the fake VM's test ended")

func (c *muxClone) Mux(context.Context) (*guestmux.Client, error) {
	c.once.Do(func() {
		a, b := net.Pipe()
		c.pipe = b
		c.guest = fakeguest.Serve(b, c.root)
		c.guest.SetClockBehind(c.clockBehind)
		c.mc, c.err = guestmux.New(a)
	})
	return c.mc, c.err
}

// closeMux ends the fake guest's connection when the clone's test ends, as the runtime closes its mux when a VM ends
// (vmClone.takeInstance). Without it every clone's client, with its 1 MiB read buffer, and its fake guest stay blocked
// on the pipe until the test binary exits: the nightly 10,000-history run grew by about 1 MB a history until the
// runner killed it. A Mux after it fails, as on a VM that is gone.
func (c *muxClone) closeMux() {
	c.once.Do(func() { c.err = errFakeVMEnded })
	if c.mc != nil {
		_ = c.mc.Close()
	}
	if c.pipe != nil {
		_ = c.pipe.Close()
	}
}

type muxRuntime struct {
	fakeRuntime
	t      *testing.T
	mu     sync.Mutex
	clones []*muxClone
	// clockBehind starts each clone's guest clock that far behind (clock_test.go).
	clockBehind time.Duration
}

// guest is the fake guest of the runtime's only clone, once the host has dialled it.
func (r *muxRuntime) guest() *fakeguest.Guest {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.clones) != 1 {
		r.t.Fatalf("%d clones, want 1", len(r.clones))
	}
	return r.clones[0].guest
}

func (r *muxRuntime) Restore(context.Context, string, string) (Clone, error) {
	c := &muxClone{fakeClone: fakeClone{rt: &r.fakeRuntime}, root: r.t.TempDir(), clockBehind: r.clockBehind}
	r.t.Cleanup(c.closeMux)
	r.mu.Lock()
	r.clones = append(r.clones, c)
	r.mu.Unlock()
	return c, nil
}

type dpClient struct {
	t   *testing.T
	url string
	tok string
}

func (c dpClient) do(method, path string, body io.Reader, hdr ...string) (int, http.Header, []byte) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.url+path, body)
	req.Header.Set("Authorization", "Bearer "+c.tok)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, b
}

func (c dpClient) json(method, path string, body any) (int, map[string]any) {
	c.t.Helper()
	var r io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	}
	code, _, b := c.do(method, path, r)
	out := map[string]any{}
	_ = json.Unmarshal(b, &out)
	return code, out
}

func dpServer(t *testing.T, rt Runtime) (*httptest.Server, ed25519.PrivateKey) {
	srv, priv, _ := dpServerS(t, rt)
	return srv, priv
}

// dpServerS is dpServer that also returns the API server, for tests that look inside it.
func dpServerS(t *testing.T, rt Runtime) (*httptest.Server, ed25519.PrivateKey, *Server) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	m := New(rt, Options{Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	api := &Server{M: m, Tokens: v}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	return srv, priv, api
}

func TestFilesAndExecGoOverTheMuxInTheRelaysShapes(t *testing.T) {
	srv, priv := dpServer(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, sb)
	}
	base := "/v1/sandboxes/" + sb["id"].(string)

	// A small file, then one larger than any window, both read back whole and by range.
	code, _, b := c.do("PUT", base+"/files?path=/work/a.txt", strings.NewReader("hello"))
	if code != 200 || !strings.Contains(string(b), `"size":5`) {
		t.Fatalf("small write: %d %s", code, b)
	}
	big := bytes.Repeat([]byte("0123456789"), 300_000)
	code, _, b = c.do("PUT", base+"/files?path=work/big.bin", bytes.NewReader(big))
	if code != 200 || !strings.Contains(string(b), `"size":3000000`) {
		t.Fatalf("big write: %d %s", code, b)
	}
	code, _, b = c.do("GET", base+"/files?path=/work/big.bin", nil)
	if code != 200 || !bytes.Equal(b, big) {
		t.Fatalf("big read: %d, %d bytes", code, len(b))
	}
	code, h, b := c.do("GET", base+"/files?path=/work/big.bin", nil, "Range", "bytes=10-19")
	if code != 206 || string(b) != "0123456789" || h.Get("Content-Range") != "bytes 10-19/3000000" {
		t.Fatalf("range read: %d %q %q", code, b, h.Get("Content-Range"))
	}
	code, h, _ = c.do("HEAD", base+"/files?path=/work/a.txt", nil)
	if code != 200 || h.Get("Content-Length") != "5" || h.Get("X-File-Mode") == "" {
		t.Fatalf("head: %d %v", code, h)
	}

	code, ls := c.json("GET", base+"/files/list?path=/work", nil)
	if code != 200 || len(ls["entries"].([]any)) != 2 || ls["truncated"] != false {
		t.Fatalf("list: %d %v", code, ls)
	}
	code, st := c.json("GET", base+"/files/stat?path=/work/a.txt", nil)
	if code != 200 || st["type"] != "file" || st["size"] != float64(5) {
		t.Fatalf("stat: %d %v", code, st)
	}
	if code, out := c.json("POST", base+"/files/mkdir", map[string]any{"path": "/work/d/e"}); code != 200 {
		t.Fatalf("mkdir: %d %v", code, out)
	}
	if code, out := c.json("POST", base+"/files/move", map[string]any{"from": "/work/a.txt", "to": "/work/new/b.txt"}); code != 200 || out["path"] != "/work/new/b.txt" {
		t.Fatalf("move: %d %v", code, out)
	}
	if code, _, _ := c.do("DELETE", base+"/files?path=/work/new/b.txt", nil); code != 204 {
		t.Fatalf("delete: %d", code)
	}
	code, missing := c.json("GET", base+"/files?path=/work/new/b.txt", nil)
	if code != 404 || missing["error"].(map[string]any)["code"] != "not_found" {
		t.Fatalf("a removed file: %d %v", code, missing)
	}
	if code, _, _ := c.do("DELETE", base+"/files?path=/", nil); code != 400 {
		t.Fatalf("removing / answered %d", code)
	}

	// Exec with an argument list, stdin, env and cwd: stdout and stderr apart, and the host's earlier fields too.
	code, ex := c.json("POST", base+"/exec", map[string]any{
		"cmd": []string{"sh", "-c", `cat; printf "$GREETING" >&2; pwd; exit 3`}, "stdin": "in:", "env": map[string]string{"GREETING": "hi"}, "cwd": "/work",
	})
	if code != 200 || ex["exitCode"] != float64(3) || !strings.HasPrefix(ex["stdout"].(string), "in:") ||
		!strings.HasSuffix(strings.TrimSpace(ex["stdout"].(string)), "/work") || ex["stderr"] != "hi" || ex["code"] != float64(3) {
		t.Fatalf("exec: %d %v", code, ex)
	}

	// Another session of the same team cannot reach the sandbox.
	other := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s2", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	if code, _ := other.json("GET", base+"/files/stat?path=/work", nil); code != 404 {
		t.Fatalf("another session's stat: %d", code)
	}
}

func TestARunnerTemplateServesExecOnly(t *testing.T) {
	srv, priv := dpServer(t, &fakeRuntime{})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)
	code, out := c.json("GET", base+"/files/stat?path=/", nil)
	if code != 501 || out["error"].(map[string]any)["code"] != "not_on_host" {
		t.Fatalf("files on a runner template: %d %v", code, out)
	}
	if code, out := c.json("POST", base+"/exec", map[string]any{"cmd": "echo hi"}); code != 200 || out["output"] != "ran echo hi" {
		t.Fatalf("exec on a runner template: %d %v", code, out)
	}
	if code, _ := c.json("POST", base+"/exec", map[string]any{"cmd": "echo hi", "cwd": "/tmp"}); code != 501 {
		t.Fatalf("cwd on a runner template answered %d", code)
	}
}

// events reads an NDJSON body.
func events(t *testing.T, b []byte) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		m := map[string]any{}
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not NDJSON: %q", l)
		}
		out = append(out, m)
	}
	return out
}

func TestStreamedAndBackgroundCommandsAndProcesses(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)

	// Streamed: start, output with byte offsets in seq, exit.
	code, h, b := c.do("POST", base+"/exec?stream=1", strings.NewReader(`{"cmd":"printf ab; sleep 0.05; printf cde >&2; exit 2"}`))
	ev := events(t, b)
	if code != 200 || h.Get("Content-Type") != "application/x-ndjson" || ev[0]["type"] != "start" || ev[len(ev)-1]["type"] != "exit" ||
		ev[len(ev)-1]["exitCode"] != float64(2) || ev[len(ev)-1]["seq"] != float64(5) {
		t.Fatalf("stream: %d %s", code, b)
	}
	var out, errOut string
	for _, e := range ev {
		switch e["type"] {
		case "stdout":
			out += e["data"].(string)
		case "stderr":
			errOut += e["data"].(string)
		}
	}
	if out != "ab" || errOut != "cde" {
		t.Fatalf("stream output %q %q", out, errOut)
	}

	// Background: input later, output replayed from an offset, the process listed.
	code, bg := c.json("POST", base+"/exec", map[string]any{"cmd": "cat; echo done", "background": true})
	pid := bg["pid"].(float64)
	if code != 200 || pid <= 0 {
		t.Fatalf("background: %d %v", code, bg)
	}
	p := base + "/processes/" + strconv.Itoa(int(pid))
	if code, info := c.json("GET", p, nil); code != 200 || info["running"] != true || info["managed"] != true {
		t.Fatalf("process while running: %d %v", code, info)
	}
	if code, _, _ := c.do("POST", p+"/stdin?close=1", strings.NewReader("hi\n")); code != 204 {
		t.Fatalf("stdin: %d", code)
	}
	_, _, b = c.do("GET", p+"/output?from=0", nil)
	ev = events(t, b)
	all := ""
	for _, e := range ev {
		if d, ok := e["data"].(string); ok {
			all += d
		}
	}
	if all != "hi\ndone\n" || ev[len(ev)-1]["type"] != "exit" || ev[len(ev)-1]["exitCode"] != float64(0) {
		t.Fatalf("output: %s", b)
	}
	// The guest keeps the session readable for its linger window after that first full read: a second reader from
	// byte 3 gets the rest of the output and the exit.
	_, _, b = c.do("GET", p+"/output?from=3&follow=0", nil)
	if ev = events(t, b); len(ev) != 3 || ev[0]["offset"] != float64(3) || ev[0]["dropped"] != float64(0) ||
		ev[1]["data"] != "done\n" || ev[2]["type"] != "exit" || ev[2]["exitCode"] != float64(0) {
		t.Fatalf("output again within the window: %s", b)
	}
	// Once the window ends the guest forgets it; the host still answers with the exit, and says how much of the output
	// (8 bytes in all) a reader from byte 3 can no longer get.
	rt.guest().EndLingerWindows()
	_, _, b = c.do("GET", p+"/output?from=3&follow=0", nil)
	if ev = events(t, b); ev[0]["offset"] != float64(8) || ev[0]["dropped"] != float64(5) || ev[1]["type"] != "exit" ||
		ev[1]["exitCode"] != float64(0) {
		t.Fatalf("output after the exit was read: %s", b)
	}
	if code, info := c.json("GET", p, nil); code != 200 || info["running"] != false || info["exitCode"] != float64(0) {
		t.Fatalf("process after exit: %d %v", code, info)
	}

	// Kill a long background command; it is listed as the API's own until then.
	_, bg = c.json("POST", base+"/exec", map[string]any{"cmd": "sleep 30", "background": true})
	p2 := base + "/processes/" + strconv.Itoa(int(bg["pid"].(float64)))
	_, list := c.json("GET", base+"/processes", nil)
	managed := 0
	for _, x := range list["processes"].([]any) {
		if x.(map[string]any)["managed"] == true {
			managed++
		}
	}
	if managed < 1 || len(list["processes"].([]any)) < 2 {
		t.Fatalf("processes: %v", list)
	}
	if code, _, _ := c.do("DELETE", p2, nil); code != 204 {
		t.Fatalf("kill: %d", code)
	}
	waitFor(t, func() bool { _, info := c.json("GET", p2, nil); return info["running"] == false })
	if code, _ := c.json("GET", base+"/processes/999999", nil); code != 404 {
		t.Fatalf("unknown pid: %d", code)
	}

	// A foreground command whose client goes away is killed and its session released.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+base+"/exec", strings.NewReader(`{"cmd":"sleep 30"}`))
	req.Header.Set("Authorization", "Bearer "+c.tok)
	_, _ = http.DefaultClient.Do(req)
	g := rt.clones[0].guest
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-g.Released:
			// Several commands above were released too; any release after the cancel will do once sleep is gone.
			_, lst := c.json("GET", base+"/processes", nil)
			alive := false
			for _, x := range lst["processes"].([]any) {
				if strings.Contains(fmt.Sprint(x.(map[string]any)["cmd"]), "sleep 30") && x.(map[string]any)["running"] == true {
					alive = true
				}
			}
			if !alive {
				return
			}
		case <-deadline:
			t.Fatal("the abandoned command was not released")
		}
	}
}

func TestPortsProxyHTTPAndWebSocketsIntoTheGuest(t *testing.T) {
	// The "guest" server: plain HTTP and a WebSocket echo, on a port of the test machine the fake guest dials.
	app := http.NewServeMux()
	app.HandleFunc("/hello", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "hello %s via %s", r.URL.Query().Get("n"), r.Header.Get("X-Forwarded-Proto"))
	})
	// What the app inside the sandbox sees of the caller's credentials: nothing.
	app.HandleFunc("/creds", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "auth=%q token=%q q=%s", r.Header.Get("Authorization"), r.URL.Query().Get("access_token"), r.URL.RawQuery)
	})
	app.HandleFunc("/host", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "%s|%s|%s", r.Host, r.Header.Get("X-Forwarded-Host"), r.Header.Get(appHostMaskHeader))
	})
	app.HandleFunc("/objects/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.RequestURI))
	})
	app.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		c.SetReadLimit(1 << 20)
		for {
			typ, b, err := c.Read(r.Context())
			if err != nil {
				return
			}
			_ = c.Write(r.Context(), typ, append([]byte("echo:"), b...))
		}
	})
	appSrv := httptest.NewServer(app)
	defer appSrv.Close()
	port := appSrv.Listener.Addr().(*net.TCPAddr).Port

	srv, priv, api := dpServerS(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string) + "/ports/"

	code, _, b := c.do("GET", base+strconv.Itoa(port)+"/hello?n=7", nil)
	if code != 200 || string(b) != "hello 7 via http" {
		t.Fatalf("http through the port: %d %q", code, b)
	}
	// The app gets its path as the client wrote it: an escaped slash stays escaped.
	code, _, b = c.do("GET", base+strconv.Itoa(port)+"/objects/a%2Fb?q=1", nil)
	if code != 200 || string(b) != "/objects/a%2Fb?q=1" {
		t.Fatalf("escaped path through the port: %d %q", code, b)
	}
	code, _, b = c.do("GET", base+strconv.Itoa(port)+"/creds?x=1&access_token="+c.tok, nil)
	if code != 200 || string(b) != `auth="" token="" q=x=1` {
		t.Fatalf("the caller's token reached the app: %d %s", code, b)
	}
	// A direct caller cannot mark its query as the app's: its token still never reaches the app.
	req, _ := http.NewRequest("GET", srv.URL+base+strconv.Itoa(port)+"/creds?x=1&access_token="+c.tok, nil)
	req.Header.Set("Authorization", "Bearer "+c.tok)
	req.Header.Set(appQueryHeader, "1")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(res.Body)
	_ = res.Body.Close()
	if string(b) != `auth="" token="" q=x=1` {
		t.Fatalf("a direct caller's mark kept its token: %s", b)
	}
	// Over the host link, a query the controller marks as the app's own goes on as it is, its access_token included.
	lr := httptest.NewRequest("GET", base+strconv.Itoa(port)+"/creds?access_token=app-tok&name=two%20words&b=1", nil)
	lr.RemoteAddr = "hostlink"
	lr.Header.Set("Authorization", "Bearer "+c.tok)
	lr.Header.Set(appQueryHeader, "1")
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, lr)
	if got := rec.Body.String(); got != `auth="" token="app-tok" q=access_token=app-tok&name=two%20words&b=1` {
		t.Fatalf("the app's own query through the link: %d %s", rec.Code, got)
	}
	// E2B's maskRequestHost over the host link, named in the controller's signed token for the call: the app's Host is
	// the mask, X-Forwarded-Host the public host. A malformed mask, one on a token the controller did not carry, and
	// a header of that name (which a controller from before passed on from its clients) are ignored, and no header of
	// that name reaches the app.
	const public = "3000-sbxabc.vm.example.com"
	masked := "localhost:" + strconv.Itoa(port)
	tokenWith := func(mask string, isCarried bool) string {
		return signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300,
			Carried: isCarried, Mask: mask})
	}
	for _, tc := range []struct {
		name, tok, header, want string
	}{
		{"signed", tokenWith(masked, true), "", masked + "|" + public + "|"},
		{"malformed", tokenWith("bad host", true), "", public + "|" + public + "|"},
		{"not carried", tokenWith(masked, false), "", public + "|" + public + "|"},
		{"header only", tokenWith("", true), masked, public + "|" + public + "|"},
		{"header beside a signed one", tokenWith(masked, true), "evil.example", masked + "|" + public + "|"},
	} {
		mr := httptest.NewRequest("GET", base+strconv.Itoa(port)+"/host", nil)
		mr.RemoteAddr = "hostlink"
		mr.Host = public
		mr.Header.Set("Authorization", "Bearer "+tc.tok)
		if tc.header != "" {
			mr.Header.Set(appHostMaskHeader, tc.header)
		}
		mrec := httptest.NewRecorder()
		api.Handler().ServeHTTP(mrec, mr)
		if got := mrec.Body.String(); got != tc.want {
			t.Fatalf("masked host, %s: %d %q", tc.name, mrec.Code, got)
		}
	}
	// Nothing listening: a 502 in the relay's shape.
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadPort := dead.Addr().(*net.TCPAddr).Port
	_ = dead.Close()
	if code, out := c.json("GET", base+strconv.Itoa(deadPort)+"/", nil); code != 502 || out["error"].(map[string]any)["code"] != "port_unreachable" {
		t.Fatalf("a closed port: %d %v", code, out)
	}
	// A WebSocket upgrades through the stream and echoes both ways.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.Replace(srv.URL, "http", "ws", 1)+base+strconv.Itoa(port)+"/ws",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	for _, m := range []string{"one", strings.Repeat("x", 300_000)} {
		if err := ws.Write(ctx, websocket.MessageText, []byte(m)); err != nil {
			t.Fatal(err)
		}
		ws.SetReadLimit(1 << 20)
		_, got, err := ws.Read(ctx)
		if err != nil || string(got) != "echo:"+m {
			t.Fatalf("websocket echo: %d bytes, %v", len(got), err)
		}
	}
}

func TestATerminalIsAWebSocketOnAPtyExec(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	url := strings.Replace(srv.URL, "http", "ws", 1) + "/v1/sandboxes/" + sb["id"].(string) + "/pty"
	opts := &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + c.tok}}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	keep := ptyKeepMs.Load()
	ptyKeepMs.Store(200)
	t.Cleanup(func() { ptyKeepMs.Store(keep) })

	// An interactive program: bytes in, bytes out, a resize reaches the guest; leaving ends it once nobody comes back
	// for it (ptyKeep).
	ws, _, err := websocket.Dial(ctx, url+"?cmd=cat&cols=80&rows=24", opts)
	if err != nil {
		t.Fatal(err)
	}
	_ = ws.Write(ctx, websocket.MessageBinary, []byte("hello\n"))
	_ = ws.Write(ctx, websocket.MessageText, []byte(`{"type":"input","data":"typed\n"}`))
	got := ""
	for !strings.Contains(got, "typed") {
		typ, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("read: %v (got %q)", err, got)
		}
		if typ == websocket.MessageBinary {
			got += string(b)
		}
	}
	if !strings.HasPrefix(got, "hello\n") {
		t.Fatalf("terminal output %q", got)
	}
	_ = ws.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","cols":100,"rows":40}`))
	g := rt.clones[0].guest
	waitFor(t, func() bool { return len(g.Resizes()) == 1 })
	if r := g.Resizes()[0]; !strings.Contains(r, `"cols":100`) || !strings.Contains(r, `"rows":40`) {
		t.Fatalf("resize %s", r)
	}
	_ = ws.CloseNow()
	select {
	case <-g.Released:
	case <-ctx.Done():
		t.Fatal("the terminal's session was not released when the client left")
	}

	// A program that ends: its output, then the exit message. The token may come in the query, as browsers send it.
	ws2, _, err := websocket.Dial(ctx, url+"?cmd="+neturl.QueryEscape("echo hi; exit 3")+"&access_token="+c.tok, nil)
	if err != nil {
		t.Fatal(err)
	}
	var msgs []string
	for {
		_, b, err := ws2.Read(ctx)
		if err != nil {
			break
		}
		if strings.HasPrefix(string(b), `{"dropped"`) || string(b) == `{"type":"heartbeat"}` {
			continue
		}
		msgs = append(msgs, string(b))
	}
	if len(msgs) < 2 || msgs[0] != "hi\n" || msgs[len(msgs)-1] != `{"exitCode":3,"type":"exit"}` {
		t.Fatalf("terminal messages %q", msgs)
	}
}

func TestArchivesRoundTripAndWatchStartsWithReady(t *testing.T) {
	srv, priv := dpServer(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)
	for _, f := range []string{"/src/a.txt", "/src/sub/b.txt"} {
		if code, _, b := c.do("PUT", base+"/files?path="+f, strings.NewReader("content of "+f)); code != 200 {
			t.Fatalf("write %s: %d %s", f, code, b)
		}
	}
	code, h, tgz := c.do("GET", base+"/files/archive?path=/src", nil)
	if code != 200 || h.Get("Content-Type") != "application/gzip" || len(tgz) < 20 {
		t.Fatalf("download: %d %v %d bytes", code, h, len(tgz))
	}
	if code, _, b := c.do("PUT", base+"/files/archive?path=/bad", strings.NewReader("not a gzipped tar")); code != 400 || !strings.Contains(string(b), "extract_failed") {
		t.Fatalf("a body that is not gzip: %d %s", code, b)
	}
	code, _, b := c.do("PUT", base+"/files/archive?path=/copy", bytes.NewReader(tgz), "Content-Type", "application/gzip")
	if code != 200 {
		t.Fatalf("upload: %d %s", code, b)
	}
	if code, _, b := c.do("GET", base+"/files?path=/copy/sub/b.txt", nil); code != 200 || string(b) != "content of /src/sub/b.txt" {
		t.Fatalf("extracted file: %d %q", code, b)
	}
	if code, out := c.json("GET", base+"/files/archive?path=/nope", nil); code != 404 || out["error"].(map[string]any)["code"] != "not_found" {
		t.Fatalf("archive of a missing directory: %d %v", code, out)
	}
	if code, out := c.json("GET", base+"/files/archive?path=/src/a.txt", nil); code != 400 || out["error"].(map[string]any)["code"] != "not_directory" {
		t.Fatalf("archive of a file: %d %v", code, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+base+"/files/watch?path=/src", nil)
	req.Header.Set("Authorization", "Bearer "+c.tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	buf := make([]byte, 4096)
	got := ""
	for !strings.Contains(got, `"create"`) {
		n, err := res.Body.Read(buf)
		if err != nil {
			t.Fatalf("watch: %v (%q)", err, got)
		}
		got += string(buf[:n])
	}
	if !strings.HasPrefix(got, `{"path":"/src","type":"ready"}`) {
		t.Fatalf("watch lines %q", got)
	}
}

func TestTheProcessTableIsBoundedAndGoesWithItsSandbox(t *testing.T) {
	var pt procTable
	t0 := time.Now()
	for i := 1; i <= maxProcs+5; i++ {
		pt.put("s", i, procMeta{session: strconv.Itoa(i), cmd: strings.Repeat("x", 10_000), startedAt: t0.Add(time.Duration(i) * time.Second)})
		if i <= 3 {
			pt.exit("s", i, 0, "")
		}
	}
	if n := len(pt.m["s"]); n != maxProcs {
		t.Fatalf("%d processes kept, want %d", n, maxProcs)
	}
	// The three exited ones went first, then the oldest running ones.
	for _, gone := range []int{1, 2, 3, 4, 5} {
		if _, ok := pt.get("s", gone); ok {
			t.Errorf("process %d kept", gone)
		}
	}
	if p, _ := pt.get("s", maxProcs+5); len(p.cmd.(string)) > maxCmd+len("…") {
		t.Errorf("a command of %d bytes kept", len(p.cmd.(string)))
	}

	// However a sandbox ends, its processes go with it: a destroy, or the controller's stop.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	m := New(&muxRuntime{t: t}, Options{Max: 4}, "h1")
	m.EnableLeases() // as with a controller, which alone sends stop
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.Run(ctx)
	server := &Server{M: m, Tokens: v}
	srv := httptest.NewServer(server.Handler())
	defer srv.Close()
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	tracked := func(id string) int {
		server.procs.mu.Lock()
		defer server.procs.mu.Unlock()
		return len(server.procs.m[id])
	}
	for _, end := range []string{"destroy", "stop"} {
		_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
		id := sb["id"].(string)
		if code, _ := c.json("POST", "/v1/sandboxes/"+id+"/exec", map[string]any{"cmd": "sleep 30", "background": true}); code != 200 {
			t.Fatal("background exec failed")
		}
		if tracked(id) != 1 {
			t.Fatalf("%s: the process is not tracked", end)
		}
		if end == "destroy" {
			c.do("DELETE", "/v1/sandboxes/"+id, nil)
		} else {
			m.Stop([]string{id}, nil)
		}
		if n := tracked(id); n != 0 {
			t.Fatalf("after %s, %d processes are still tracked", end, n)
		}
	}
}

// A call that runs as a user never takes HOME, USER or LOGNAME from the sandbox's defaults (the guest sets them from
// the user's entry); the call's own env still may, and a call with no user keeps the defaults.
func TestACallAsAUserTakesNoHomeFromTheSandboxsDefaults(t *testing.T) {
	m := New(&muxRuntime{t: t}, Options{Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go m.Run(ctx)
	api := &Server{M: m}
	o := Owner{Team: "acme", Session: "s1"}
	cr, _, err := m.CreateWithOptions(ctx, o, "t2", false, CreateOptions{Env: map[string]string{"HOME": "/root", "USER": "root", "A": "1"}})
	if err != nil {
		t.Fatal(err)
	}
	id := cr.ID
	env, err := api.mergeUserEnv(o, id, nil, "user")
	if err != nil || env["HOME"] != "" || env["USER"] != "" || env["A"] != "1" {
		t.Fatalf("as a user: %v %v", env, err)
	}
	env, _ = api.mergeUserEnv(o, id, map[string]string{"HOME": "/work"}, "user")
	if env["HOME"] != "/work" || env["USER"] != "" {
		t.Fatalf("the call's own HOME: %v", env)
	}
	env, _ = api.mergeUserEnv(o, id, nil, "")
	if env["HOME"] != "/root" || env["USER"] != "root" {
		t.Fatalf("no user keeps the defaults: %v", env)
	}
}

// Issue 772: a client reads an exited process's output to the end; another client of the sandbox (a second worker of
// an adapter) reads it after that. Within the guest's linger window it gets the whole output, the exit and the tag;
// after the window it gets the exit and a start event whose dropped is the whole output, which an adapter reports as
// lost output (410).
func TestASecondReaderGetsAnExitedProcesssOutputWithinTheWindow(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)
	code, bg := c.json("POST", base+"/exec", map[string]any{"cmd": "printf 'one\\n'; sleep 0.05; printf 'two\\n' >&2; exit 4",
		"background": true, "tag": "job-1"})
	if code != 200 {
		t.Fatalf("background: %d %v", code, bg)
	}
	pid := int(bg["pid"].(float64))
	p := base + "/processes/" + strconv.Itoa(pid)
	read := func() (string, []map[string]any) {
		t.Helper()
		_, _, b := c.do("GET", p+"/output?from=0", nil)
		ev := events(t, b)
		out := ""
		for _, e := range ev {
			if d, ok := e["data"].(string); ok {
				out += e["type"].(string) + ":" + d
			}
		}
		return out, ev
	}
	listed := func() map[string]any {
		t.Helper()
		_, list := c.json("GET", base+"/processes", nil)
		for _, x := range list["processes"].([]any) {
			if m := x.(map[string]any); m["pid"] == float64(pid) {
				return m
			}
		}
		t.Fatalf("process %d not listed: %v", pid, list)
		return nil
	}

	want := "stdout:one\nstderr:two\n"
	first, ev := read()
	if first != want || ev[len(ev)-1]["type"] != "exit" || ev[len(ev)-1]["exitCode"] != float64(4) {
		t.Fatalf("first reader: %q %v", first, ev)
	}
	for i := 0; i < 2; i++ {
		again, ev := read()
		if again != want || ev[0]["dropped"] != float64(0) || ev[len(ev)-1]["exitCode"] != float64(4) {
			t.Fatalf("reader %d within the window: %q %v", i+2, again, ev)
		}
		if m := listed(); m["tag"] != "job-1" || m["exitCode"] != float64(4) || m["running"] != false {
			t.Fatalf("listed within the window: %v", m)
		}
	}
	// The record is read-only: a signal answers that the process exited and reaches no process, whose ID the
	// kernel may have given another by now.
	if code, _, b := c.do("DELETE", p, nil); code != 404 || !strings.Contains(string(b), "exited") {
		t.Fatalf("signal to an exited process: %d %s", code, b)
	}

	rt.guest().EndLingerWindows()
	late, ev := read()
	if late != "" || ev[0]["type"] != "start" || ev[0]["dropped"] != float64(len("one\ntwo\n")) ||
		ev[len(ev)-1]["type"] != "exit" || ev[len(ev)-1]["exitCode"] != float64(4) {
		t.Fatalf("reader after the window: %q %v", late, ev)
	}
	if m := listed(); m["exitCode"] != float64(4) || m["running"] != false {
		t.Fatalf("listed after the window: %v", m)
	}
}

// Issue 772: the process list returns a long command line whole, far past the old 4 KiB cut.
func TestALongCommandLineRoundTripsInTheProcessList(t *testing.T) {
	srv, priv := dpServer(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)
	long := "sleep 30 # " + strings.Repeat("é", 20_000) // 40,011 bytes, two-byte characters
	argv := []any{"sleep", "30", strings.Repeat("a", 30_000)}
	for _, cmd := range []any{long, argv} {
		code, bg := c.json("POST", base+"/exec", map[string]any{"cmd": cmd, "background": true})
		if code != 200 {
			t.Fatalf("background: %d %v", code, bg)
		}
		pid := bg["pid"].(float64)
		_, list := c.json("GET", base+"/processes", nil)
		var got any
		for _, x := range list["processes"].([]any) {
			if m := x.(map[string]any); m["pid"] == pid && m["managed"] == true {
				got = m["cmd"]
			}
		}
		if !reflect.DeepEqual(got, cmd) {
			t.Fatalf("listed command: %d bytes, want %d", cmdLen(got), cmdLen(cmd))
		}
		if _, one := c.json("GET", base+"/processes/"+strconv.Itoa(int(pid)), nil); !reflect.DeepEqual(one["cmd"], cmd) {
			t.Fatalf("process command: %d bytes, want %d", cmdLen(one["cmd"]), cmdLen(cmd))
		}
		c.do("DELETE", base+"/processes/"+strconv.Itoa(int(pid)), nil)
	}
}

// A command past maxCmd ends with a marker, cut on a character; once a sandbox's kept commands reach cmdBudget, new
// ones are kept to shortCmdMax, so the host's memory for commands stays bounded.
func TestKeptCommandsAreMarkedWhenCutAndBoundedPerSandbox(t *testing.T) {
	if got := shortCmd(strings.Repeat("é", maxCmd), maxCmd).(string); len(got) != maxCmd+len("…") ||
		!strings.HasSuffix(got, "é…") || !utf8.ValidString(got) {
		t.Fatalf("cut string: %d bytes, suffix %q", len(got), got[len(got)-8:])
	}
	if got := shortCmd([]any{"a", strings.Repeat("b", maxCmd)}, maxCmd); !reflect.DeepEqual(got, []any{"a", "…"}) {
		t.Fatalf("cut list: %v", got)
	}
	var pt procTable
	t0 := time.Now()
	big := strings.Repeat("x", maxCmd)
	n := cmdBudget / maxCmd
	for i := 1; i <= n+1; i++ {
		pt.put("s", i, procMeta{session: strconv.Itoa(i), cmd: big, startedAt: t0.Add(time.Duration(i) * time.Second)})
	}
	if p, _ := pt.get("s", n); p.cmd != big {
		t.Fatalf("command %d under the budget was cut to %d bytes", n, cmdLen(p.cmd))
	}
	if p, _ := pt.get("s", n+1); cmdLen(p.cmd) != shortCmdMax+len("…") {
		t.Fatalf("command past the budget kept %d bytes", cmdLen(p.cmd))
	}
	// Another sandbox has its own budget.
	pt.put("other", 1, procMeta{session: "1", cmd: big, startedAt: t0})
	if p, _ := pt.get("other", 1); p.cmd != big {
		t.Fatalf("another sandbox's command was cut to %d bytes", cmdLen(p.cmd))
	}
}

// Review of PR 888: a guest keeps an exited command's record after the host read it, and its pid may name a newer
// process the host tracks by then. Adopting that record (GET /processes?callId=) keeps it by its call id only, never in
// the newer process's place.
func TestAnAdoptedExitNeverReplacesANewerProcessAtItsPid(t *testing.T) {
	var pt procTable
	t0 := time.Now()
	pt.put("s", 42, procMeta{session: "s-new", cmd: "sleep 30", startedAt: t0})
	got := pt.adopt("s", 42, procMeta{session: callSessionPrefix + "old", cmd: "make", startedAt: t0.Add(-time.Minute),
		callID: "old", exited: true, exitCode: 2, outputBytes: 7, record: true})
	if got.pid != 42 || got.session != callSessionPrefix+"old" || !got.exited || got.exitCode != 2 {
		t.Fatalf("adopted: %+v", got)
	}
	if p, _ := pt.get("s", 42); p.session != "s-new" || p.exited {
		t.Fatalf("the pid now names %+v, want the running s-new", p)
	}
	if p, ok := pt.byCall("s", "old"); !ok || p.session != callSessionPrefix+"old" || p.exitCode != 2 {
		t.Fatalf("by call id: %+v %v", p, ok)
	}
	if m := pt.bySession("s"); m["s-new"] != 42 || len(m) != 1 {
		t.Fatalf("sessions by pid: %v", m)
	}
	// A running process's own pid replaces whatever stale entry the table held there.
	pt.adopt("s", 42, procMeta{session: callSessionPrefix + "live", cmd: "serve", startedAt: t0, callID: "live"})
	if p, _ := pt.get("s", 42); p.session != callSessionPrefix+"live" {
		t.Fatalf("a running adopted process did not take its pid: %+v", p)
	}
}

// Review of PR 916: the table holds an older exit at a pid; the kernel reuses that pid for a new call, which exits
// before the host records its exec reply. Adopting that exit (not a record: the host never read it) takes the pid, so
// /processes/{pid}/output reads the new command, as before records.
func TestAnAdoptedUnreadExitTakesItsPidFromAnOlderExit(t *testing.T) {
	var pt procTable
	t0 := time.Now()
	pt.put("s", 42, procMeta{session: "s-old", cmd: "make", startedAt: t0})
	pt.exitSession("s", 42, "s-old", 0, "", 3)
	got := pt.adopt("s", 42, procMeta{session: callSessionPrefix + "new", cmd: "test", startedAt: t0.Add(time.Minute),
		callID: "new", exited: true, exitCode: 1, outputBytes: 9})
	if got.session != callSessionPrefix+"new" || got.pid != 42 {
		t.Fatalf("adopted: %+v", got)
	}
	if p, _ := pt.get("s", 42); p.session != callSessionPrefix+"new" || p.exitCode != 1 {
		t.Fatalf("the pid still names %+v, want the new command", p)
	}
}

// Review of PR 916 (round 2): a follow=false read of an exited command's record is reset by the guest when the record
// gives up output the read has not received yet (newer records pushed it past the guest's 8 MiB), or ends. The host
// reads on in the same response, so the reader gets a start event saying how much it missed and then the exit: never
// a 200 that ends without them, which the SDKs would take as the whole output.
func TestACutRecordReadReportsWhatItMissedAndTheExit(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)
	for _, code := range []string{"output_dropped", "session_not_found"} {
		_, bg := c.json("POST", base+"/exec", map[string]any{"cmd": "printf 'part one\\n'; sleep 0.1; printf 'part two\\n'; exit 5",
			"background": true})
		p := base + "/processes/" + strconv.Itoa(int(bg["pid"].(float64)))
		// The first reader reads it to the exit: the guest keeps a record for other readers.
		if _, _, b := c.do("GET", p+"/output?from=0", nil); !strings.Contains(string(b), `"exitCode":5`) {
			t.Fatalf("first read: %s", b)
		}
		rt.guest().CutNextRecordRead(code)
		status, _, b := c.do("GET", p+"/output?from=0&follow=0", nil)
		ev := events(t, b)
		var out string
		for _, e := range ev {
			if d, ok := e["data"].(string); ok {
				out += d
			}
		}
		last := ev[len(ev)-1]
		if status != 200 || out != "part one\n" || last["type"] != "exit" || last["exitCode"] != float64(5) ||
			last["seq"] != float64(18) {
			t.Fatalf("%s: %d %s", code, status, b)
		}
		gap := ev[len(ev)-2]
		if gap["type"] != "start" || gap["offset"] != float64(18) || gap["dropped"] != float64(9) {
			t.Fatalf("%s: no start event saying what the read missed before the exit: %s", code, b)
		}
	}
}

func TestReadFileSingleRPCNoFlushOnSmallKnownSize(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv, api := dpServerS(t, rt)
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	c := dpClient{t, srv.URL, tok}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)

	if code, _, b := c.do("PUT", base+"/files?path=/sub/small.txt", strings.NewReader("hello")); code != 200 {
		t.Fatalf("put small file: %d %s", code, b)
	}
	// Non-Range GET uses single fs.read RPC and does not flush, preserving hostlink inline single-frame replies.
	req := httptest.NewRequest("GET", base+"/files?path=/sub/small.txt", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "hello" {
		t.Fatalf("read small file: %d %q", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Content-Length") != "5" || rec.Header().Get("X-File-Mode") == "" || rec.Header().Get("Accept-Ranges") != "bytes" {
		t.Fatalf("headers: %v", rec.Header())
	}
	if rec.Flushed {
		t.Fatalf("non-Range known-size small GET /files should not call Flush()")
	}
	if n := rt.guest().Opened("fs.stat"); n != 0 {
		t.Fatalf("non-Range GET /files opened fs.stat %d times, want 0", n)
	}
	// Reading a directory still returns 400 is_a_directory with the canonical message.
	dreq := httptest.NewRequest("GET", base+"/files?path=/sub", nil)
	dreq.Header.Set("Authorization", "Bearer "+tok)
	drec := httptest.NewRecorder()
	api.Handler().ServeHTTP(drec, dreq)
	if drec.Code != 400 || !strings.Contains(drec.Body.String(), `"is_a_directory"`) || !strings.Contains(drec.Body.String(), "/files/list") {
		t.Fatalf("read dir: %d %s", drec.Code, drec.Body.String())
	}
	// HEAD and Range still work via stat.
	if code, h, _ := c.do("HEAD", base+"/files?path=/sub/small.txt", nil); code != 200 || h.Get("Content-Length") != "5" {
		t.Fatalf("head: %d %v", code, h)
	}
	if n := rt.guest().Opened("fs.stat"); n < 1 {
		t.Fatalf("HEAD /files opened fs.stat %d times, want >= 1", n)
	}
	if code, h, b := c.do("GET", base+"/files?path=/sub/small.txt", nil, "Range", "bytes=1-3"); code != 206 || string(b) != "ell" || h.Get("Content-Range") != "bytes 1-3/5" {
		t.Fatalf("range: %d %q %v", code, b, h)
	}
}

func TestPortProxyInlineNoFlushForKnownLengthButFlushesSSE(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/unary":
			body := []byte(`{"ok":true}`)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("data: hi\n\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		case "/chunked":
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("{\"n\":1}\n"))
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
		}
	})
	appSrv := httptest.NewServer(app)
	defer appSrv.Close()
	port := appSrv.Listener.Addr().(*net.TCPAddr).Port

	srv, priv, api := dpServerS(t, &muxRuntime{t: t})
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	c := dpClient{t, srv.URL, tok}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string) + "/ports/" + strconv.Itoa(port)

	// Known Content-Length response does not call Flush(), letting hostlink inline the response in 1 WS frame.
	req := httptest.NewRequest("GET", base+"/unary", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	api.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != `{"ok":true}` {
		t.Fatalf("unary port: %d %q", rec.Code, rec.Body.String())
	}
	if rec.Flushed {
		t.Fatalf("known-Content-Length portProxy response should not call Flush()")
	}

	// SSE response still flushes immediately.
	sreq := httptest.NewRequest("GET", base+"/sse", nil)
	sreq.Header.Set("Authorization", "Bearer "+tok)
	srec := httptest.NewRecorder()
	api.Handler().ServeHTTP(srec, sreq)
	if srec.Code != 200 || srec.Body.String() != "data: hi\n\n" {
		t.Fatalf("sse port: %d %q", srec.Code, srec.Body.String())
	}
	if !srec.Flushed {
		t.Fatalf("SSE portProxy response must flush immediately")
	}

	// Chunked (Content-Length == -1) streaming response also flushes immediately.
	creq := httptest.NewRequest("GET", base+"/chunked", nil)
	creq.Header.Set("Authorization", "Bearer "+tok)
	crec := httptest.NewRecorder()
	api.Handler().ServeHTTP(crec, creq)
	if crec.Code != 200 || crec.Body.String() != "{\"n\":1}\n" {
		t.Fatalf("chunked port: %d %q", crec.Code, crec.Body.String())
	}
	if !crec.Flushed {
		t.Fatalf("chunked portProxy response must flush immediately")
	}
}

func TestForegroundExecAsyncSessionRelease(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)

	// Drain any earlier release notifications after first dial.
	if code, out := c.json("POST", base+"/exec", map[string]any{"cmd": "echo hi"}); code != 200 || out["exitCode"] != float64(0) {
		t.Fatalf("exec: %d %v", code, out)
	}
	select {
	case <-rt.guest().ReleaseAsked:
	case <-time.After(3 * time.Second):
		t.Fatal("foreground muxExec did not release its guest session asynchronously")
	}

	if code, _, b := c.do("POST", base+"/exec?stream=1", strings.NewReader(`{"cmd":"echo stream"}`), "Content-Type", "application/json"); code != 200 || !strings.Contains(string(b), `"exitCode":0`) {
		t.Fatalf("exec stream: %d %s", code, b)
	}
	select {
	case <-rt.guest().ReleaseAsked:
	case <-time.After(3 * time.Second):
		t.Fatal("foreground muxExecStream did not release its guest session asynchronously")
	}
}

// Input to a process started without stdin is refused with 409 stdin_closed, never answered 204 and dropped (issue
// 1643); a background command keeps its stdin open and takes input.
func TestInputToAProcessWithoutStdinIsRefused(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string)

	// A streamed command has no stdin unless the request sends some. Its pid comes from the stream's start event.
	req, _ := http.NewRequest("POST", srv.URL+base+"/exec?stream=1", strings.NewReader(`{"cmd":"sleep 30"}`))
	req.Header.Set("Authorization", "Bearer "+c.tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	first, err := bufio.NewReader(res.Body).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var start map[string]any
	if err := json.Unmarshal([]byte(first), &start); err != nil || start["type"] != "start" {
		t.Fatalf("the stream's first event: %q", first)
	}
	pid := int(start["pid"].(float64))
	p0 := base + "/processes/" + strconv.Itoa(pid)
	code, _, b := c.do("POST", p0+"/stdin", strings.NewReader("hi\n"))
	if code != http.StatusConflict || !strings.Contains(string(b), "stdin_closed") {
		t.Fatalf("input to a process without stdin: %d %s, want 409 stdin_closed", code, b)
	}
	// Closing an input that is not open stays a no-op, and sends no FIN.
	if code, _, b := c.do("POST", p0+"/stdin?close=1", nil); code != http.StatusNoContent {
		t.Fatalf("closing a stdin that is not open: %d %s, want 204", code, b)
	}
	// Neither killed the process: the attach was closed, not reset.
	if code, info := c.json("GET", p0, nil); code != 200 || info["running"] != true {
		t.Fatalf("the process after the refused input: %d %v, want running", code, info)
	}
	if n := len(rt.guest().Resets); n != 0 {
		t.Fatalf("the host reset %d streams, want 0 (a reset kills the process)", n)
	}

	code, bg := c.json("POST", base+"/exec", map[string]any{"cmd": "cat", "background": true})
	if code != 200 {
		t.Fatalf("background: %d %v", code, bg)
	}
	p := base + "/processes/" + strconv.Itoa(int(bg["pid"].(float64)))
	if code, _, b := c.do("POST", p+"/stdin?close=1", strings.NewReader("hi\n")); code != http.StatusNoContent {
		t.Fatalf("input to a background command: %d %s, want 204", code, b)
	}
}

func TestPortProxyRefusedRetry(t *testing.T) {
	srv, priv, api := dpServerS(t, &muxRuntime{t: t})
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	c := dpClient{t, srv.URL, tok}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string) + "/ports/"

	reserveClosedPort := func(t *testing.T) int {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return port
	}

	startDelayedServer := func(t *testing.T, port int, delay time.Duration, h http.Handler) <-chan error {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		done := make(chan struct{})
		var mu sync.Mutex
		var app *http.Server
		go func() {
			defer close(done)
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
			ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
			if err != nil {
				errCh <- err
				return
			}
			s := &http.Server{Handler: h}
			mu.Lock()
			if ctx.Err() != nil {
				mu.Unlock()
				_ = ln.Close()
				return
			}
			app = s
			mu.Unlock()
			_ = s.Serve(ln)
		}()
		t.Cleanup(func() {
			cancel()
			mu.Lock()
			s := app
			mu.Unlock()
			if s != nil {
				_ = s.Close()
			}
			<-done
		})
		return errCh
	}

	t.Run("port opens 1s after request returns 200", func(t *testing.T) {
		port := reserveClosedPort(t)
		srvErr := startDelayedServer(t, port, 1*time.Second, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok-after-1s")
		}))

		t0 := time.Now()
		code, _, body := c.do("GET", base+strconv.Itoa(port)+"/", nil)
		elapsed := time.Since(t0)
		select {
		case err := <-srvErr:
			t.Fatalf("delayed listener failed to bind: %v", err)
		default:
		}
		if code != http.StatusOK || string(body) != "ok-after-1s" {
			t.Fatalf("delayed open port: %d %q (elapsed %s), want 200 ok-after-1s", code, string(body), elapsed)
		}
		if elapsed < 900*time.Millisecond || elapsed > 1900*time.Millisecond {
			t.Fatalf("delayed open port elapsed %s, want within [900ms, 1900ms]", elapsed)
		}
	})

	t.Run("closed port returns 502 within 2.1s", func(t *testing.T) {
		port := reserveClosedPort(t)
		t0 := time.Now()
		code, out := c.json("GET", base+strconv.Itoa(port)+"/", nil)
		elapsed := time.Since(t0)
		if code != http.StatusBadGateway || out["error"].(map[string]any)["code"] != "port_unreachable" {
			t.Fatalf("closed port: %d %v", code, out)
		}
		if elapsed < 1800*time.Millisecond || elapsed > 2100*time.Millisecond {
			t.Fatalf("closed port elapsed %s, want within [1.8s, 2.1s]", elapsed)
		}
	})

	t.Run("GET and HEAD pre-header EOF retries once across brief restart", func(t *testing.T) {
		for _, method := range []string{"GET", "HEAD"} {
			t.Run(method, func(t *testing.T) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = ln.Close() })
				port := ln.Addr().(*net.TCPAddr).Port
				restartSrvCh := make(chan *http.Server, 1)
				t.Cleanup(func() {
					select {
					case srv := <-restartSrvCh:
						_ = srv.Close()
					default:
					}
				})
				srvErrCh := make(chan error, 1)
				go func() {
					conn, err := ln.Accept()
					if err != nil {
						return
					}
					buf := make([]byte, 1024)
					_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
					_, _ = conn.Read(buf)
					// Simulate dev server killed mid-request before sending headers: close conn + listener,
					// then bring up a fresh server 300ms later on the same port.
					_ = conn.Close()
					_ = ln.Close()
					time.Sleep(300 * time.Millisecond)
					ln2, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
					if err != nil {
						srvErrCh <- err
						return
					}
					srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("X-Retried", "yes")
						w.WriteHeader(http.StatusOK)
						if r.Method != http.MethodHead {
							_, _ = w.Write([]byte("ok-after-eof"))
						}
					})}
					restartSrvCh <- srv
					go func() { _ = srv.Serve(ln2) }()
				}()

				code, hdr, body := c.do(method, base+strconv.Itoa(port)+"/", nil)
				if code != http.StatusOK || hdr.Get("X-Retried") != "yes" {
					t.Fatalf("%s pre-header EOF retry: status=%d hdr=%v body=%q", method, code, hdr, string(body))
				}
				if method == "GET" && string(body) != "ok-after-eof" {
					t.Fatalf("GET pre-header EOF retry body=%q, want ok-after-eof", string(body))
				}
				select {
				case err := <-srvErrCh:
					t.Fatalf("restarted listener failed: %v", err)
				default:
				}
			})
		}
	})

	t.Run("permanent pre-header EOF on GET retries at most once and returns 502 fast", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port
		var accepts atomic.Int32
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				accepts.Add(1)
				buf := make([]byte, 1024)
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				_, _ = conn.Read(buf)
				_ = conn.Close()
			}
		}()

		t0 := time.Now()
		code, out := c.json("GET", base+strconv.Itoa(port)+"/", nil)
		elapsed := time.Since(t0)
		if code != http.StatusBadGateway || out["error"].(map[string]any)["code"] != "port_unreachable" {
			t.Fatalf("permanent pre-header EOF: %d %v", code, out)
		}
		if got := accepts.Load(); got != 2 {
			t.Fatalf("permanent pre-header EOF accepted %d connections, want 2 (1 retry)", got)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("permanent pre-header EOF took %s, want fast (<500ms)", elapsed)
		}
	})

	t.Run("POST pre-header EOF gets no retry", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port
		var accepts atomic.Int32
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				accepts.Add(1)
				buf := make([]byte, 1024)
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				_, _ = conn.Read(buf)
				_ = conn.Close()
			}
		}()

		t0 := time.Now()
		code, out := c.json("POST", base+strconv.Itoa(port)+"/", map[string]any{"x": 1})
		elapsed := time.Since(t0)
		if code != http.StatusBadGateway || out["error"].(map[string]any)["code"] != "port_unreachable" {
			t.Fatalf("POST pre-header EOF: %d %v", code, out)
		}
		if got := accepts.Load(); got != 1 {
			t.Fatalf("POST pre-header EOF accepted %d connections, want 1 (no retry)", got)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("POST pre-header EOF took %s, want fail-fast (<500ms)", elapsed)
		}
	})

	t.Run("GET with body and Upgrade pre-header EOF get no retry", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			body    io.Reader
			upgrade bool
		}{
			{name: "chunked_GET", body: io.NopCloser(strings.NewReader("payload"))},
			{name: "upgrade_websocket", upgrade: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer ln.Close()
				port := ln.Addr().(*net.TCPAddr).Port
				var accepts atomic.Int32
				go func() {
					for {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						accepts.Add(1)
						buf := make([]byte, 1024)
						_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
						_, _ = conn.Read(buf)
						_ = conn.Close()
					}
				}()

				req, err := http.NewRequest("GET", c.url+base+strconv.Itoa(port)+"/", tc.body)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Authorization", "Bearer "+c.tok)
				if tc.upgrade {
					req.Header.Set("Connection", "Upgrade")
					req.Header.Set("Upgrade", "websocket")
				}
				client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
				res, err := client.Do(req)
				if err == nil {
					_, _ = io.ReadAll(res.Body)
					_ = res.Body.Close()
				}
				if got := accepts.Load(); got != 1 {
					t.Fatalf("%s pre-header EOF accepted %d connections, want 1 (no retry)", tc.name, got)
				}
			})
		}
	})

	t.Run("GET mid-body EOF after headers gets no retry", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port
		var accepts atomic.Int32
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				accepts.Add(1)
				buf := make([]byte, 1024)
				_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello"))
				_ = conn.Close()
			}
		}()

		req, err := http.NewRequest("GET", c.url+base+strconv.Itoa(port)+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+c.tok)
		// DisableKeepAlives prevents the test client itself from retrying a reused idle
		// connection when ReverseProxy aborts a buffered <4KB response mid-body.
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		res, err := client.Do(req)
		if err == nil {
			_, _ = io.ReadAll(res.Body)
			_ = res.Body.Close()
		}
		if got := accepts.Load(); got != 1 {
			t.Fatalf("mid-body EOF accepted %d connections, want 1 (no retry)", got)
		}
	})

	t.Run("POST body is preserved across refused dial retries", func(t *testing.T) {
		port := reserveClosedPort(t)
		wantBody := "post-body-" + strings.Repeat("0123456789abcdef", 256)
		srvErr := startDelayedServer(t, port, 300*time.Millisecond, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write(b)
		}))

		// Unbuffered streaming body (no GetBody): fails if any byte is read before TCP connects.
		pr, pw := io.Pipe()
		go func() {
			_, _ = io.WriteString(pw, wantBody)
			_ = pw.Close()
		}()
		req, err := http.NewRequest("POST", srv.URL+base+strconv.Itoa(port)+"/echo", pr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		gotBody, err := io.ReadAll(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-srvErr:
			t.Fatalf("delayed POST listener failed to bind: %v", err)
		default:
		}
		if res.StatusCode != http.StatusOK || string(gotBody) != wantBody {
			t.Fatalf("POST across refused dial: status=%d len=%d (want 200 len=%d)", res.StatusCode, len(gotBody), len(wantBody))
		}
	})

	t.Run("request cancel stops server-side handler promptly", func(t *testing.T) {
		port := reserveClosedPort(t)
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		req := httptest.NewRequest("GET", base+strconv.Itoa(port)+"/", nil).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		t0 := time.Now()
		api.Handler().ServeHTTP(rec, req)
		elapsed := time.Since(t0)
		if elapsed > 600*time.Millisecond {
			t.Fatalf("server-side handler took %s after ctx cancel, want prompt exit (<600ms)", elapsed)
		}
	})

	t.Run("GET pre-header EOF after 1s hold shares the 2s dial budget (never 3.7s)", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		port := ln.Addr().(*net.TCPAddr).Port
		// Accept attempt 1, hold ~900ms (simulating a dev server mid-compile before being killed),
		// then close both the connection and the listener so attempt 2 hits connection_refused.
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1024)
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = conn.Read(buf)
			time.Sleep(900 * time.Millisecond)
			_ = ln.Close()
			_ = conn.Close()
		}()

		t0 := time.Now()
		code, _, raw := c.do("GET", base+strconv.Itoa(port)+"/", nil)
		elapsed := time.Since(t0)
		if code != http.StatusBadGateway || !strings.Contains(string(raw), "connection_refused") {
			t.Fatalf("GET EOF -> permanently closed port: status=%d body=%s, want 502 connection_refused", code, raw)
		}
		// Combined initial hold (900ms) + retry delay + dial retry loop must stay bounded by the
		// shared 2.0s portDialRetryBudget (never 900ms + 2000ms = 2.9s+ / 3.7s).
		if elapsed < 1700*time.Millisecond || elapsed > 2600*time.Millisecond {
			t.Fatalf("GET EOF -> closed port took %s, want within [1.7s, 2.6s] (shared 2.0s budget)", elapsed)
		}
	})

	t.Run("GET pre-header EOF after >2s still tries one immediate dial and fails fast if closed", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		port := ln.Addr().(*net.TCPAddr).Port
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			buf := make([]byte, 1024)
			_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = conn.Read(buf)
			time.Sleep(2100 * time.Millisecond)
			_ = ln.Close()
			_ = conn.Close()
		}()

		t0 := time.Now()
		code, _, raw := c.do("GET", base+strconv.Itoa(port)+"/", nil)
		elapsed := time.Since(t0)
		if code != http.StatusBadGateway || !strings.Contains(string(raw), "connection_refused") {
			t.Fatalf("GET late EOF -> closed port: status=%d body=%s, want 502 connection_refused (proving immediate retry dial ran)", code, raw)
		}
		// Must not add another 2.0s retry loop after a >2s initial hold (a regression takes ~4.1s+).
		if elapsed > 3000*time.Millisecond {
			t.Fatalf("GET late EOF -> closed port took %s, want <3.0s (no second 2s retry loop)", elapsed)
		}
	})
}

func TestDialPortRetryWithErrorsAndCancel(t *testing.T) {
	refused := &guestmux.Error{Code: "connection_refused", Message: "nothing listens"}

	t.Run("non-refused error does not retry", func(t *testing.T) {
		var calls int
		_, err := dialPortRetryWith(context.Background(), context.Background(), time.Second, portDialRetrySteps, func(context.Context) (net.Conn, error) {
			calls++
			return nil, guestmux.ErrConnectionLost
		})
		if !errors.Is(err, guestmux.ErrConnectionLost) || calls != 1 {
			t.Fatalf("non-refused error: calls=%d err=%v, want calls=1 ErrConnectionLost", calls, err)
		}
	})

	t.Run("connCtx cancel aborts an in-flight dial attempt promptly", func(t *testing.T) {
		connCtx, cancel := context.WithCancel(context.Background())
		started := make(chan struct{})
		go func() {
			<-started
			time.Sleep(50 * time.Millisecond)
			cancel()
		}()
		t0 := time.Now()
		_, err := dialPortRetryWith(context.Background(), connCtx, 2*time.Second, portDialRetrySteps, func(ctx context.Context) (net.Conn, error) {
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		elapsed := time.Since(t0)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("in-flight connCtx cancel: err=%v, want context.Canceled", err)
		}
		if elapsed > 400*time.Millisecond {
			t.Fatalf("in-flight connCtx cancel took %s, want <400ms", elapsed)
		}
	})

	t.Run("delayed retry attempt is bounded by budget and returns refused error", func(t *testing.T) {
		var calls int
		t0 := time.Now()
		_, err := dialPortRetryWith(context.Background(), context.Background(), 200*time.Millisecond, []time.Duration{50 * time.Millisecond}, func(ctx context.Context) (net.Conn, error) {
			calls++
			if calls == 1 {
				return nil, refused
			}
			// Simulate a stalled guest reply on the retry attempt; attemptCtx must expire at budget.
			<-ctx.Done()
			return nil, ctx.Err()
		})
		elapsed := time.Since(t0)
		if !isConnectionRefused(err) {
			t.Fatalf("stalled retry at budget: err=%v, want connection_refused", err)
		}
		if elapsed > 350*time.Millisecond {
			t.Fatalf("stalled retry exceeded budget: elapsed=%s, want <=350ms", elapsed)
		}
	})
}

func TestBackgroundExecStreamingAndJsonFallback(t *testing.T) {
	srv, priv := dpServer(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, sb)
	}
	base := "/v1/sandboxes/" + sb["id"].(string)

	// 1. Old SDK -> New Host: POST /exec (no stream=1) with background:true still returns JSON {pid, startedAt}.
	code, hdr, raw := c.do("POST", base+"/exec", strings.NewReader(`{"cmd":"echo old-json","background":true}`))
	if code != 200 || !strings.Contains(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("old background JSON fallback: status=%d ct=%q body=%s", code, hdr.Get("Content-Type"), raw)
	}
	var oldResp map[string]any
	if err := json.Unmarshal(raw, &oldResp); err != nil || num(oldResp["pid"]) <= 0 {
		t.Fatalf("old background JSON body: %s", raw)
	}

	// 2. New SDK -> New Host: POST /exec?stream=1 with background:true streams NDJSON start + stdout + exit in 1 RTT,
	//    and keeps the process record/output available for /processes/{pid}/output after exit.
	code, hdr, raw = c.do("POST", base+"/exec?stream=1", strings.NewReader(`{"cmd":"echo stream-bg-ok","background":true}`))
	if code != 200 || !strings.Contains(hdr.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("stream background exec: status=%d ct=%q body=%s", code, hdr.Get("Content-Type"), raw)
	}
	var bgPid int
	var gotOut strings.Builder
	var gotExit bool
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev map[string]any
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("bad ndjson line %q: %v", line, err)
		}
		switch ev["type"] {
		case "start":
			bgPid = int(num(ev["pid"]))
		case "stdout":
			if s, ok := ev["data"].(string); ok {
				gotOut.WriteString(s)
			}
		case "exit":
			gotExit = num(ev["exitCode"]) == 0
		}
	}
	if bgPid <= 0 || !strings.Contains(gotOut.String(), "stream-bg-ok") || !gotExit {
		t.Fatalf("stream background events: pid=%d out=%q exit=%v raw=%s", bgPid, gotOut.String(), gotExit, raw)
	}
	// Process output remains readable via /processes/{pid}/output after exit (matching muxExecBackground).
	code, _, replay := c.do("GET", fmt.Sprintf("%s/processes/%d/output?follow=0", base, bgPid), nil)
	if code != 200 || !strings.Contains(string(replay), "stream-bg-ok") {
		t.Fatalf("replay background output after stream exit: status=%d body=%s", code, replay)
	}

	// 3. Streaming background exec keeps stdin open and detaches without killing on client disconnect.
	reqCtx, cancelReq := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(reqCtx, "POST", srv.URL+base+"/exec?stream=1", strings.NewReader(`{"cmd":"cat","background":true}`))
	req.Header.Set("Authorization", "Bearer "+c.tok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open streaming bg cat: %v", err)
	}
	sc := bufio.NewScanner(res.Body)
	if !sc.Scan() {
		t.Fatalf("expected start event line, err=%v", sc.Err())
	}
	var startEv map[string]any
	if err := json.Unmarshal(sc.Bytes(), &startEv); err != nil || startEv["type"] != "start" {
		t.Fatalf("unexpected first line: %s", sc.Text())
	}
	catPid := int(num(startEv["pid"]))
	if catPid <= 0 {
		t.Fatalf("invalid cat pid: %v", startEv)
	}
	// Client disconnects while cat is still running: host must NOT kill cat.
	cancelReq()
	_ = res.Body.Close()
	time.Sleep(50 * time.Millisecond)

	// Write to cat's stdin and close it; cat should echo the bytes and exit 0.
	code, _, _ = c.do("POST", fmt.Sprintf("%s/processes/%d/stdin?close=1", base, catPid), strings.NewReader("survived-disconnect\n"))
	if code != http.StatusNoContent {
		t.Fatalf("write stdin after disconnect: status=%d", code)
	}
	code, _, catOut := c.do("GET", fmt.Sprintf("%s/processes/%d/output", base, catPid), nil)
	if code != 200 || !strings.Contains(string(catOut), "survived-disconnect") || !strings.Contains(string(catOut), `"exitCode":0`) {
		t.Fatalf("reattached cat output after disconnect: status=%d body=%s", code, catOut)
	}
}

func TestMkdirReportsCreated(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, sb)
	}
	base := "/v1/sandboxes/" + sb["id"].(string)

	code, res1 := c.json("POST", base+"/files/mkdir", map[string]any{"path": "/work/new/nested", "parents": true})
	if code != 200 || res1["created"] != true {
		t.Fatalf("first mkdir: status=%d res=%v", code, res1)
	}
	code, res2 := c.json("POST", base+"/files/mkdir", map[string]any{"path": "/work/new/nested", "parents": true})
	if code != 200 || res2["created"] != false {
		t.Fatalf("second mkdir on existing dir: status=%d res=%v", code, res2)
	}

	// Symlink to an existing directory must also report created: false (follow: true on fs.stat).
	if err := os.Symlink("nested", filepath.Join(rt.clones[0].root, "work/new/dirlink")); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	code, resLink := c.json("POST", base+"/files/mkdir", map[string]any{"path": "/work/new/dirlink", "parents": true})
	if code != 200 || resLink["created"] != false {
		t.Fatalf("mkdir on symlink to existing dir: status=%d res=%v", code, resLink)
	}

	// Regular file at path must fall through to fs.mkdir and error (not return created: false).
	code, _, _ = c.do("PUT", base+"/files?path=/work/new/regular.txt", strings.NewReader("hi"))
	if code != 200 && code != 201 {
		t.Fatalf("write regular file: status=%d", code)
	}
	code, resFile := c.json("POST", base+"/files/mkdir", map[string]any{"path": "/work/new/regular.txt", "parents": true})
	if code == 200 {
		t.Fatalf("mkdir on regular file unexpectedly succeeded: status=%d res=%v", code, resFile)
	}
}

func TestDataplaneServerTimingHeaders(t *testing.T) {
	srv, priv := dpServer(t, &muxRuntime{t: t})
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, sb)
	}
	base := "/v1/sandboxes/" + sb["id"].(string)

	assertTiming := func(name string, h http.Header, want ...string) {
		t.Helper()
		st := h.Get("Server-Timing")
		for _, metric := range want {
			if !strings.Contains(st, metric+";dur=") {
				t.Errorf("%s: Server-Timing = %q, missing %q", name, st, metric+";dur=")
			}
		}
	}

	code, h, _ := c.do("PUT", base+"/files?path=/work/t.txt", strings.NewReader("hello"))
	if code != 200 {
		t.Fatalf("write: %d", code)
	}
	assertTiming("writeFile", h, "host_mux", "host_guest", "host_total")

	code, h, _ = c.do("GET", base+"/files?path=/work/t.txt", nil)
	if code != 200 {
		t.Fatalf("read: %d", code)
	}
	assertTiming("readFile", h, "host_mux", "host_guest_head", "host_head")

	code, h, _ = c.do("HEAD", base+"/files?path=/work/t.txt", nil)
	if code != 200 {
		t.Fatalf("head: %d", code)
	}
	assertTiming("headFile", h, "host_mux", "host_guest", "host_total")

	code, h, _ = c.do("GET", base+"/files/list?path=/work", nil)
	if code != 200 {
		t.Fatalf("list: %d", code)
	}
	assertTiming("listDir", h, "host_mux", "host_guest", "host_total")

	code, h, _ = c.do("POST", base+"/exec", strings.NewReader(`{"cmd":"echo hi"}`))
	if code != 200 {
		t.Fatalf("exec json: %d", code)
	}
	assertTiming("muxExec", h, "host_mux", "host_guest", "host_total")

	code, h, _ = c.do("POST", base+"/exec?stream=1", strings.NewReader(`{"cmd":"echo hi"}`))
	if code != 200 {
		t.Fatalf("exec stream: %d", code)
	}
	assertTiming("muxExecStream", h, "host_mux", "host_guest_start", "host_head")
}

func TestListDirEmptyAndManyEntries(t *testing.T) {
	rt := &muxRuntime{t: t}
	srv, priv := dpServer(t, rt)
	c := dpClient{t, srv.URL, signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})}
	code, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	if code != 201 {
		t.Fatalf("create: %d %v", code, sb)
	}
	base := "/v1/sandboxes/" + sb["id"].(string)

	// Empty directory returns valid empty array JSON.
	if code, out := c.json("POST", base+"/files/mkdir", map[string]any{"path": "/work/empty", "parents": true}); code != 200 {
		t.Fatalf("mkdir empty: %d %v", code, out)
	}
	code, ls := c.json("GET", base+"/files/list?path=/work/empty", nil)
	if code != 200 || len(ls["entries"].([]any)) != 0 || ls["truncated"] != false {
		t.Fatalf("empty list: %d %v", code, ls)
	}

	// Many entries spanning multiple mux data chunks.
	manyDir := filepath.Join(rt.clones[0].root, "work", "many")
	if err := os.MkdirAll(manyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const wantN = 600
	for i := range wantN {
		name := fmt.Sprintf("file-%04d-extra-long-name-for-multi-chunk-coverage.txt", i)
		if err := os.WriteFile(filepath.Join(manyDir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	code, ls = c.json("GET", base+"/files/list?path=/work/many", nil)
	if code != 200 || len(ls["entries"].([]any)) != wantN || ls["truncated"] != false {
		t.Fatalf("many list: code=%d got=%d truncated=%v", code, len(ls["entries"].([]any)), ls["truncated"])
	}
}

func BenchmarkListDir(b *testing.B) {
	for _, n := range []int{50, 500, 5000} {
		b.Run(fmt.Sprintf("entries=%d", n), func(b *testing.B) {
			root := b.TempDir()
			dir := filepath.Join(root, "d")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				b.Fatal(err)
			}
			for i := range n {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f-%05d.txt", i)), []byte("x"), 0o644); err != nil {
					b.Fatal(err)
				}
			}
			pub, priv, _ := ed25519.GenerateKey(rand.Reader)
			v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
			a, gconn := net.Pipe()
			_ = fakeguest.Serve(gconn, root)
			mc, err := guestmux.New(a)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { _ = mc.Close() })
			rt := &staticMuxRuntime{}
			cl := &muxClone{fakeClone: fakeClone{rt: &rt.fakeRuntime}, root: root, mc: mc}
			cl.once.Do(func() {})
			rt.c = cl
			m := New(rt, Options{Max: 4}, "h1")
			ctx, cancel := context.WithCancel(context.Background())
			b.Cleanup(cancel)
			go m.Run(ctx)
			api := &Server{M: m, Tokens: v}
			h := api.Handler()
			tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
			createReq := httptest.NewRequest("POST", "/v1/sandboxes", strings.NewReader(`{"template":"t2"}`))
			createReq.Header.Set("Authorization", "Bearer "+tok)
			w0 := httptest.NewRecorder()
			h.ServeHTTP(w0, createReq)
			if w0.Code != 201 {
				b.Fatalf("create: %d %s", w0.Code, w0.Body.String())
			}
			var sb map[string]any
			_ = json.Unmarshal(w0.Body.Bytes(), &sb)
			urlPath := "/v1/sandboxes/" + sb["id"].(string) + "/files/list?path=/d"

			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				req := httptest.NewRequest("GET", urlPath, nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != 200 {
					b.Fatalf("status=%d body=%s", w.Code, w.Body.String())
				}
			}
		})
	}
}

func BenchmarkWriteFile4KB(b *testing.B) {
	root := b.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v, _ := NewVerifier(base64.RawURLEncoding.EncodeToString(pub), nil)
	a, gconn := net.Pipe()
	_ = fakeguest.Serve(gconn, root)
	mc, err := guestmux.New(a)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = mc.Close() })
	rt := &staticMuxRuntime{}
	cl := &muxClone{fakeClone: fakeClone{rt: &rt.fakeRuntime}, root: root, mc: mc}
	cl.once.Do(func() {})
	rt.c = cl
	m := New(rt, Options{Max: 4}, "h1")
	ctx, cancel := context.WithCancel(context.Background())
	b.Cleanup(cancel)
	go m.Run(ctx)
	api := &Server{M: m, Tokens: v}
	h := api.Handler()
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	createReq := httptest.NewRequest("POST", "/v1/sandboxes", strings.NewReader(`{"template":"t2"}`))
	createReq.Header.Set("Authorization", "Bearer "+tok)
	w0 := httptest.NewRecorder()
	h.ServeHTTP(w0, createReq)
	if w0.Code != 201 {
		b.Fatalf("create: %d %s", w0.Code, w0.Body.String())
	}
	var sb map[string]any
	_ = json.Unmarshal(w0.Body.Bytes(), &sb)
	urlPath := "/v1/sandboxes/" + sb["id"].(string) + "/files?path=/bench.bin"
	payload := bytes.Repeat([]byte("a"), 4096)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		req := httptest.NewRequest("PUT", urlPath, bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 {
			b.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
	}
}

type staticMuxRuntime struct {
	fakeRuntime
	c *muxClone
}

func (r *staticMuxRuntime) Restore(context.Context, string, string) (Clone, error) {
	return r.c, nil
}

package hostlink

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	tunnel "github.com/blink-new/blinkvm/engine/tunnel/go"
	"github.com/coder/websocket"
)

func openTestLink(t *testing.T, handler http.Handler) (*websocket.Conn, *bodyBudget, func()) {
	t.Helper()
	var (
		budMu sync.Mutex
		bud   *bodyBudget
	)
	prev := linkOpened.Load()
	fn := func(b *bodyBudget) {
		budMu.Lock()
		bud = b
		budMu.Unlock()
	}
	linkOpened.Store(&fn)
	t.Cleanup(func() { linkOpened.Store(prev) })

	ctx, cancel := context.WithCancel(context.Background())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		_ = Serve(ctx, c, handler, func(authorization string) Admission {
			if authorization != "Bearer ok" {
				return Admission{Status: http.StatusUnauthorized, Body: []byte(`{"error":"unauth"}`)}
			}
			return Admission{Team: "acme"}
		})
	}))
	t.Cleanup(srv.Close)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		cancel()
		t.Fatalf("dial: %v", err)
	}
	conn.SetReadLimit(ReadLimit)
	// Wait briefly for Serve to run newServer and register the budget.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		budMu.Lock()
		b := bud
		budMu.Unlock()
		if b != nil {
			return conn, b, func() {
				_ = conn.CloseNow()
				cancel()
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	t.Fatalf("timed out waiting for hostlink server to start")
	return nil, nil, nil
}

func readControl(t *testing.T, conn *websocket.Conn) tunnel.Control {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	typ, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if typ != websocket.MessageText {
		t.Fatalf("expected text control frame, got binary (%d bytes)", len(data))
	}
	var c tunnel.Control
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatalf("unmarshal control: %v", err)
	}
	return c
}

func TestInlineRequestAndResponseTwoFrames(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sandboxes", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		if r.ContentLength != int64(len(b)) {
			t.Errorf("ContentLength = %d, want %d", r.ContentLength, len(b))
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Add("Set-Cookie", "a=1")
		w.Header().Add("Set-Cookie", "b=2")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(append([]byte("echo:"), b...))
	})
	mux.HandleFunc("/v1/sandboxes/empty", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if len(b) != 0 {
			t.Errorf("expected empty body, got %q", b)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	conn, bud, closeFn := openTestLink(t, mux)
	defer closeFn()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Small POST with inline body -> 1 req frame in, 1 res+fin frame out (no data, end, or ack frames).
	payload := `{"template":"vite-react-v2"}`
	reqFrame, _ := json.Marshal(tunnel.Control{
		T: "req", S: 1, M: http.MethodPost, P: "/v1/sandboxes",
		H:   map[string]string{"authorization": "Bearer ok", "content-type": "application/json"},
		W:   2 << 20,
		B:   base64.StdEncoding.EncodeToString([]byte(payload)),
		Fin: true,
		In:  true,
	})
	if err := conn.Write(ctx, websocket.MessageText, reqFrame); err != nil {
		t.Fatalf("write req: %v", err)
	}
	res := readControl(t, conn)
	if res.T != "res" || res.S != 1 || res.St != http.StatusCreated || !res.Fin {
		t.Fatalf("unexpected inline res: %+v", res)
	}
	gotBody, err := base64.StdEncoding.DecodeString(res.B)
	if err != nil || string(gotBody) != "echo:"+payload {
		t.Fatalf("inline res body = %q (err %v), want %q", gotBody, err, "echo:"+payload)
	}
	if len(res.C) != 2 {
		t.Fatalf("expected 2 Set-Cookie headers, got %v", res.C)
	}
	if reserved, buffered, _, _, _ := bud.use(); reserved != 0 || buffered != 0 {
		t.Fatalf("budget not freed before inline res: reserved=%d buffered=%d", reserved, buffered)
	}

	// 2. Empty DELETE + 204 No Content -> 1 req frame in, 1 res+fin frame out with empty B.
	req2, _ := json.Marshal(tunnel.Control{
		T: "req", S: 2, M: http.MethodDelete, P: "/v1/sandboxes/empty",
		H:   map[string]string{"authorization": "Bearer ok"},
		W:   2 << 20,
		Fin: true,
		In:  true,
	})
	if err := conn.Write(ctx, websocket.MessageText, req2); err != nil {
		t.Fatalf("write req2: %v", err)
	}
	res2 := readControl(t, conn)
	if res2.T != "res" || res2.S != 2 || res2.St != http.StatusNoContent || !res2.Fin || res2.B != "" {
		t.Fatalf("unexpected 204 inline res: %+v", res2)
	}
}

func TestInlineResponseStreamingFallbacks(t *testing.T) {
	largeBody := bytes.Repeat([]byte("x"), MaxInlineBody+17)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sandboxes/ndjson", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{\"ok\":true}\n"))
	})
	mux.HandleFunc("/v1/sandboxes/flush", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("part1"))
		w.(http.Flusher).Flush()
		_, _ = w.Write([]byte("part2"))
	})
	mux.HandleFunc("/v1/sandboxes/large", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(largeBody)
	})
	mux.HandleFunc("/v1/sandboxes/abort", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("partial"))
		panic(http.ErrAbortHandler)
	})

	conn, _, closeFn := openTestLink(t, mux)
	defer closeFn()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	readStreamed := func(id uint32) (int, []byte) {
		head := readControl(t, conn)
		if head.T != "res" || head.S != id || head.Fin {
			t.Fatalf("stream %d: expected streaming res (Fin=false), got %+v", id, head)
		}
		var out bytes.Buffer
		for {
			typ, data, err := conn.Read(ctx)
			if err != nil {
				t.Fatalf("stream %d read: %v", id, err)
			}
			if typ == websocket.MessageBinary {
				kind, sid, payload, err := tunnel.Parse(data)
				if err != nil || kind != tunnel.KindResBody || sid != id {
					t.Fatalf("stream %d bad data frame: kind=%d sid=%d err=%v", id, kind, sid, err)
				}
				out.Write(payload)
				continue
			}
			var c tunnel.Control
			_ = json.Unmarshal(data, &c)
			if c.T == "end" && c.S == id {
				return head.St, out.Bytes()
			}
			t.Fatalf("stream %d unexpected control frame: %+v", id, c)
		}
	}

	// 1. NDJSON always streams even when < 64 KiB.
	b, _ := json.Marshal(tunnel.Control{T: "req", S: 10, M: "GET", P: "/v1/sandboxes/ndjson", H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20, Fin: true, In: true})
	_ = conn.Write(ctx, websocket.MessageText, b)
	st, body := readStreamed(10)
	if st != 200 || string(body) != "{\"ok\":true}\n" {
		t.Fatalf("ndjson: status=%d body=%q", st, body)
	}

	// 2. Flush() switches immediately to streaming without losing buffered prefix.
	b, _ = json.Marshal(tunnel.Control{T: "req", S: 11, M: "GET", P: "/v1/sandboxes/flush", H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20, Fin: true, In: true})
	_ = conn.Write(ctx, websocket.MessageText, b)
	st, body = readStreamed(11)
	if st != 200 || string(body) != "part1part2" {
		t.Fatalf("flush: status=%d body=%q", st, body)
	}

	// 3. Response > MaxInlineBody switches seamlessly to streaming with exact bytes.
	b, _ = json.Marshal(tunnel.Control{T: "req", S: 12, M: "GET", P: "/v1/sandboxes/large", H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20, Fin: true, In: true})
	_ = conn.Write(ctx, websocket.MessageText, b)
	st, body = readStreamed(12)
	if st != 200 || !bytes.Equal(body, largeBody) {
		t.Fatalf("large: status=%d len=%d want %d", st, len(body), len(largeBody))
	}

	// 4. ErrAbortHandler while buffering sends "err", never "res"+Fin.
	b, _ = json.Marshal(tunnel.Control{T: "req", S: 13, M: "GET", P: "/v1/sandboxes/abort", H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20, Fin: true, In: true})
	_ = conn.Write(ctx, websocket.MessageText, b)
	c := readControl(t, conn)
	if c.T != "err" || c.S != 13 {
		t.Fatalf("abort: expected err frame, got %+v", c)
	}

	// 5. Oversized or invalid inline request body is refused cleanly.
	oversized := base64.StdEncoding.EncodeToString(make([]byte, MaxInlineBody+1))
	b, _ = json.Marshal(tunnel.Control{T: "req", S: 14, M: "POST", P: "/v1/sandboxes/flush", H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20, B: oversized, Fin: true, In: true})
	_ = conn.Write(ctx, websocket.MessageText, b)
	c = readControl(t, conn)
	if c.T != "res" || c.S != 14 || c.St != http.StatusRequestEntityTooLarge || !c.Fin {
		t.Fatalf("oversized inline req: got %+v", c)
	}

	b, _ = json.Marshal(tunnel.Control{T: "req", S: 15, M: "POST", P: "/v1/sandboxes/flush", H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20, B: "!!!not-base64!!!", Fin: true, In: true})
	_ = conn.Write(ctx, websocket.MessageText, b)
	c = readControl(t, conn)
	if c.T != "res" || c.S != 15 || c.St != http.StatusBadRequest || !c.Fin {
		t.Fatalf("bad base64 inline req: got %+v", c)
	}

	// 6. Legacy controller (In: false) still gets streaming frames.
	b, _ = json.Marshal(tunnel.Control{T: "req", S: 16, M: "GET", P: "/v1/sandboxes/flush", H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20, Fin: true, In: false})
	_ = conn.Write(ctx, websocket.MessageText, b)
	st, body = readStreamed(16)
	if st != 200 || string(body) != "part1part2" {
		t.Fatalf("legacy controller: status=%d body=%q", st, body)
	}
}

func TestInlineResponseCapStreamsMidSizedPayloads(t *testing.T) {
	atCap := bytes.Repeat([]byte("a"), MaxInlineResponseBody)
	overCap := bytes.Repeat([]byte("b"), MaxInlineResponseBody+4096) // 20 KiB: >16 KiB response cap, <64 KiB request cap
	midReq := bytes.Repeat([]byte("r"), MaxInlineResponseBody+8192)  // 24 KiB inline request: <= MaxInlineBody

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/sandboxes/at-cap", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(atCap)
	})
	mux.HandleFunc("/v1/sandboxes/over-cap", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(overCap)
	})
	mux.HandleFunc("/v1/sandboxes/mid-req", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read mid-req: %v", err)
		}
		if !bytes.Equal(b, midReq) {
			t.Errorf("mid-req body len=%d want %d", len(b), len(midReq))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	conn, _, closeFn := openTestLink(t, mux)
	defer closeFn()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Response == MaxInlineResponseBody stays inline (1 frame).
	b, _ := json.Marshal(tunnel.Control{T: "req", S: 20, M: "GET", P: "/v1/sandboxes/at-cap", H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20, Fin: true, In: true})
	_ = conn.Write(ctx, websocket.MessageText, b)
	res := readControl(t, conn)
	if res.T != "res" || res.S != 20 || res.St != http.StatusOK || !res.Fin {
		t.Fatalf("at-cap expected inline res, got %+v", res)
	}
	got, err := base64.StdEncoding.DecodeString(res.B)
	if err != nil || !bytes.Equal(got, atCap) {
		t.Fatalf("at-cap body len=%d err=%v want %d", len(got), err, len(atCap))
	}

	// 2. Response > MaxInlineResponseBody (even < MaxInlineBody) streams raw binary frames.
	b, _ = json.Marshal(tunnel.Control{T: "req", S: 21, M: "GET", P: "/v1/sandboxes/over-cap", H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20, Fin: true, In: true})
	_ = conn.Write(ctx, websocket.MessageText, b)
	head := readControl(t, conn)
	if head.T != "res" || head.S != 21 || head.St != http.StatusOK || head.Fin {
		t.Fatalf("over-cap expected streaming res (Fin=false), got %+v", head)
	}
	var streamed bytes.Buffer
	for {
		typ, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("over-cap read: %v", err)
		}
		if typ == websocket.MessageBinary {
			kind, sid, payload, err := tunnel.Parse(data)
			if err != nil || kind != tunnel.KindResBody || sid != 21 {
				t.Fatalf("over-cap bad data frame: kind=%d sid=%d err=%v", kind, sid, err)
			}
			streamed.Write(payload)
			continue
		}
		var c tunnel.Control
		_ = json.Unmarshal(data, &c)
		if c.T == "end" && c.S == 21 {
			break
		}
		t.Fatalf("over-cap unexpected control: %+v", c)
	}
	if !bytes.Equal(streamed.Bytes(), overCap) {
		t.Fatalf("over-cap streamed len=%d want %d", streamed.Len(), len(overCap))
	}

	// 3. Inline request between MaxInlineResponseBody and MaxInlineBody is still accepted.
	b, _ = json.Marshal(tunnel.Control{
		T: "req", S: 22, M: "POST", P: "/v1/sandboxes/mid-req",
		H: map[string]string{"authorization": "Bearer ok"}, W: 2 << 20,
		B: base64.StdEncoding.EncodeToString(midReq), Fin: true, In: true,
	})
	_ = conn.Write(ctx, websocket.MessageText, b)
	res = readControl(t, conn)
	if res.T != "res" || res.S != 22 || res.St != http.StatusOK || !res.Fin {
		t.Fatalf("mid-req expected inline ok, got %+v", res)
	}
}

func TestLinkDialAdvertisesInlineBodyCap(t *testing.T) {
	gotCaps := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCaps <- r.Header.Get(CapsHeader)
		w.WriteHeader(http.StatusConflict) // refuse immediately so session returns cleanly
	}))
	defer srv.Close()

	l := &Link{
		URL:    "ws" + strings.TrimPrefix(srv.URL, "http"),
		Token:  "tok",
		BootID: "boot-1",
		Auth:   func(string) Admission { return Admission{Team: "acme"} },
	}
	_ = l.session(context.Background())
	select {
	case caps := <-gotCaps:
		if !strings.Contains(caps, CapInlineBody) {
			t.Fatalf("%s = %q, want %q", CapsHeader, caps, CapInlineBody)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for dial")
	}
}

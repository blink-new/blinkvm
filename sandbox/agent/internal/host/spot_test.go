package host

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestAgentSpotNoticeIMDSv2AndTriggerHook(t *testing.T) {
	// Mock IMDSv2 endpoint returning a 2-minute Spot termination notice.
	imds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest/api/token":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("imds-tok"))
		case "/latest/meta-data/spot/instance-action":
			if r.Header.Get("X-aws-ec2-metadata-token") != "imds-tok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"action":"terminate","time":"2026-12-10T20:02:00Z"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer imds.Close()

	// Verify imdsFrom reads spot/instance-action cleanly over IMDSv2.
	raw := imdsFrom(imds.URL, "spot/instance-action")
	if !strings.Contains(raw, `"terminate"`) {
		t.Fatalf("imdsFrom(spot/instance-action) = %q, want JSON notice", raw)
	}

	// Mock controller WebSocket server expecting a spot_notice control frame.
	got := make(chan map[string]any, 1)
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close(websocket.StatusNormalClosure, "")
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		_, data, err := c.Read(ctx)
		if err != nil {
			return
		}
		var m map[string]any
		_ = json.Unmarshal(data, &m)
		got <- m
	}))
	defer ctrl.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ctrl.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(websocket.StatusNormalClosure, "")

	h := &Host{cfg: Config{IMDSURL: imds.URL}, timings: map[string]int64{}, conn: conn}
	h.TriggerSpotNotice(ctx, raw)

	select {
	case m := <-got:
		if m["t"] != "spot_notice" || m["action"] != "terminate" || m["time"] != "2026-12-10T20:02:00Z" {
			t.Fatalf("unexpected spot_notice frame: %+v", m)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for spot_notice frame over WebSocket")
	}
}

func TestAgentSessionWritesHelloBeforeQueuedSpotNoticeAndRejectsBadIMDSToken(t *testing.T) {
	badIMDS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest/api/token" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("denied"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"action":"terminate","time":"2026-12-10T20:02:00Z"}`))
	}))
	defer badIMDS.Close()
	if got := imdsFrom(badIMDS.URL, "spot/instance-action"); got != "" {
		t.Fatalf("imdsFrom with 403 token = %q, want empty string", got)
	}

	typesCh := make(chan []string, 1)
	ctrl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close(websocket.StatusNormalClosure, "")
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		var types []string
		for range 2 {
			_, data, err := c.Read(ctx)
			if err != nil {
				break
			}
			var m map[string]any
			_ = json.Unmarshal(data, &m)
			if typ, _ := m["t"].(string); typ != "" {
				types = append(types, typ)
			}
		}
		typesCh <- types
	}))
	defer ctrl.Close()

	h := &Host{
		cfg:        Config{Controller: ctrl.URL, SandboxID: "sbx_1", ConnectToken: "tok_1"},
		timings:    map[string]int64{},
		spotNotice: `{"action":"terminate","time":"2026-12-10T20:02:00Z"}`,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { _, _ = h.session(ctx) }()

	select {
	case types := <-typesCh:
		if len(types) != 2 || types[0] != "hello" || types[1] != "spot_notice" {
			t.Fatalf("wire frame order = %v, want [hello spot_notice]", types)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for hello and spot_notice frames")
	}
}

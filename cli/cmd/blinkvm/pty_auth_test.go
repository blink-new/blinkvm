package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// `blinkvm shell` sends its key in the Authorization header and never in the terminal's URL, where proxies and
// request logs keep it.
func TestTheShellSendsItsKeyInAHeaderNeverTheURL(t *testing.T) {
	const key = "odr_sk_team_secretvalue"
	var gotAuth, gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		_ = c.Close(websocket.StatusNormalClosure, "")
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, err := dialShell(ctx, &Client{URL: srv.URL, Token: key}, "sbx_abc", "bash", 80, 24)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	ws.CloseNow()
	if gotAuth != "Bearer "+key {
		t.Fatalf("Authorization = %q, want the bearer key", gotAuth)
	}
	if gotPath != "/v1/sandboxes/sbx_abc/pty" {
		t.Fatalf("path = %q", gotPath)
	}
	if strings.Contains(gotQuery, key) || strings.Contains(gotQuery, "access_token") {
		t.Fatalf("the query the server saw carries the key: %q", gotQuery)
	}
	if gotQuery != "cmd=bash&cols=80&rows=24" {
		t.Fatalf("query = %q, want only the terminal's options", gotQuery)
	}
}

package sbx

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestPortProxyKeepAliveReusesSingleGuestStream(t *testing.T) {
	var newConns atomic.Int32
	var reqCount atomic.Int32

	appSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "result", "text": "42", "call": n})
		if fl != nil {
			fl.Flush()
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "end_of_execution"})
		if fl != nil {
			fl.Flush()
		}
	}))
	appSrv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			newConns.Add(1)
		}
	}
	appSrv.Start()
	defer appSrv.Close()
	port := appSrv.Listener.Addr().(*net.TCPAddr).Port

	srv, priv, _ := dpServerS(t, &muxRuntime{t: t})
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	c := dpClient{t, srv.URL, tok}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string) + "/ports/" + strconv.Itoa(port)

	client := srv.Client()
	for i := 0; i < 6; i++ {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+base+"/execute", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("call %d failed: %v", i, err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("call %d: status=%d body=%q", i, res.StatusCode, string(body))
		}
	}

	if got := newConns.Load(); got != 1 {
		t.Fatalf("expected 1 pooled guestmux port.connect connection across 6 sequential /execute calls, got %d", got)
	}
}

func TestPortProxyKeepAliveMidBodyCancelClosesGuestStream(t *testing.T) {
	guestSawCancel := make(chan struct{}, 1)
	headersSent := make(chan struct{}, 1)

	appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("{\"type\":\"number_of_executions\",\"execution_count\":1}\n"))
		if fl != nil {
			fl.Flush()
		}
		select {
		case headersSent <- struct{}{}:
		default:
		}
		<-r.Context().Done()
		select {
		case guestSawCancel <- struct{}{}:
		default:
		}
	}))
	defer appSrv.Close()
	port := appSrv.Listener.Addr().(*net.TCPAddr).Port

	srv, priv, _ := dpServerS(t, &muxRuntime{t: t})
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	c := dpClient{t, srv.URL, tok}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string) + "/ports/" + strconv.Itoa(port)

	reqCtx, cancelReq := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, srv.URL+base+"/execute", nil)
	req.Header.Set("Authorization", "Bearer "+tok)

	done := make(chan error, 1)
	go func() {
		res, err := srv.Client().Do(req)
		if err != nil {
			done <- err
			return
		}
		_, rerr := io.Copy(io.Discard, res.Body)
		res.Body.Close()
		done <- rerr
	}()

	select {
	case <-headersSent:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for guest headers")
	}

	cancelReq()

	select {
	case <-guestSawCancel:
	case <-time.After(2 * time.Second):
		t.Fatal("guest server did not see connection close after client cancelled mid-body")
	}
	<-done
}

func TestPortProxyKeepAliveCancelDuringBackpressuredUploadDoesNotDeadlock(t *testing.T) {
	// Guest server accepts the POST but intentionally never reads the large request body, creating backpressure
	// inside streamConn.Write(). Cancelling r.Context() must abort cleanly without deadlocking streamConn.Close().
	uploadStarted := make(chan struct{}, 1)
	releaseGuest := make(chan struct{})
	appSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case uploadStarted <- struct{}{}:
		default:
		}
		<-releaseGuest
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(releaseGuest)
		appSrv.Close()
	}()
	port := appSrv.Listener.Addr().(*net.TCPAddr).Port

	srv, priv, _ := dpServerS(t, &muxRuntime{t: t})
	tok := signToken(priv, Claims{Team: "acme", Session: "s1", Scope: "sandbox", Exp: time.Now().Unix() + 300})
	c := dpClient{t, srv.URL, tok}
	_, sb := c.json("POST", "/v1/sandboxes", map[string]any{"template": "t2"})
	base := "/v1/sandboxes/" + sb["id"].(string) + "/ports/" + strconv.Itoa(port)

	pr, pw := io.Pipe()
	go func() {
		chunk := make([]byte, 64<<10)
		for i := 0; i < 64; i++ {
			if _, err := pw.Write(chunk); err != nil {
				return
			}
		}
		_ = pw.Close()
	}()

	reqCtx, cancelReq := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodPost, srv.URL+base+"/upload", pr)
	req.Header.Set("Authorization", "Bearer "+tok)

	done := make(chan error, 1)
	go func() {
		res, err := srv.Client().Do(req)
		if err != nil {
			done <- err
			return
		}
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
		done <- nil
	}()

	select {
	case <-uploadStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for guest upload handler")
	}

	// Let backpressure fill before cancelling.
	time.Sleep(30 * time.Millisecond)
	cancelReq()
	_ = pw.Close()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled backpressured pooled port upload deadlocked")
	}
}

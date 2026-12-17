package stored

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A fake IMDSv2: a session token first, then the role's name and its credentials, each only with the token.
func fakeIMDS(t *testing.T, exp *atomic.Pointer[time.Time], down *atomic.Bool, reads *atomic.Int32) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
			if r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				http.Error(w, "no ttl", http.StatusBadRequest)
				return
			}
			fmt.Fprint(w, "tok-1")
		case r.Header.Get("X-aws-ec2-metadata-token") != "tok-1":
			http.Error(w, "no token", http.StatusUnauthorized)
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/":
			fmt.Fprint(w, "odr-pool-host\n")
		case r.URL.Path == "/latest/meta-data/iam/security-credentials/odr-pool-host":
			n := reads.Add(1)
			fmt.Fprintf(w, `{"Code":"Success","AccessKeyId":"AKIA%d","SecretAccessKey":"secret%d","Token":"session%d","Expiration":%q}`,
				n, n, n, exp.Load().UTC().Format(time.RFC3339))
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestInstanceCredentialsGiveBlinkStoreTheRoleAndRefreshBeforeExpiry(t *testing.T) {
	var exp atomic.Pointer[time.Time]
	var down atomic.Bool
	var reads atomic.Int32
	now := time.Date(2026, 12, 11, 22, 0, 0, 0, time.UTC)
	e := now.Add(6 * time.Hour)
	exp.Store(&e)
	srv := fakeIMDS(t, &exp, &down, &reads)
	defer srv.Close()
	var clock atomic.Int64
	at := func(d time.Duration) { clock.Store(now.Add(d).UnixNano()) }
	at(0)
	c := &InstanceCredentials{BaseURL: srv.URL, now: func() time.Time { return time.Unix(0, clock.Load()).UTC() }}
	env, err := c.Env(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(env, " ") != "AWS_ACCESS_KEY_ID=AKIA1 AWS_SECRET_ACCESS_KEY=secret1 AWS_SESSION_TOKEN=session1" {
		t.Fatalf("env %v", env)
	}
	// Cached while far from expiry.
	at(5 * time.Hour)
	if env, _ = c.Env(context.Background()); !strings.Contains(env[0], "AKIA1") || reads.Load() != 1 {
		t.Fatalf("read again too early: %v (%d reads)", env, reads.Load())
	}
	// Within 10 minutes of expiry: the call is answered at once with the ones held, and a read runs in the background.
	at(6*time.Hour - 5*time.Minute)
	e2 := now.Add(12 * time.Hour)
	exp.Store(&e2)
	if env, _ = c.Env(context.Background()); !strings.Contains(env[0], "AKIA1") {
		t.Fatalf("a call in the refresh window waited for the read: %v", env)
	}
	waitFor(t, func() bool {
		env, _ := c.Env(context.Background())
		return strings.Contains(env[0], "AKIA2")
	})
	// The metadata service is down: credentials not expired still serve at once, and failed background reads are
	// spaced out, never one per call.
	down.Store(true)
	at(12*time.Hour - 5*time.Minute)
	for range 20 {
		if env, err = c.Env(context.Background()); err != nil || !strings.Contains(env[0], "AKIA2") {
			t.Fatalf("cached credentials did not serve while IMDS was down: %v %v", env, err)
		}
	}
	waitFor(t, func() bool {
		c.mu.Lock()
		defer c.mu.Unlock()
		return !c.refreshing && c.failures == 1
	})
	for range 20 {
		_, _ = c.Env(context.Background())
	}
	c.mu.Lock()
	failures, refreshing := c.failures, c.refreshing
	c.mu.Unlock()
	if failures != 1 || refreshing {
		t.Fatalf("background reads not spaced after a failure: %d failures, refreshing %v", failures, refreshing)
	}
	// Expired ones never serve.
	at(13 * time.Hour)
	if _, err = c.Env(context.Background()); err == nil {
		t.Fatal("expired credentials served")
	}
	// Back up: a call with none valid reads them and waits for it.
	down.Store(false)
	e3 := now.Add(19 * time.Hour)
	exp.Store(&e3)
	if env, err = c.Env(context.Background()); err != nil || strings.Contains(env[0], "AKIA2") {
		t.Fatalf("after expiry: %v %v", env, err)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The metadata client never goes through a proxy and never follows a redirect.
func TestIMDSClientIsDirect(t *testing.T) {
	tr, ok := imdsClient.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("the metadata client may use a proxy")
	}
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.invalid/steal", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	c := &InstanceCredentials{BaseURL: redirect.URL, Client: &http.Client{
		Timeout: 2 * time.Second, CheckRedirect: imdsClient.CheckRedirect,
	}}
	if _, err := c.Env(context.Background()); err == nil || !strings.Contains(err.Error(), "HTTP 307") {
		t.Fatalf("a redirect was followed: %v", err)
	}
}

func TestBlinkStoreRunsWithTheGivenEnvironment(t *testing.T) {
	b := &BlinkStore{Bin: "/bin/sh", Env: func(context.Context) ([]string, error) {
		return []string{"AWS_ACCESS_KEY_ID=AKIAX"}, nil
	}}
	out, err := b.run(context.Background(), "-c", "printf %s \"$AWS_ACCESS_KEY_ID\"")
	if err != nil || string(out) != "AKIAX" {
		t.Fatalf("blink-store saw %q (%v)", out, err)
	}
	b.Env = func(context.Context) ([]string, error) { return nil, fmt.Errorf("no role") }
	if _, err := b.run(context.Background(), "-c", "true"); err == nil {
		t.Fatal("ran without credentials")
	}
	// A command that never touches the bucket asks for no credentials: it runs while none can be read.
	b.Bin = "/bin/echo"
	if out, err := b.run(context.Background(), "delta-digest", "x"); err != nil || strings.TrimSpace(string(out)) != "delta-digest x" {
		t.Fatalf("a local command needed credentials: %q %v", out, err)
	}
}

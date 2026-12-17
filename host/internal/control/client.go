package control

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// Client keeps the WebSocket to the controller open, reconnecting with backoff, and re-sends hello after every
// reconnect so the controller can rebuild its view of this host.
type Client struct {
	URL   string // wss://<controller>/fast/v1/hosts/<id>/ws
	Token string
	Hello func() Msg
	// OnConnect, when set, runs after each WebSocket session sends hello (including reconnects).
	OnConnect func()
	// OnDisconnect, when set, runs when a WebSocket session closes so waiters fail fast instead of timing out.
	OnDisconnect func()

	mu   sync.Mutex
	conn *websocket.Conn
	In   chan Msg
}

// NewClient builds a client; call Run to connect.
func NewClient(url, token string, hello func() Msg) *Client {
	return &Client{URL: url, Token: token, Hello: hello, In: make(chan Msg, 256)}
}

const (
	initialBackoff      = 250 * time.Millisecond
	backoffResetAfter   = time.Minute
	maxReconnectBackoff = 10 * time.Second
)

// nextBackoff returns the next control reconnect wait: a session that stayed healthy past backoffResetAfter
// resets to initialBackoff (matching hostlink.Link.Run), while short/failed sessions double up to 16 s.
func nextBackoff(cur, sessionDur time.Duration) time.Duration {
	if sessionDur > backoffResetAfter {
		return initialBackoff
	}
	if cur < maxReconnectBackoff {
		return cur * 2
	}
	return cur
}

// Run connects and reads until ctx ends.
func (c *Client) Run(ctx context.Context) {
	backoff := initialBackoff
	for ctx.Err() == nil {
		start := time.Now()
		err := c.session(ctx)
		if ctx.Err() != nil {
			return
		}
		dur := time.Since(start)
		if dur > backoffResetAfter {
			backoff = initialBackoff
		}
		log.Printf("control: connection ended: %v; retrying in %s", err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = nextBackoff(backoff, dur)
	}
}

func (c *Client) session(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dctx, c.URL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + c.Token}},
	})
	if err != nil {
		return fmt.Errorf("dial: %w", err)
	}
	conn.SetReadLimit(8 << 20)
	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
		_ = conn.CloseNow()
		if c.OnDisconnect != nil {
			c.OnDisconnect()
		}
	}()
	if err := c.Send(ctx, c.Hello()); err != nil {
		return err
	}
	if c.OnConnect != nil {
		c.OnConnect()
	}
	log.Printf("control: connected")
	// Keepalive: Cloudflare closes idle WebSockets; a ping every 20 s keeps the path warm.
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
				err := conn.Ping(pctx)
				cancel()
				if err != nil {
					_ = conn.CloseNow()
					return
				}
			}
		}
	}()
	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return err
		}
		var m Msg
		if err := json.Unmarshal(data, &m); err != nil {
			log.Printf("control: bad message: %v", err)
			continue
		}
		select {
		case c.In <- m:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// Send writes one message; it fails while disconnected (callers re-send state after the next hello).
func (c *Client) Send(ctx context.Context, m Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return fmt.Errorf("not connected")
	}
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return conn.Write(wctx, websocket.MessageText, b)
}

// Connected reports whether a session is open.
func (c *Client) Connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn != nil
}

package mux

import "testing"

// FuzzConn feeds arbitrary bytes, after a valid hello, through the parser and both roles' connection state: the
// host parses bytes the guest controls, so nothing may panic or pass a limit.
//
//	go test -fuzz=FuzzConn -fuzztime=60s
func FuzzConn(f *testing.F) {
	for _, name := range []string{"frames.json", "sessions.json"} {
		var walk func(any)
		walk = func(x any) {
			switch v := x.(type) {
			case map[string]any:
				for k, e := range v {
					if k == "bytes" || k == "send" || k == "recv" {
						if b := vecBytes(f, e); len(b) < 4096 {
							f.Add(b)
						}
					} else {
						walk(e)
					}
				}
			case []any:
				for _, e := range v {
					walk(e)
				}
			}
		}
		walk(load(f, name))
	}
	hello := AppendFrame(nil, 0, TypeOpen, 0, []byte(`{"mux":1,"role":"x"}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, role := range []Role{Host, Guest} {
			c := NewConn(role)
			h, _, _ := Parse(hello)
			if _, err := c.Recv(&h); err != nil {
				t.Fatal(err)
			}
			d := data
			for len(d) > 0 {
				fr, n, err := Parse(d)
				if err != nil || n == 0 {
					break
				}
				if n > len(d) || len(fr.Payload) > MaxPayload {
					t.Fatalf("parse used %d of %d", n, len(d))
				}
				d = d[n:]
				if _, err := c.Recv(&fr); err != nil {
					break
				}
				if c.OpenStreams() > MaxStreams || c.OutstandingIn() > MaxBuffered {
					t.Fatalf("limits: %d streams, %d outstanding", c.OpenStreams(), c.OutstandingIn())
				}
			}
		}
	})
}

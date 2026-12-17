package mux

import (
	"bytes"
	"encoding/json"
	"slices"
	"unicode/utf8"
)

const (
	MaxStreams    = 4096
	InitialWindow = 256 << 10
	MaxWindow     = 1<<31 - 1
	MaxBuffered   = 64 << 20
)

// Role is the side a Conn keeps state for.
type Role int

const (
	Host Role = iota
	Guest
)

// GuestOps are the operations the guest serves in v1 (SPEC section 4).
var GuestOps = []string{"exec", "attach", "signal", "resize", "session.list", "session.release", "proc.list",
	"fs.read", "fs.write", "fs.stat", "fs.list", "fs.mkdir", "fs.remove", "fs.move", "fs.watch", "fs.symlink",
	"fs.archive.read", "fs.archive.write", "port.connect", "sys.clone", "sys.time", "sys.env", "sys.info",
	"sys.metrics", "sys.sync", "sys.quiesce", "sys.thaw", "sys.events", "sys.shutdown", "sys.idle", "sys.reclaim",
	"fanout.run", "fanout.shard", "fanout.reply"}

// ActionKind says what the receiving side must do with a frame it accepted.
type ActionKind int

const (
	ActNone   ActionKind = iota
	ActReset             // refuse a stream the peer opened, with Code
	ActClose             // the peer closed first: answer with a close
	ActPong              // answer a ping with Ping and ACK
	ActClosed            // the peer ended the connection with Code
)

type Action struct {
	Kind   ActionKind
	Stream uint32
	Code   string
	Ping   [8]byte
}

type stream struct {
	own, replied, peerFIN, peerClosed, ownClosed bool
	recvWindow, sendWindow                       uint64
	received, credited, sent, creditIn           uint64
}

func newStream(own bool) *stream {
	return &stream{own: own, recvWindow: InitialWindow, sendWindow: InitialWindow}
}

// Conn is one side's view of a connection. It is not safe for concurrent use.
type Conn struct {
	role              Role
	helloSeen         bool
	lastPeer, lastOwn uint32
	streams           map[uint32]*stream
}

func NewConn(role Role) *Conn { return &Conn{role: role, streams: map[uint32]*stream{}} }

func (c *Conn) OpenStreams() int { return len(c.streams) }

func (c *Conn) peerOpens(id uint32) bool {
	if c.role == Guest {
		return id%2 == 1
	}
	return id%2 == 0 && id != 0
}

func (c *Conn) known(id uint32) bool {
	if c.peerOpens(id) {
		return id <= c.lastPeer
	}
	return id <= c.lastOwn
}

// NextID is the next stream ID this side may open.
func (c *Conn) NextID() uint32 {
	if c.lastOwn == 0 {
		if c.role == Host {
			return 1
		}
		return 2
	}
	return c.lastOwn + 2
}

func sat(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return 0
}

// OutstandingIn is the bytes this side received and has not credited back, over every open stream.
func (c *Conn) OutstandingIn() uint64 {
	var n uint64
	for _, s := range c.streams {
		n += sat(s.received, s.credited)
	}
	return n
}

// OutstandingOut is the bytes this side sent that the peer has not credited back.
func (c *Conn) OutstandingOut() uint64 {
	var n uint64
	for _, s := range c.streams {
		n += sat(s.sent, s.creditIn)
	}
	return n
}

// MaySend is how many data bytes this side may send on id now: the stream window capped by the connection's 64 MiB.
func (c *Conn) MaySend(id uint32) uint64 {
	s := c.streams[id]
	if s == nil || s.ownClosed || s.peerClosed {
		return 0
	}
	return min(s.sendWindow, sat(MaxBuffered, c.OutstandingOut()))
}

// Sent records a frame this side sent.
func (c *Conn) Sent(f *Frame) {
	if f.Type == TypeOpen && f.Stream != 0 {
		if f.Flags&FlagReply != 0 {
			if s := c.streams[f.Stream]; s != nil {
				s.replied = true
			}
		} else {
			c.lastOwn = f.Stream
			c.streams[f.Stream] = newStream(true)
		}
		return
	}
	s := c.streams[f.Stream]
	if s == nil {
		return
	}
	switch f.Type {
	case TypeData:
		s.sendWindow = sat(s.sendWindow, uint64(len(f.Payload)))
		s.sent += uint64(len(f.Payload))
	case TypeWindow:
		inc := uint64(f.WindowIncrement())
		s.recvWindow += inc
		s.credited += inc
	case TypeClose:
		s.ownClosed = true
		if s.peerClosed {
			delete(c.streams, f.Stream)
		}
	case TypeReset:
		delete(c.streams, f.Stream)
	}
}

// JSONObject parses a JSON object payload: one object, nesting at most 32 deep, checked before parsing.
func JSONObject(b []byte) (map[string]any, bool) {
	if !utf8.Valid(b) {
		return nil, false
	}
	if d, ok := jsonDepth(b); !ok || d > 32 {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, false
	}
	if dec.More() {
		return nil, false
	}
	return m, true
}

func jsonDepth(b []byte) (int, bool) {
	depth, max, inStr, esc := 0, 0, false, false
	for _, c := range b {
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > max {
				max = depth
			}
		case '}', ']':
			if depth == 0 {
				return 0, false
			}
			depth--
		}
	}
	return max, true
}

func isOne(n json.Number) bool {
	f, err := n.Float64()
	return err == nil && f == 1
}

func code(b []byte) (string, bool) {
	m, ok := JSONObject(b)
	if !ok {
		return "", false
	}
	s, ok := m["code"].(string)
	return s, ok
}

// Recv checks a frame the peer sent and returns what this side must do. An error ends the connection.
func (c *Conn) Recv(f *Frame) (Action, error) {
	none := Action{}
	if !c.helloSeen {
		if f.Stream != 0 || f.Type != TypeOpen || f.Flags != 0 {
			return none, protoErr("first frame is not a hello")
		}
		h, ok := JSONObject(f.Payload)
		if !ok {
			return none, protoErr("hello is not a JSON object")
		}
		if v, _ := h["mux"].(json.Number); !isOne(v) {
			return none, &Error{"unsupported_version", "mux is not 1"}
		}
		c.helloSeen = true
		return none, nil
	}
	if f.Stream == 0 {
		switch {
		case f.Type == TypeOpen:
			return none, protoErr("second hello")
		case f.Type == TypeReset:
			cd, ok := code(f.Payload)
			if !ok {
				return none, protoErr("reset without a code")
			}
			return Action{Kind: ActClosed, Code: cd}, nil
		case f.Type == TypePing && f.Flags&FlagACK == 0:
			a := Action{Kind: ActPong}
			copy(a.Ping[:], f.Payload)
			return a, nil
		}
		return none, nil
	}
	id := f.Stream
	if f.Type == TypeOpen && f.Flags&FlagReply == 0 {
		if !c.peerOpens(id) {
			return none, protoErr("open with the wrong parity")
		}
		if id <= c.lastPeer {
			return none, protoErr("stream ID did not grow")
		}
		c.lastPeer = id
		if len(c.streams) >= MaxStreams {
			return Action{Kind: ActReset, Stream: id, Code: "too_many_streams"}, nil
		}
		m, ok := JSONObject(f.Payload)
		op, isStr := m["op"].(string)
		if !ok || !isStr {
			return Action{Kind: ActReset, Stream: id, Code: "bad_request"}, nil
		}
		if c.role == Host || !slices.Contains(GuestOps, op) {
			return Action{Kind: ActReset, Stream: id, Code: "unknown_op"}, nil
		}
		c.streams[id] = newStream(false)
		return none, nil
	}
	if !c.known(id) {
		return none, protoErr("frame for a stream never opened")
	}
	s := c.streams[id]
	if s == nil {
		return none, nil // late frame for a stream this side already freed
	}
	if s.peerClosed && f.Type != TypeReset {
		return none, protoErr("frame after the peer's close")
	}
	if s.ownClosed && (f.Type == TypeData || f.Type == TypeWindow) {
		return none, nil
	}
	switch f.Type {
	case TypeOpen:
		if !s.own {
			return none, protoErr("reply on a stream the peer opened")
		}
		if s.replied {
			return none, protoErr("second reply")
		}
		if _, ok := JSONObject(f.Payload); !ok {
			return none, protoErr("reply is not a JSON object")
		}
		s.replied = true
	case TypeData:
		n := uint64(len(f.Payload))
		if s.peerFIN {
			return none, protoErr("data after FIN")
		}
		if s.own && !s.replied {
			return none, protoErr("data before the reply")
		}
		if f.Flags&FlagStderr != 0 && c.role == Guest {
			return none, protoErr("STDERR from the host")
		}
		if n > s.recvWindow {
			return none, &Error{"flow_control", "data beyond the window"}
		}
		total := c.OutstandingIn() - sat(s.received, s.credited) + sat(s.received+n, s.credited)
		if total > MaxBuffered {
			return none, &Error{"flow_control", "more than 64 MiB outstanding on the connection"}
		}
		s.received += n
		s.recvWindow -= n
		if f.Flags&FlagFIN != 0 {
			s.peerFIN = true
		}
	case TypeWindow:
		inc := uint64(f.WindowIncrement())
		if s.sendWindow+inc > MaxWindow {
			return none, &Error{"flow_control", "window above 2^31-1"}
		}
		s.sendWindow += inc
		s.creditIn += inc
	case TypeClose:
		if len(f.Payload) > 0 {
			if _, ok := JSONObject(f.Payload); !ok {
				return none, protoErr("close is not a JSON object")
			}
		}
		s.peerClosed = true
		if s.ownClosed {
			delete(c.streams, id)
			return none, nil
		}
		return Action{Kind: ActClose, Stream: id}, nil
	case TypeReset:
		if _, ok := code(f.Payload); !ok {
			return none, protoErr("reset without a code")
		}
		delete(c.streams, id)
	}
	return none, nil
}

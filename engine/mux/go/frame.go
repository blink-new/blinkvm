// Package mux is the host side of mux v1 (engine/mux/SPEC.md): frame parsing and encoding and the connection state
// that enforces every rule a receiver checks. It does no I/O; the host daemon's client drives it. It moves to
// host/internal/mux once the host daemon's code is on main.
package mux

import (
	"encoding/binary"
	"fmt"
)

const (
	HeaderSize = 12
	MaxPayload = 1 << 20
	MaxJSON    = 64 << 10

	FlagReply  = 0x01
	FlagFIN    = 0x01
	FlagStderr = 0x02
	FlagACK    = 0x01
)

// Type is a frame type.
type Type uint8

const (
	TypeOpen   Type = 1
	TypeData   Type = 2
	TypeWindow Type = 3
	TypeClose  Type = 4
	TypeReset  Type = 5
	TypePing   Type = 6
)

var typeNames = map[Type]string{TypeOpen: "open", TypeData: "data", TypeWindow: "window", TypeClose: "close", TypeReset: "reset", TypePing: "ping"}

func (t Type) String() string { return typeNames[t] }

func (t Type) allowedFlags() uint8 {
	switch t {
	case TypeOpen:
		return FlagReply
	case TypeData:
		return FlagFIN | FlagStderr
	case TypePing:
		return FlagACK
	}
	return 0
}

func (t Type) carriesJSON() bool { return t == TypeOpen || t == TypeClose || t == TypeReset }

// Error is a connection error: the connection ends with a reset on stream 0 carrying Code.
type Error struct {
	Code   string
	Reason string
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Reason) }

func protoErr(reason string) *Error { return &Error{"protocol_error", reason} }

// Frame is one parsed frame; Payload aliases the input buffer.
type Frame struct {
	Stream  uint32
	Type    Type
	Flags   uint8
	Payload []byte
}

// WindowIncrement is a window frame's increment.
func (f *Frame) WindowIncrement() uint32 { return binary.LittleEndian.Uint32(f.Payload) }

// Parse reads one frame from the start of buf. It returns the frame and the bytes used, or n == 0 when more bytes
// are needed. A header that breaks a stateless rule is an error as soon as its 12 bytes are present.
func Parse(buf []byte) (f Frame, n int, err error) {
	if len(buf) < HeaderSize {
		return f, 0, nil
	}
	f.Stream = binary.LittleEndian.Uint32(buf[0:4])
	f.Type = Type(buf[4])
	f.Flags = buf[5]
	reserved := binary.LittleEndian.Uint16(buf[6:8])
	length := binary.LittleEndian.Uint32(buf[8:12])
	if _, ok := typeNames[f.Type]; !ok {
		return f, 0, protoErr("unknown frame type")
	}
	if reserved != 0 {
		return f, 0, protoErr("reserved bits set")
	}
	if f.Flags&^f.Type.allowedFlags() != 0 {
		return f, 0, protoErr("undefined flag bits")
	}
	if length > MaxPayload || (f.Type.carriesJSON() && length > MaxJSON) {
		return f, 0, &Error{"frame_too_large", fmt.Sprintf("length %d", length)}
	}
	if f.Stream == 0 && (f.Type == TypeData || f.Type == TypeWindow || f.Type == TypeClose) {
		return f, 0, protoErr("data, window or close on stream 0")
	}
	if f.Stream != 0 && f.Type == TypePing {
		return f, 0, protoErr("ping off stream 0")
	}
	if f.Type == TypeWindow && length != 4 {
		return f, 0, protoErr("window payload is not 4 bytes")
	}
	if f.Type == TypePing && length != 8 {
		return f, 0, protoErr("ping payload is not 8 bytes")
	}
	if len(buf) < HeaderSize+int(length) {
		return f, 0, nil
	}
	f.Payload = buf[HeaderSize : HeaderSize+int(length)]
	if f.Type == TypeWindow && f.WindowIncrement() == 0 {
		return f, 0, protoErr("window of 0")
	}
	return f, HeaderSize + int(length), nil
}

// AppendFrame appends an encoded frame to out.
func AppendFrame(out []byte, stream uint32, t Type, flags uint8, payload []byte) []byte {
	var h [HeaderSize]byte
	binary.LittleEndian.PutUint32(h[0:4], stream)
	h[4] = byte(t)
	h[5] = flags
	binary.LittleEndian.PutUint32(h[8:12], uint32(len(payload)))
	return append(append(out, h[:]...), payload...)
}

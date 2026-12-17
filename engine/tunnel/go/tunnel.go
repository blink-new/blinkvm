// Package tunnel carries HTTP requests and WebSocket sessions from the controller to the host agent over the one
// WebSocket the agent dials out. The agent needs no inbound port for the relay, and the controller needs no cloud API
// call per request.
//
// Text messages are JSON control frames; binary messages are data frames: one kind byte, a big-endian uint32 stream
// id, then the payload.
//
//	controller → agent  {"t":"req","s":7,"m":"POST","p":"/exec?stream=1","h":{...},"ws":false}
//	controller → agent  [1][7][request body bytes]...    {"t":"end","s":7}
//	agent → controller  {"t":"res","s":7,"st":200,"h":{...}}
//	agent → controller  [2][7][response body bytes]...   {"t":"end","s":7}
//	either way          {"t":"cancel","s":7}             {"t":"err","s":7,"e":"..."}
//	WebSocket streams   [3][s][text message] / [4][s][binary message] in both directions after a 101 "res".
//
// A "req" from the controller's own calls carries "i":true; the agent serves its internal paths (/_host/..., the
// guest's /_...) only on those. A "req" may carry a response window "w" (bytes): the agent then keeps at most that many
// response bytes unacknowledged, and the controller sends {"t":"ack","s":7,"n":<bytes>} as its client reads them.
package tunnel

import (
	"encoding/binary"
	"errors"
)

const (
	KindReqBody  byte = 1
	KindResBody  byte = 2
	KindWSText   byte = 3
	KindWSBinary byte = 4
)

// Control is a text frame.
type Control struct {
	T  string            `json:"t"`
	S  uint32            `json:"s,omitempty"`
	M  string            `json:"m,omitempty"`
	P  string            `json:"p,omitempty"`
	H  map[string]string `json:"h,omitempty"`
	WS bool              `json:"ws,omitempty"`
	St int               `json:"st,omitempty"`
	E  string            `json:"e,omitempty"`
	// I marks the controller's own calls, which may reach internal paths.
	I bool `json:"i,omitempty"`
	// W is the response window of a "req", in bytes; 0 means none (an older controller).
	W int64 `json:"w,omitempty"`
	// N is the number of response bytes an "ack" returns to the window.
	N int64 `json:"n,omitempty"`
	// C is a "res"'s Set-Cookie values, one each: unlike other fields they cannot be joined into one. H keeps the first
	// too, for a controller that does not read C.
	C []string `json:"c,omitempty"`
	// B carries a base64-encoded inline body on a "req" or "res" frame (at most 64 KiB) when the whole body fits in one
	// control frame, avoiding separate data, end, and ack frames on small RPCs.
	B string `json:"b,omitempty"`
	// Fin marks a "req" or "res" frame whose body is complete (including empty when B is omitted): no data or "end"
	// frames follow, and no body "ack" is expected.
	Fin bool `json:"fin,omitempty"`
	// In is set on a "req" by a controller that accepts inline "res" frames (B and Fin).
	In bool `json:"in,omitempty"`
}

// Frame builds a data frame.
func Frame(kind byte, stream uint32, payload []byte) []byte {
	b := make([]byte, 5+len(payload))
	b[0] = kind
	binary.BigEndian.PutUint32(b[1:5], stream)
	copy(b[5:], payload)
	return b
}

// Parse splits a data frame.
func Parse(b []byte) (byte, uint32, []byte, error) {
	if len(b) < 5 {
		return 0, 0, nil, errors.New("short frame")
	}
	return b[0], binary.BigEndian.Uint32(b[1:5]), b[5:], nil
}

package mux

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func load(t testing.TB, name string) map[string]any {
	b, err := os.ReadFile("../vectors/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// vecBytes decodes the vectors' byte representation: a hex string, or {hex, fill, count, tail}.
func vecBytes(t testing.TB, v any) []byte {
	switch x := v.(type) {
	case string:
		b, err := hex.DecodeString(x)
		if err != nil {
			t.Fatal(err)
		}
		return b
	case map[string]any:
		b := vecBytes(t, x["hex"])
		fill := vecBytes(t, x["fill"])[0]
		for range int(x["count"].(float64)) {
			b = append(b, fill)
		}
		return append(b, vecBytes(t, x["tail"])...)
	}
	t.Fatalf("bad bytes %v", v)
	return nil
}

func TestFrames(t *testing.T) {
	v := load(t, "frames.json")
	for _, e := range v["valid"].([]any) {
		m := e.(map[string]any)
		raw := vecBytes(t, m["bytes"])
		f, n, err := Parse(raw)
		want := m["frame"].(map[string]any)
		if err != nil || n != len(raw) {
			t.Fatalf("%v: n=%d err=%v", m["name"], n, err)
		}
		if float64(f.Stream) != want["stream"].(float64) || f.Type.String() != want["type"] ||
			float64(f.Flags) != want["flags"].(float64) || float64(len(f.Payload)) != want["payloadLength"].(float64) {
			t.Fatalf("%v: decoded %+v", m["name"], f)
		}
		if again := AppendFrame(nil, f.Stream, f.Type, f.Flags, f.Payload); string(again) != string(raw) {
			t.Fatalf("%v: re-encode differs", m["name"])
		}
	}
	for _, e := range v["invalid"].([]any) {
		m := e.(map[string]any)
		_, _, err := Parse(vecBytes(t, m["bytes"]))
		if me, ok := err.(*Error); !ok || me.Code != m["error"] {
			t.Fatalf("%v: got %v, want %v", m["name"], err, m["error"])
		}
	}
	for _, e := range v["incomplete"].([]any) {
		m := e.(map[string]any)
		if _, n, err := Parse(vecBytes(t, m["bytes"])); n != 0 || err != nil {
			t.Fatalf("%v: n=%d err=%v", m["name"], n, err)
		}
	}
}

func actionJSON(a Action) any {
	var x any
	switch a.Kind {
	case ActNone:
		x = []any{}
	case ActReset:
		x = []any{map[string]any{"reset": map[string]any{"stream": a.Stream, "code": a.Code}}}
	case ActClose:
		x = []any{map[string]any{"close": a.Stream}}
	case ActPong:
		x = []any{map[string]any{"pong": hex.EncodeToString(a.Ping[:])}}
	case ActClosed:
		x = []any{map[string]any{"closed": a.Code}}
	}
	return normal(x)
}

// normal round-trips through JSON so numbers compare as float64.
func normal(x any) any {
	b, _ := json.Marshal(x)
	var y any
	_ = json.Unmarshal(b, &y)
	return y
}

func TestSequences(t *testing.T) {
	v := load(t, "sessions.json")
	steps := 0
	for _, q := range v["sequences"].([]any) {
		seq := q.(map[string]any)
		role := Guest
		if seq["role"] == "host" {
			role = Host
		}
		c := NewConn(role)
		for i, st := range seq["steps"].([]any) {
			step := st.(map[string]any)
			src, isSend := step["send"]
			if !isSend {
				src = step["recv"]
			}
			raw := vecBytes(t, src)
			base := binary.LittleEndian.Uint32(raw)
			repeat := 1
			if r, ok := step["repeat"].(float64); ok {
				repeat = int(r)
			}
			for k := range repeat {
				binary.LittleEndian.PutUint32(raw, base+2*uint32(k))
				steps++
				f, _, err := Parse(raw)
				var got any
				if err != nil {
					got = normal([]any{map[string]any{"error": err.(*Error).Code}})
				} else if isSend {
					c.Sent(&f)
					continue
				} else if a, err := c.Recv(&f); err != nil {
					got = normal([]any{map[string]any{"error": err.(*Error).Code}})
				} else {
					got = actionJSON(a)
				}
				if !reflect.DeepEqual(got, step["expect"]) {
					t.Fatalf("sequence %q step %d copy %d: got %v, want %v", seq["name"], i, k, got, step["expect"])
				}
			}
		}
	}
	if steps < 5000 {
		t.Fatalf("ran %d steps", steps)
	}
}

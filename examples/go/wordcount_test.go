package wordcount

import "testing"

func TestCount(t *testing.T) {
	got := Count("The cat saw the other cat. The end!")
	want := map[string]int{"the": 3, "cat": 2, "saw": 1, "other": 1, "end": 1}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%q: got %d, want %d", k, got[k], v)
		}
	}
}

func TestCountParallel(t *testing.T) {
	t.Parallel()
	if n := len(Count("")); n != 0 {
		t.Fatalf("empty text: got %d words", n)
	}
}

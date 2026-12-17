package stored

import "testing"

// The key id both sides compute (the controller's SandboxKeys object, PR 615, checks the same vector).
func TestAKeyIDIsTheSharedVector(t *testing.T) {
	var secret [32]byte
	for i := range secret {
		secret[i] = 0x01
	}
	if got := KidOf(secret); got != "955bdacebb26fd68" {
		t.Fatalf("KidOf(32 × 0x01) = %s, want 955bdacebb26fd68", got)
	}
	if k := NewKey("s1", 3, secret); k.String() != "key 955bdacebb26fd68" || k.line() != "955bdacebb26fd68 "+
		"0101010101010101010101010101010101010101010101010101010101010101\n" {
		t.Fatalf("a key shows as %q and goes to blink-store as %q", k.String(), k.line())
	}
}

// A fork holds copies of its parent's keys, at the parent's epochs: they are taken, and its uploads use its own key.
func TestAForkTakesItsParentsKeysAndUploadsUnderItsOwn(t *testing.T) {
	s, err := newStoredT(t, Options{HostID: "h1", Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	key := func(sb string, epoch int64, b byte) Key {
		var secret [32]byte
		for i := range secret {
			secret[i] = b
		}
		return NewKey(sb, epoch, secret)
	}
	own, p1, p2 := key("child", 1, 1), key("parent", 1, 2), key("parent", 2, 3)
	r := Ref{Team: "t", ID: "child"}
	if err := s.SetKeys(r, 1, []Key{p1, own, p2}); err != nil {
		t.Fatalf("a fork's keys were refused: %v", err)
	}
	if got := len(s.heldKeys("child")); got != 3 {
		t.Fatalf("the fork holds %d keys, want 3", got)
	}
	k, err := s.uploadKey(t.Context(), &state{Ref: r, Epoch: 1})
	if err != nil || k.Kid != own.Kid {
		t.Fatalf("the fork uploads under %v (%v), want its own %s", k, err, own.Kid)
	}
	// One of its own keys above the message's epoch is still refused.
	if err := s.SetKeys(r, 1, []Key{key("child", 2, 4)}); err == nil {
		t.Fatal("an own key above the message's epoch was taken")
	}
}

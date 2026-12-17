package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/blink-new/blinkvm/host/internal/control"
)

// TestHelloStoredBucket checks the hello names the stored bucket and its region only with the store, and the region
// only when the configuration names one (the controller then takes the host's own region).
func TestHelloStoredBucket(t *testing.T) {
	c := ServeConfig{SandboxAPI: &SandboxAPIConfig{Stored: &StoredConfig{Bucket: " example-stored-state ", Region: "eu-central-1"}}}
	if got := helloStoredBucket(c, true); got != "example-stored-state" {
		t.Fatalf("bucket %q", got)
	}
	if got := helloStoredBucketRegion(c, true); got != "eu-central-1" {
		t.Fatalf("region %q", got)
	}
	if helloStoredBucket(c, false) != "" || helloStoredBucketRegion(c, false) != "" {
		t.Fatal("a host without the store named its bucket")
	}
	noRegion := ServeConfig{SandboxAPI: &SandboxAPIConfig{Stored: &StoredConfig{Bucket: "b"}}}
	if helloStoredBucketRegion(noRegion, true) != "" {
		t.Fatal("a bucket with no configured region named one")
	}
	none := ServeConfig{SandboxAPI: &SandboxAPIConfig{}}
	if helloStoredBucket(none, true) != "" || helloStoredBucketRegion(none, true) != "" {
		t.Fatal("no stored config named a bucket")
	}
	b, err := json.Marshal(control.Msg{Type: "hello", StoredState: true, StoredBucket: helloStoredBucket(c, true), StoredBucketRegion: helloStoredBucketRegion(c, true)})
	if err != nil || !strings.Contains(string(b), `"storedBucket":"example-stored-state","storedBucketRegion":"eu-central-1"`) {
		t.Fatalf("hello on the wire: %s %v", b, err)
	}
	b, _ = json.Marshal(control.Msg{Type: "hello"})
	if strings.Contains(string(b), "storedBucket") {
		t.Fatalf("empty fields on the wire: %s", b)
	}
}

package host

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// A build's saved image over one upload's limit goes up in the parts the controller started, and their ETags come back
// for it to complete; without parts (a controller from before them) the archive goes up in one PUT, as it did.
func TestABuildArchiveOverOneUploadsLimitGoesUpInParts(t *testing.T) {
	srv, got := fakeBucket(t, 1000)
	f, err := os.CreateTemp(t.TempDir(), "image")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(bytes.Repeat([]byte("x"), 2500)); err != nil {
		t.Fatal(err)
	}
	urls := make([]string, 4)
	for i := range urls {
		urls[i] = fmt.Sprintf("%s/image?partNumber=%d&uploadId=u", srv.URL, i+1)
	}
	etags, err := uploadArchive(context.Background(), f, 2500, srv.URL+"/one", &UploadParts{Size: 1000, URLs: urls})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(etags, ",") != `"etag-1","etag-2","etag-3"` {
		t.Fatalf("etags %v", etags)
	}
	sizes := map[string]int{}
	got.Range(func(k, v any) bool {
		sizes[k.(string)] = v.(int)
		return true
	})
	if fmt.Sprint(sizes) != "map[1:1000 2:1000 3:500]" {
		t.Fatalf("parts sent %v", sizes)
	}
	// One PUT (the HTTP client closes the file it sends) is refused over the bucket's limit.
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := uploadArchive(context.Background(), f, 2500, srv.URL+"/one", nil); err == nil {
		t.Fatal("one PUT over the bucket's limit should fail")
	}

	small, err := os.CreateTemp(t.TempDir(), "small")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := small.Write(bytes.Repeat([]byte("y"), 600)); err != nil {
		t.Fatal(err)
	}
	if _, err := small.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	etags, err = uploadArchive(context.Background(), small, 600, srv.URL+"/one", nil)
	if err != nil || etags != nil {
		t.Fatalf("one PUT under the limit: etags %v, err %v", etags, err)
	}
}

// A build that names parts with no size or no URL is refused before anything is built.
func TestABuildRefusesPartsItCannotUse(t *testing.T) {
	for _, parts := range []string{`{"size":0,"urls":["https://x"]}`, `{"size":1000,"urls":[]}`} {
		for _, field := range []string{"uploadParts", "rootfsUploadParts"} {
			body := fmt.Sprintf(`{"tag":"t:1","uploadUrl":"https://x","dockerfile":"FROM scratch","%s":%s}`, field, parts)
			w := httptest.NewRecorder()
			(&Host{}).handleBuild(w, httptest.NewRequest(http.MethodPost, "/_host/build", strings.NewReader(body)))
			if w.Code != 400 || !strings.Contains(w.Body.String(), "at least one URL") {
				t.Fatalf("%s %s: %d %s", field, parts, w.Code, w.Body.String())
			}
		}
	}
}

// A build asks its root filesystem for 0 (the script's default) to 65536 MiB free (a host's whole 64 GiB disk).
func TestABuildRefusesRootfsFreeSpaceOutOfRange(t *testing.T) {
	for _, free := range []string{"-1", "65537"} {
		body := `{"tag":"t:1","uploadUrl":"https://x","dockerfile":"FROM scratch","rootfsUploadUrl":"https://r","rootfsFreeMiB":` + free + `}`
		w := httptest.NewRecorder()
		(&Host{}).handleBuild(w, httptest.NewRequest(http.MethodPost, "/_host/build", strings.NewReader(body)))
		if w.Code != 400 || !strings.Contains(w.Body.String(), "rootfsFreeMiB must be 0 to 65536") {
			t.Fatalf("%s: %d %s", free, w.Code, w.Body.String())
		}
	}
}

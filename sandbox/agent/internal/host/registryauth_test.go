package host

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A build's registry credentials become a Docker configuration of its own: a directory only its owner reads, a file
// only its owner reads, Docker Hub under Docker's own key and every other registry under its host.
func TestRegistryCredentialsBecomeADockerConfigOfTheBuildsOwn(t *testing.T) {
	dir, err := writeDockerConfig(t.TempDir(), []RegistryCred{
		{Server: "docker.io", Username: "hubuser", Password: "hub-secret"},
		{Server: "ghcr.io", Username: "octo", Password: "ghp_secret"},
		{Server: "registry.example.com:5000", Username: "AWS", Password: "a:b:c"},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v, err %v", st.Mode().Perm(), err)
	}
	cfg := filepath.Join(dir, "config.json")
	fst, err := os.Stat(cfg)
	if err != nil || fst.Mode().Perm() != 0o600 {
		t.Fatalf("config mode %v, err %v", fst.Mode().Perm(), err)
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Auths map[string]struct {
			Auth string `json:"auth"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		dockerHubKey:                "hubuser:hub-secret",
		"ghcr.io":                   "octo:ghp_secret",
		"registry.example.com:5000": "AWS:a:b:c",
	}
	if len(got.Auths) != len(want) {
		t.Fatalf("auths %v", got.Auths)
	}
	for k, v := range want {
		dec, err := base64.StdEncoding.DecodeString(got.Auths[k].Auth)
		if err != nil || string(dec) != v {
			t.Fatalf("auth for %s: %q (%v)", k, dec, err)
		}
	}
}

// Docker Hub's other names keep their credentials under Docker's one key for it.
func TestDockerHubsNamesShareOneKey(t *testing.T) {
	for _, s := range []string{"docker.io", "index.docker.io", "registry-1.docker.io", "Docker.IO"} {
		if authKey(s) != dockerHubKey {
			t.Fatalf("%s -> %s", s, authKey(s))
		}
	}
	if authKey("123456789012.dkr.ecr.us-east-1.amazonaws.com") != "123456789012.dkr.ecr.us-east-1.amazonaws.com" {
		t.Fatal("an ECR host is its own key")
	}
}

// Credentials Docker could not use are refused, and the refusal names neither the username nor the password.
func TestUnusableRegistryCredentialsAreRefusedWithoutEchoingThem(t *testing.T) {
	many := make([]RegistryCred, maxRegistryCreds+1)
	for i := range many {
		many[i] = RegistryCred{Server: fmt.Sprintf("r%d.example.com", i), Username: "u", Password: "p"}
	}
	for _, creds := range [][]RegistryCred{
		{{Server: "https://ghcr.io", Username: "secret-user", Password: "secret-pass"}},
		{{Server: "ghcr.io/org", Username: "secret-user", Password: "secret-pass"}},
		{{Server: "", Username: "secret-user", Password: "secret-pass"}},
		{{Server: "ghcr.io", Username: "secret-user", Password: ""}},
		{{Server: "ghcr.io", Username: "", Password: "secret-pass"}},
		{{Server: "ghcr.io", Username: "secret:user", Password: "secret-pass"}},
		many,
	} {
		err := checkRegistryCreds(creds)
		if err == nil {
			t.Fatalf("accepted %v", creds[0].Server)
		}
		if strings.Contains(err.Error(), "secret-") {
			t.Fatalf("the refusal echoes a credential: %v", err)
		}
		if _, err := writeDockerConfig(t.TempDir(), creds); err == nil {
			t.Fatal("writeDockerConfig wrote unusable credentials")
		}
	}
	if err := checkRegistryCreds(nil); err != nil {
		t.Fatalf("no credentials: %v", err)
	}
}

// A build with unusable credentials is refused before anything is built, and the answer echoes none of them.
func TestABuildRefusesUnusableRegistryCredentials(t *testing.T) {
	body := `{"tag":"t:1","uploadUrl":"https://x","dockerfile":"FROM scratch","registryAuth":[{"server":"ghcr.io","username":"secret-user","password":""}]}`
	w := httptest.NewRecorder()
	(&Host{}).handleBuild(w, httptest.NewRequest(http.MethodPost, "/_host/build", strings.NewReader(body)))
	if w.Code != 400 || !strings.Contains(w.Body.String(), "username and password are required") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "secret-user") {
		t.Fatalf("the refusal echoes the username: %s", w.Body.String())
	}
}

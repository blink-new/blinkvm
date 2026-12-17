package host

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// A template build may pull private images (FROM, COPY --from) with the team's registry credentials, which the
// controller sends with the build (registryAuth). They go into a Docker client configuration of the build's own: a
// directory only root reads, named by DOCKER_CONFIG for the `docker build` alone and removed when the build ends. The
// Dockerfile's steps run in containers that never see it, and no credential is logged or put in the build's log.

// RegistryCred is one registry's credentials for a build: Docker uses the one whose server matches an image it pulls.
type RegistryCred struct {
	Server   string `json:"server"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// maxRegistryCreds bounds one build's credentials (the controller keeps at most 20 a team, plus one per build).
const maxRegistryCreds = 32

// registryServer is a registry's host and optional port, as an image reference names it.
var registryServer = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252}[A-Za-z0-9])?(:[0-9]{1,5})?$`)

// dockerHubKey is the key Docker's configuration keeps Docker Hub's credentials under.
const dockerHubKey = "https://index.docker.io/v1/"

// authKey is the key of a server's credentials in Docker's configuration: Docker Hub's own, else the server.
func authKey(server string) string {
	switch strings.ToLower(server) {
	case "docker.io", "index.docker.io", "registry-1.docker.io":
		return dockerHubKey
	}
	return server
}

// checkRegistryCreds refuses credentials Docker could not use, without naming any username or password.
func checkRegistryCreds(creds []RegistryCred) error {
	if len(creds) > maxRegistryCreds {
		return fmt.Errorf("at most %d registry credentials a build", maxRegistryCreds)
	}
	for i, c := range creds {
		if !registryServer.MatchString(c.Server) {
			return fmt.Errorf("registryAuth[%d]: server must be a registry host, such as ghcr.io", i)
		}
		if c.Username == "" || c.Password == "" {
			return fmt.Errorf("registryAuth[%d] (%s): username and password are required", i, c.Server)
		}
		if strings.ContainsAny(c.Username, ":\n\x00") {
			return fmt.Errorf("registryAuth[%d] (%s): the username holds a colon or a line break", i, c.Server)
		}
	}
	return nil
}

// writeDockerConfig writes a Docker client configuration holding creds into a new directory of root's alone under
// parent, and returns it; the caller removes it. The machine's own CLI plugins (buildx) stay reachable from it.
func writeDockerConfig(parent string, creds []RegistryCred) (string, error) {
	if err := checkRegistryCreds(creds); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(parent, "odr-registry-*")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(dir)
		}
	}()
	if err := os.Chmod(dir, 0o700); err != nil {
		return "", err
	}
	type entry struct {
		Auth string `json:"auth"`
	}
	auths := map[string]entry{}
	for _, c := range creds {
		auths[authKey(c.Server)] = entry{Auth: base64.StdEncoding.EncodeToString([]byte(c.Username + ":" + c.Password))}
	}
	body, err := json.Marshal(map[string]any{"auths": auths})
	if err != nil {
		return "", errors.New("the registry credentials could not be written")
	}
	f, err := os.OpenFile(filepath.Join(dir, "config.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	// A plugin installed in the user's own configuration (not the system's cli-plugins) is found from here too.
	if home, err := os.UserHomeDir(); err == nil {
		if plugins := filepath.Join(home, ".docker", "cli-plugins"); isDir(plugins) {
			_ = os.Symlink(plugins, filepath.Join(dir, "cli-plugins"))
		}
	}
	ok = true
	return dir, nil
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// registryConfigParent is where a build's Docker configuration goes: /run (memory, root's) when it is there, else the
// system's temporary directory.
func registryConfigParent() string {
	if isDir("/run") {
		return "/run"
	}
	return ""
}

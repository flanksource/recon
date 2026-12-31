// Package gittest serves local git repositories to code under test as if they were
// on GitHub or behind a password.
package gittest

import (
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	. "github.com/onsi/ginkgo/v2" //nolint:staticcheck // the suites dot-import it too
	. "github.com/onsi/gomega"    //nolint:staticcheck // the suites dot-import it too
)

// Git runs git in dir and returns what it printed.
func Git(dir string, args ...string) string {
	GinkgoHelper()
	command := exec.Command("git", append([]string{"-c", "user.name=acme", "-c", "user.email=acme@example.com",
		"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
	command.Dir = dir
	output, err := command.CombinedOutput()
	Expect(err).ToNot(HaveOccurred(), string(output))
	return strings.TrimSpace(string(output))
}

// Commit writes files to the repository at dir, creating it when it is not there, and
// returns the commit holding them.
func Commit(dir string, files map[string]string) string {
	GinkgoHelper()
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		Expect(os.MkdirAll(dir, 0o755)).To(Succeed())
		Git(dir, "init", "--quiet", "--initial-branch=main")
	}
	for name, content := range files {
		path := filepath.Join(dir, name)
		Expect(os.MkdirAll(filepath.Dir(path), 0o755)).To(Succeed())
		Expect(os.WriteFile(path, []byte(content), 0o600)).To(Succeed())
	}
	Git(dir, "add", ".")
	Git(dir, "commit", "--quiet", "--allow-empty", "-m", "change")
	return Git(dir, "rev-parse", "HEAD")
}

// GitHub puts an ssh first on PATH that serves git@github.com:owner/name.git from
// owner/name in the directory it returns. It answers for no other host.
func GitHub() string {
	GinkgoHelper()
	root, bin, home := GinkgoT().TempDir(), GinkgoT().TempDir(), GinkgoT().TempDir()
	// ssh is run as: ssh [options] git@github.com "git-upload-pack 'owner/name.git'"
	script := `#!/bin/sh
for command; do :; done
case "$*" in *"git@github.com $command") ;; *) echo "unexpected ssh $*" >&2; exit 9 ;; esac
path="${command#*\'}"
exec git upload-pack "` + root + `/${path%.git\'}"
`
	Expect(os.WriteFile(filepath.Join(bin, "ssh"), []byte(script), 0o755)).To(Succeed())
	Expect(os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)).To(Succeed())
	Expect(os.WriteFile(filepath.Join(home, ".ssh", "known_hosts"), nil, 0o600)).To(Succeed())
	GinkgoT().Setenv("HOME", home)
	GinkgoT().Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return root
}

// Private serves the repositories below root over HTTP to one user, and to nobody else.
func Private(root, user, password string) *httptest.Server {
	GinkgoHelper()
	executable, err := exec.LookPath("git")
	Expect(err).ToNot(HaveOccurred())
	backend := &cgi.Handler{Path: executable, Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, given, ok := r.BasicAuth(); !ok || name != user || given != password {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, r)
	}))
	DeferCleanup(server.Close)
	return server
}

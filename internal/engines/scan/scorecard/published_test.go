package scorecard

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

const scoredCommit = "c2b667c58ff39ab579041490ef6ae595d6cc4acc"

type recorder struct {
	findings  []api.Finding
	resources []api.Resource
	stats     api.ScanStats
	logs      []string
}

func (r *recorder) Finding(finding api.Finding) error {
	r.findings = append(r.findings, finding)
	return nil
}

func (r *recorder) Resource(resource api.Resource) error {
	r.resources = append(r.resources, resource)
	return nil
}
func (r *recorder) Stats(stats api.ScanStats) { r.stats = stats }
func (r *recorder) Log(text string)           { r.logs = append(r.logs, text) }

func result(commit, checks string) string {
	return fmt.Sprintf(`{"date": "2026-12-28", "repo": {"name": "github.com/acme/api", "commit": %q}, "checks": [%s]}`, commit, checks)
}

func subject(id string, arguments map[string]any) engines.ProviderContext {
	return engines.ProviderContext{ID: id, Provider: repository.Provider, CredentialMode: api.CredentialAmbient, Arguments: arguments}
}

func engineAt(base string) Engine {
	return Engine{published: published{base: base, retryDelay: time.Millisecond}}
}

func runPublished(ctx context.Context, base string, config map[string]any, subjects ...engines.ProviderContext) (*recorder, error) {
	GinkgoHelper()
	// Published needs no token, so none may be there to help it.
	for _, name := range credentials {
		GinkgoT().Setenv(name, "")
	}
	dir := GinkgoT().TempDir()
	config["source"] = sourcePublished
	sink := &recorder{}
	err := engineAt(base).Run(ctx, engines.Run{
		Bin: "/does/not/exist", WorkDir: dir, Out: filepath.Join(dir, "findings.jsonl"), Config: config, ProviderContexts: subjects,
	}, sink)
	return sink, err
}

func serve(handler http.HandlerFunc) string {
	server := httptest.NewServer(handler)
	DeferCleanup(server.Close)
	return server.URL
}

var _ = Describe("reading a published scorecard", func() {
	api1 := subject("api", map[string]any{"repository": "https://github.com/acme/api.git"})

	It("reads it without a token or a binary, and says how old it is", func() {
		attempts := 0
		base := serve(func(w http.ResponseWriter, r *http.Request) {
			Expect(r.URL.Path).To(Equal("/projects/github.com/acme/api"))
			Expect(r.Header).ToNot(HaveKey("Authorization"))
			if attempts++; attempts == 1 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte(result(scoredCommit, `{"name": "License", "score": 10}, {"name": "SAST", "score": 0, "details": ["Warn: no SAST"]}`)))
		})
		sink, err := runPublished(context.Background(), base, map[string]any{"checks": []any{"License", "SAST", "CI-Tests"}}, api1)
		Expect(err).ToNot(HaveOccurred())

		Expect(sink.findings).To(HaveLen(1))
		Expect(sink.findings[0].CheckID).To(Equal("SAST"))
		Expect(sink.findings[0].Time).To(Equal(time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC).UnixMilli()))
		Expect(string(sink.findings[0].Evidences[0].Data)).To(MatchJSON(
			`{"source": "published", "date": "2026-12-28", "commit": "` + scoredCommit + `", "details": ["Warn: no SAST"]}`))
		Expect(sink.resources[0].Passed).To(Equal(api.StringList{"License"}))
		Expect(sink.stats).To(Equal(api.ScanStats{Hosts: 1, Matched: 1, Passed: 1, Errors: 1, Total: 3, Percent: 100, PassRecorded: true}))
		Expect(strings.Join(sink.logs, "\n")).To(And(
			ContainSubstring("from 2026-12-28, at commit "+scoredCommit), ContainSubstring("does not cover CI-Tests")))
	})

	It("asks for the commit a target pins, and refuses a result for another", func() {
		served := scoredCommit
		base := serve(func(w http.ResponseWriter, r *http.Request) {
			Expect(r.URL.Query().Get("commit")).To(Equal(scoredCommit))
			_, _ = w.Write([]byte(result(served, `{"name": "License", "score": 10}`)))
		})
		pinned := subject("api", map[string]any{"repository": "git@github.com:acme/api.git", "commit": scoredCommit})
		_, err := runPublished(context.Background(), base, map[string]any{}, pinned)
		Expect(err).ToNot(HaveOccurred())

		served = strings.Repeat("0", 40)
		_, err = runPublished(context.Background(), base, map[string]any{}, pinned)
		Expect(err).To(MatchError(ContainSubstring("is for commit " + served)))
	})

	DescribeTable("refuses a target it cannot answer for",
		func(arguments map[string]any, message string) {
			_, err := runPublished(context.Background(), "http://127.0.0.1:0", map[string]any{}, subject("api", arguments))
			Expect(err).To(MatchError(ContainSubstring(message)))
		},
		Entry("a branch", map[string]any{"repository": "https://github.com/acme/api", "branch": "main"}, "names a branch"),
		Entry("a tag", map[string]any{"repository": "https://github.com/acme/api", "tag": "v1"}, "names a tag"),
		Entry("a short commit", map[string]any{"repository": "https://github.com/acme/api", "commit": "abc123"}, "full 40-character commit"),
		Entry("another forge", map[string]any{"repository": "https://github.com.example.com/acme/api"}, "github.com repositories only"),
	)

	DescribeTable("fails on an answer that is not a result",
		func(status int, message string, attempts int) {
			seen := 0
			base := serve(func(w http.ResponseWriter, _ *http.Request) { seen++; w.WriteHeader(status) })
			_, err := runPublished(context.Background(), base, map[string]any{}, api1)
			Expect(err).To(MatchError(ContainSubstring(message)))
			Expect(seen).To(Equal(attempts))
		},
		Entry("not assessed", http.StatusNotFound, "no published scorecard exists for github.com/acme/api", 1),
		Entry("refused", http.StatusForbidden, "answered 403", 1),
		Entry("down", http.StatusServiceUnavailable, "answered 503", publishedAttempts),
	)

	It("stops retrying when the run is cancelled", func() {
		ctx, cancel := context.WithCancel(context.Background())
		base := serve(func(w http.ResponseWriter, _ *http.Request) { cancel(); w.WriteHeader(http.StatusBadGateway) })
		_, err := runPublished(ctx, base, map[string]any{}, api1)
		Expect(err).To(MatchError(context.Canceled))
	})

	It("does not vouch for a check that ran on only some of the repositories", func() {
		base := serve(func(w http.ResponseWriter, r *http.Request) {
			body := result(scoredCommit, `{"name": "License", "score": 0}, {"name": "SAST", "score": 0}`)
			if strings.HasSuffix(r.URL.Path, "/web") {
				body = strings.Replace(result(scoredCommit, `{"name": "License", "score": 0}, {"name": "SAST", "score": -1}`), "acme/api", "acme/web", 1)
			}
			_, _ = w.Write([]byte(body))
		})
		sink, err := runPublished(context.Background(), base, map[string]any{},
			api1, subject("web", map[string]any{"repository": "https://github.com/acme/web"}))
		Expect(err).ToNot(HaveOccurred())
		Expect(sink.findings).To(HaveLen(3))
		Expect(sink.stats.PassRecorded).To(BeFalse())
	})

	It("records the request it made", func() {
		Expect(engineAt("https://example.com").Command(engines.Run{
			Config: map[string]any{"source": sourcePublished}, ProviderContexts: []engines.ProviderContext{api1},
		})).To(Equal([]string{"curl", "--fail", "https://example.com/projects/github.com/acme/api"}))
	})
})

var _ = Describe("running scorecard locally", func() {
	It("never reads a published result when the local run fails", func() {
		asked := false
		base := serve(func(http.ResponseWriter, *http.Request) { asked = true })
		GinkgoT().Setenv(credentials[0], "placeholder")
		dir := GinkgoT().TempDir()
		err := engineAt(base).Run(context.Background(), engines.Run{
			Bin: "/usr/bin/false", WorkDir: dir, Out: filepath.Join(dir, "out"), Config: map[string]any{},
			ProviderContexts: []engines.ProviderContext{subject("api", map[string]any{"repository": "https://github.com/acme/api"})},
		}, &recorder{})
		Expect(err).To(MatchError(os.ErrNotExist))
		Expect(asked).To(BeFalse())
	})

	It("turns on the experimental check only when it is named", func() {
		Expect(environment(map[string]any{"checks": []any{"Webhooks"}})).To(Equal(map[string]string{"SCORECARD_EXPERIMENTAL": "1"}))
		Expect(environment(map[string]any{})).To(BeEmpty())
	})
})

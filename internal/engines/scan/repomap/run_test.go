package repomap

import (
	"context"
	"os"
	"path/filepath"

	"github.com/flanksource/commons-db/git"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan/repository"
	"github.com/flanksource/recon/internal/engines/scan/repository/gittest"
)

type recorder struct {
	findings  []api.Finding
	resources []api.Resource
	stats     api.ScanStats
	logs      []string
}

func (r *recorder) Finding(f api.Finding) error   { r.findings = append(r.findings, f); return nil }
func (r *recorder) Resource(s api.Resource) error { r.resources = append(r.resources, s); return nil }
func (r *recorder) Stats(s api.ScanStats)         { r.stats = s }
func (r *recorder) Log(text string)               { r.logs = append(r.logs, text) }

// tools is a binary directory holding a repomap that replays fixtures. It fails
// unless it finds the trivy beside it and runs outside the checkout.
func tools(report, facts, exit string) string {
	GinkgoHelper()
	dir := GinkgoT().TempDir()
	fixtures, err := filepath.Abs("testdata")
	Expect(err).ToNot(HaveOccurred())
	script := `#!/bin/sh
checkout="$2"; [ "$1" = deps ] && checkout="$3"
[ "$(command -v trivy)" = "` + dir + `/trivy" ] || { echo "wrong trivy" >&2; exit 9; }
[ "$GOWORK" = off ] && [ -f "$checkout/README" ] || { echo "wrong directory" >&2; exit 9; }
[ "$1" = facts ] && exec sed "s|checkout-acme-api|$checkout|g" "` + fixtures + `/` + facts + `"
sed "s|checkout-acme-api|$checkout|g" "` + fixtures + `/` + report + `"
exit ` + exit + "\n"
	for name, body := range map[string]string{"repomap": script, "trivy": "#!/bin/sh\nexit 1\n"} {
		Expect(os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755)).To(Succeed())
	}
	return dir
}

func runWith(bin string, scanner string) (engines.Run, *recorder, error) {
	GinkgoHelper()
	gittest.Commit(filepath.Join(gittest.GitHub(), "acme", "api"), map[string]string{"README": "acme"})
	dir, cache := GinkgoT().TempDir(), &git.Cache{Root: GinkgoT().TempDir()}
	run := engines.Run{
		Bin: filepath.Join(bin, "repomap"), WorkDir: dir, Out: filepath.Join(dir, "findings.jsonl"), GitCache: cache,
		Config: map[string]any{"provider": repository.Provider, "scanners": []any{scanImages, scanner}},
		ProviderContexts: []engines.ProviderContext{{
			ID: target.ID, Provider: repository.Provider, CredentialMode: api.CredentialAmbient,
			Arguments: map[string]any{"repository": "git@github.com:acme/api.git"},
		}},
	}
	sink := &recorder{}
	return run, sink, Engine{}.Run(context.Background(), run, sink)
}

var _ = Describe("running repomap", func() {
	BeforeEach(func() { GinkgoT().Setenv("GITHUB_TOKEN", "placeholder") })

	It("finishes with the images it could not scan counted as not run", func() {
		run, sink, err := runWith(tools("images-report.json", "images-facts.json", "1"), scanImages)
		Expect(err).ToNot(HaveOccurred())
		Expect(sink.stats).To(Equal(api.ScanStats{Hosts: 1, Matched: 1, Errors: 2, Total: 4, Percent: 100}))
		Expect(sink.findings).To(HaveLen(1))
		Expect(sink.findings[0].FindingInfo.Desc).To(ContainSubstring("- deploy/app.yaml:9 (Deployment/acme/api container/api)"))
		Expect(sink.resources).To(HaveLen(1))
		Expect(sink.logs).To(ContainElement(HavePrefix("not checked: ${BASE}")))
		Expect(filepath.Glob(filepath.Join(run.GitCache.Root, "v2", "*", "worktrees", "*"))).To(BeEmpty())
		Expect(filepath.Join(run.WorkDir, ReportFile(target.ID))).To(BeARegularFile())
	})

	It("keeps dependency findings and their lines", func() {
		_, sink, err := runWith(tools("dependencies-report.json", "dependencies-facts.json", "0"), scanDependencies)
		Expect(err).ToNot(HaveOccurred())
		Expect(sink.findings).To(HaveLen(2))
		Expect(sink.findings[1].MatchedAt).To(Equal("go.mod:7: github.com/acme/unused@v1.2.0"))
	})

	It("refuses a failure its report does not explain", func() {
		_, sink, err := runWith(tools("dependencies-report.json", "dependencies-facts.json", "2"), scanDependencies)
		Expect(err).To(MatchError(ContainSubstring("exited 2 and its report names no failure")))
		Expect(sink.resources).To(BeEmpty())
	})
})

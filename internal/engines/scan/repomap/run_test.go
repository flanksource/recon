package repomap

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan/repository"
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
[ "$(command -v trivy)" = "` + dir + `/trivy" ] || { echo "wrong trivy" >&2; exit 9; }
[ "$GOWORK" = off ] && [ -f checkout-acme-api/README ] || { echo "wrong directory" >&2; exit 9; }
[ "$1" = facts ] && exec cat "` + fixtures + `/` + facts + `"
cat "` + fixtures + `/` + report + `"
exit ` + exit + "\n"
	for name, body := range map[string]string{"repomap": script, "trivy": "#!/bin/sh\nexit 1\n"} {
		Expect(os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755)).To(Succeed())
	}
	return dir
}

// origin is a local repository git fetches in place of the GitHub one.
func origin() {
	GinkgoHelper()
	dir := GinkgoT().TempDir()
	Expect(os.WriteFile(filepath.Join(dir, "README"), []byte("acme\n"), 0o600)).To(Succeed())
	for _, args := range [][]string{
		{"init", "--quiet"}, {"add", "README"},
		{"-c", "user.name=acme", "-c", "user.email=acme@example.com", "-c", "commit.gpgsign=false",
			"-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", "first"},
	} {
		command := exec.Command("git", args...)
		command.Dir = dir
		output, err := command.CombinedOutput()
		Expect(err).ToNot(HaveOccurred(), string(output))
	}
	GinkgoT().Setenv("GIT_CONFIG_COUNT", "1")
	GinkgoT().Setenv("GIT_CONFIG_KEY_0", "url."+dir+".insteadOf")
	GinkgoT().Setenv("GIT_CONFIG_VALUE_0", "https://github.com/acme/api.git")
}

func runWith(bin string, scanner string) (engines.Run, *recorder, error) {
	GinkgoHelper()
	origin()
	dir := GinkgoT().TempDir()
	run := engines.Run{
		Bin: filepath.Join(bin, "repomap"), WorkDir: dir, Out: filepath.Join(dir, "findings.jsonl"),
		Config: map[string]any{"provider": repository.Provider, "scanners": []any{scanImages, scanner}},
		ProviderContexts: []engines.ProviderContext{{
			ID: target.ID, Provider: repository.Provider, CredentialMode: api.CredentialAmbient,
			Arguments: map[string]any{"repository": target.URL},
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
		Expect(filepath.Join(run.WorkDir, "checkout-acme-api")).ToNot(BeADirectory())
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

package scorecard

import (
	"os"
	"path/filepath"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

func TestScorecard(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "scorecard")
}

var target = repository.Target{ID: "commons", URL: "https://github.com/flanksource/commons.git"}

func write(body string) string {
	GinkgoHelper()
	path := filepath.Join(GinkgoT().TempDir(), "report.json")
	Expect(os.WriteFile(path, []byte(body), 0o600)).To(Succeed())
	return path
}

var _ = Describe("reading a scorecard report", func() {
	// The fixture is the report OpenSSF publishes for flanksource/commons, without
	// the per-check details.
	It("tells a pass, a finding and a check that did not run apart", func() {
		report, err := readReport(filepath.Join("testdata", "report.json"), target)
		Expect(err).ToNot(HaveOccurred())

		failed := map[string]api.Severity{}
		for _, finding := range report.findings {
			failed[finding.CheckID] = finding.SeverityLevel()
		}
		Expect(report.resource.Passed).To(ContainElements("Maintained", "Dependency-Update-Tool", "Dangerous-Workflow"))
		Expect(failed).To(HaveKeyWithValue("Code-Review", api.SeverityHigh))

		// Packaging scored -1. Calling it either way would claim somebody checked.
		Expect(report.resource.Passed).ToNot(ContainElement("Packaging"))
		Expect(failed).ToNot(HaveKey("Packaging"))
		Expect(report.notRun).To(BeNumerically(">", 0))
	})

	It("rates every check scorecard documents", func() {
		report, err := readReport(filepath.Join("testdata", "report.json"), target)
		Expect(err).ToNot(HaveOccurred())
		for _, finding := range report.findings {
			Expect(finding.SeverityLevel()).ToNot(Equal(api.SeverityUnknown), finding.CheckID)
		}
	})

	It("refuses a date it cannot read", func() {
		_, err := readReport(write(`{"date": "yesterday", "checks": [{"name": "License", "score": 1}]}`), target)
		Expect(err).To(MatchError(ContainSubstring("neither a timestamp nor a day")))
	})

	It("fails when no check could be evaluated, rather than reporting a clean repository", func() {
		_, err := readReport(write(`{"checks": [{"name": "License", "score": -1}]}`), target)
		Expect(err).To(MatchError(ContainSubstring("evaluated no check")))
	})
})

var _ = Describe("building a scorecard command line", func() {
	It("names the repository without its clone suffix", func() {
		args, err := argv(map[string]any{"checks": []any{"License", "SAST"}}, target, "/run/report.json")
		Expect(err).ToNot(HaveOccurred())
		Expect(args).To(Equal([]string{"--repo=https://github.com/flanksource/commons", "--format=json",
			"--show-details", "--output=/run/report.json", "--checks=License,SAST"}))
	})

	It("scores a commit, and refuses a branch it would silently ignore", func() {
		commit := target
		commit.RefKind, commit.Ref = "commit", "abc123"
		args, err := argv(nil, commit, "/run/report.json")
		Expect(err).ToNot(HaveOccurred())
		Expect(args).To(ContainElement("--commit=abc123"))

		commit.RefKind = "branch"
		_, err = argv(nil, commit, "/run/report.json")
		Expect(err).To(MatchError(ContainSubstring("names a branch")))
	})

	It("needs its binary unless the result is published", func() {
		Expect(Engine{}.NeedsBinary(map[string]any{})).To(BeTrue())
		Expect(Engine{}.NeedsBinary(map[string]any{"source": sourceLocal})).To(BeTrue())
		Expect(Engine{}.NeedsBinary(map[string]any{"source": sourcePublished})).To(BeFalse())
	})

	It("needs a token", func() {
		set := func(name string) func(string) (string, bool) {
			return func(key string) (string, bool) { return map[string]string{name: "x"}[key], key == name }
		}
		Expect(authenticated(set("GITHUB_AUTH_TOKEN"))).To(BeTrue())
		Expect(authenticated(set("HOME"))).To(BeFalse())
	})

	It("offers a published profile beside its default, and no other source", func() {
		engine, err := newEngine()
		Expect(err).ToNot(HaveOccurred())
		Expect(engine.Spec().Profiles[0].Name).To(Equal("published-score"))
		Expect(engine.Spec().ValidateConfig(engine.Spec().Profiles[0].Config)).To(Succeed())
		Expect(engine.Spec().ValidateConfig(map[string]any{"provider": repository.Provider, "source": "cached"})).ToNot(Succeed())
	})
})

package osvscanner

import (
	"os"
	"path/filepath"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

func TestOSVScanner(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "osv-scanner")
}

var target = repository.Target{ID: "acme-kopper", URL: "https://github.com/acme/kopper.git"}

// The fixture is real output: osv-scanner 2.8.1 over flanksource/kopper, cut down
// to two packages and to the fields recon reads.
func fixture() *parsed {
	GinkgoHelper()
	report, err := loadReport(filepath.Join("testdata", "repository-report.json"))
	Expect(err).ToNot(HaveOccurred())
	found, err := report.parse("/checkout", target, newLookups("", 0))
	Expect(err).ToNot(HaveOccurred())
	return found
}

func write(body string) string {
	GinkgoHelper()
	path := filepath.Join(GinkgoT().TempDir(), "report.json")
	Expect(os.WriteFile(path, []byte(body), 0o600)).To(Succeed())
	return path
}

var _ = Describe("reading an osv-scanner report", func() {
	It("reports one finding per advisory rather than one per database that published it", func() {
		found := []string{}
		for _, finding := range fixture().findings {
			found = append(found, finding.CheckID+" "+string(finding.SeverityLevel())+" "+finding.MatchedAt)
		}
		Expect(found).To(Equal([]string{
			"CVE-2026-62290 high go.mod: github.com/cert-manager/cert-manager@1.20.0",
			"CVE-2026-116587 high go.mod: github.com/go-jose/go-jose/v3@3.0.5",
			"CVE-2026-116585 medium go.mod: github.com/go-jose/go-jose/v3@3.0.5",
			"CVE-2026-116586 medium go.mod: github.com/go-jose/go-jose/v3@3.0.5",
			// No CVE was assigned and nobody rated it: unknown, not low.
			"GHSA-6mp9-8xrw-74r4 unknown go.mod: github.com/go-jose/go-jose/v3@3.0.5",
			"CVE-2026-62290 high tests/go.mod: github.com/cert-manager/cert-manager@1.20.0",
			"CVE-2026-116587 high tests/go.mod: github.com/go-jose/go-jose/v3@3.0.5",
			"CVE-2026-116585 medium tests/go.mod: github.com/go-jose/go-jose/v3@3.0.5",
			"CVE-2026-116586 medium tests/go.mod: github.com/go-jose/go-jose/v3@3.0.5",
			"GHSA-6mp9-8xrw-74r4 unknown tests/go.mod: github.com/go-jose/go-jose/v3@3.0.5",
		}))
	})

	It("records every other id the advisory is known by", func() {
		Expect(fixture().findings[0].Tags).To(ContainElements(
			"alias:GHSA-8rvj-mm4h-c258", "alias:GO-2026-6889", "package:github.com/cert-manager/cert-manager"))
		Expect(fixture().findings[0].Tags).ToNot(ContainElement("alias:CVE-2026-62290"))
	})

	It("files the finding against the repository's shared resource", func() {
		finding := fixture().findings[0]
		Expect(finding.Resources).To(Equal([]api.ResourceRef{repository.Resource(target.ID, target.URL).Ref()}))
		Expect(finding.Remediation.Desc).To(ContainSubstring("fixed in"))
	})

	It("tells a clean report from one it cannot read", func() {
		clean, err := loadReport(write(`{"results": []}`))
		Expect(err).ToNot(HaveOccurred())
		Expect(*clean.Results).To(BeEmpty())

		_, err = loadReport(write(`{"findings": []}`))
		Expect(err).To(MatchError(ContainSubstring("has no results")))
	})

	DescribeTable("rates an advisory no database rated from its CVSS score",
		func(score string, expected api.Severity) {
			Expect(group{MaxSeverity: score}.rating([]vulnerability{{}}).severity).To(Equal(expected))
		},
		Entry("critical", "9.0", api.SeverityCritical),
		Entry("high", "7.0", api.SeverityHigh),
		Entry("medium", "4.0", api.SeverityMedium),
		Entry("low", "3.9", api.SeverityLow),
		Entry("unscored", "", api.SeverityUnknown),
	)
})

var _ = Describe("building an osv-scanner command line", func() {
	It("accepts its own default profile", func() {
		engine, err := newEngine()
		Expect(err).ToNot(HaveOccurred())
		Expect(engine.Spec().ValidateConfig(engine.Spec().Defaults.Config)).To(Succeed())
	})

	It("renders the profile, the report and the checkout", func() {
		Expect(argv(map[string]any{"exclude": []any{"vendor", "g:**/testdata"}, "no-resolve": true}, "/run/report.json", "/run/checkout")).
			To(Equal([]string{"scan", "source", "--recursive", "--format", "json", "--output-file", "/run/report.json",
				"--allow-no-lockfiles", "--no-ignore", "--no-resolve", "--x-exclude", "vendor", "--x-exclude", "g:**/testdata", "/run/checkout"}))
	})

	It("keeps each target's checkout and report apart", func() {
		run := engines.Run{WorkDir: "/run"}
		Expect(checkoutDir(run, target)).To(Equal("/run/checkout-acme-kopper"))
		Expect(ReportFile("a/b")).To(Equal("osv-scanner-a_2fb.json"))
	})
})

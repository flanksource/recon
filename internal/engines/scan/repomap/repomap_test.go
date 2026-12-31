package repomap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan/repository"
	"github.com/flanksource/recon/internal/ocsf"
)

func TestRepomap(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "repomap")
}

var target = repository.Target{ID: "acme-api", URL: "https://github.com/acme/api.git"}

const checkout = "/run/checkout-acme-api"

func testdata(name string) string {
	GinkgoHelper()
	body, err := os.ReadFile(filepath.Join("testdata", name))
	Expect(err).ToNot(HaveOccurred())
	return string(body)
}

func read(report string, lines map[string]int) *parsed {
	GinkgoHelper()
	rows, err := readRows([]byte(report), checkout)
	Expect(err).ToNot(HaveOccurred())
	out, err := interpret(rows, located{lines: lines, indirect: map[string]bool{"go.mod\x00github.com/acme/unused": true}}, target)
	Expect(err).ToNot(HaveOccurred())
	return out
}

// The image fixtures are real repomap output over a repository made for the
// purpose, cut down to a few vulnerabilities per image.
var _ = Describe("reading an image report", func() {
	It("reports one finding per vulnerable image, wherever it is used", func() {
		found := read(testdata("images-report.json"), map[string]int{"deploy/app.yaml\x00Deployment/acme/api container/api": 9})
		Expect(found.findings).To(HaveLen(1))
		finding := found.findings[0]
		Expect(finding.CheckID).To(Equal("vulnerable-image/alpine"))
		Expect(finding.SeverityLevel()).To(Equal(api.SeverityHigh))
		Expect(finding.MatchedAt).To(Equal("Dockerfile:4: alpine:3.17.0"))
		Expect(finding.Tags).To(Equal([]string{"class:container-image", "image:alpine:3.17.0"}))
		Expect(finding.FindingInfo.Desc).To(Equal(strings.Join([]string{
			"alpine:3.17.0 has 2 known vulnerabilities. 2 of them have a fixed package version.",
			"", "Used at:", "- Dockerfile:4", "- deploy/app.yaml:9 (Deployment/acme/api container/api)",
			"", "high: CVE-2023-0286", "medium: CVE-2023-42363",
		}, "\n")))
		Expect(finding.Remediation.Desc).To(Equal(
			"repomap could not confirm a tag that fixes it: target image introduces CVE-2026-124747 in busybox"))
		Expect(finding.Resources).To(Equal([]api.ResourceRef{repository.Resource(target.ID, target.URL).Ref()}))
	})

	It("counts what it could not scan as not run, and passes only what it scanned clean", func() {
		found := read(testdata("images-report.json"), nil)
		Expect(found.coverage).To(Equal(coverage{clean: 1, scanned: 3, unscanned: 1, unread: 1}))
		Expect(found.resource.Passed).To(Equal(api.StringList{"vulnerable-image/busybox"}))
		Expect(found.gaps).To(ConsistOf(
			Equal("${BASE} in Dockerfile:3: not scanned: Dockerfile:3: base image ARG BASE has no global default"),
			HavePrefix("localhost:1/acme/absent in deploy/app.yaml (Deployment/acme/api container/missing): scan image")))
		Expect(found.verdict()).To(Succeed())
	})

	It("does not pass an image when another use of it was not scanned", func() {
		found := read(`[
			{"manager":"image","name":"nginx","file":"checkout-acme-api/a.yaml","scope":"Pod/a container/a","image_security":{"before":{"reference":"nginx:1.29.0"}}},
			{"manager":"image","name":"nginx","file":"checkout-acme-api/b.yaml","scope":"Pod/b container/b","error":"no access"}]`, nil)
		Expect(found.resource.Passed).To(BeEmpty())
	})

	It("names the tag that fixes an image and what that tag still has", func() {
		found := read(testdata("upgrade-report.json"), nil)
		Expect(found.findings).To(HaveLen(1))
		Expect(found.findings[0].Remediation.Desc).To(Equal(
			"Use alpine:3.25.1 instead of alpine:3.17.0: it fixes 2 of the 2 known vulnerabilities and has 1 others. " +
				"Its digest is alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"))
		Expect(found.findings[0].Vulnerabilities[0].AffectedPackages).To(Equal([]ocsf.AffectedPackage{
			{Name: "libcrypto3", Version: "3.0.7-r0", FixedInVersion: "3.0.8-r0"},
			{Name: "libssl3", Version: "3.0.7-r0", FixedInVersion: "3.0.8-r0"},
		}))
	})
})

// repomap reads the alerts from GitHub, so this report is written from its types.
var _ = Describe("reading a dependency report", func() {
	It("files each advisory under the id the other engines use, with its import chain", func() {
		found := read(testdata("dependencies-report.json"), map[string]int{"go.mod\x00golang.org/x/text": 6})
		Expect(found.findings).To(HaveLen(2))
		finding := found.findings[0]
		Expect(finding.CheckID).To(Equal("CVE-2021-38561"))
		Expect(finding.SeverityLevel()).To(Equal(api.SeverityHigh))
		Expect(finding.MatchedAt).To(Equal("go.mod:6: golang.org/x/text@v0.3.0"))
		Expect(finding.Tags).To(ConsistOf("alias:GHSA-ppp9-7jff-5vj2", "class:lang-pkgs", "package:golang.org/x/text", "type:go"))
		Expect(finding.FindingInfo.Desc).To(HaveSuffix(
			"Imported through:\n- example.com/acme/cmd -> github.com/acme/router -> golang.org/x/text/language"))
		Expect(finding.Remediation).To(Equal(&ocsf.Remediation{
			Desc: "Upgrade golang.org/x/text from v0.3.0 to v0.40.0, the latest release no open alert covers",
			References: []string{"https://github.com/advisories/GHSA-ppp9-7jff-5vj2",
				"https://github.com/acme/api/security/dependabot/7"},
		}))

		Expect(found.findings[1].CheckID).To(Equal("GHSA-aaaa-bbbb-cccc"))
		Expect(found.findings[1].FindingInfo.Desc).To(ContainSubstring("No package in this module imports it"))
		Expect(found.coverage).To(Equal(coverage{clean: 1, checked: 3}))
		Expect(found.resource.Partial).To(BeFalse())
	})

	It("does not count the repository as examined when an alert was missed", func() {
		found := read(`[{"manager":"go","name":"example.com/m","file":"checkout-acme-api/go.mod","scope":"require","error":"no access"}]`, nil)
		Expect(found.findings).To(BeEmpty())
		Expect(found.resource.Partial).To(BeTrue())
		Expect(found.verdict()).To(MatchError(ContainSubstring("none of the 1 dependencies could be checked")))

		found.add(coverage{checked: 1})
		Expect(found.verdict()).To(Succeed())
	})
})

var _ = Describe("reading a report it does not understand", func() {
	It("tells a repository with nothing to check from no report at all", func() {
		Expect(readRows([]byte("null\n"), checkout)).To(BeEmpty())
		_, err := readRows(nil, checkout)
		Expect(err).To(MatchError("repomap wrote no report"))
	})

	DescribeTable("refuses it", func(report, message string) {
		rows, err := readRows([]byte(report), checkout)
		if err == nil {
			_, err = interpret(rows, located{}, target)
		}
		Expect(err).To(MatchError(ContainSubstring(message)))
	},
		Entry("moved fields", `[{"kind":"image"}]`, "has no manager or file"),
		Entry("a file elsewhere", `[{"manager":"go","name":"m","file":"../go.mod"}]`, "outside the checkout"),
		Entry("an image with no answer", `[{"manager":"image","name":"nginx","file":"checkout-acme-api/a.yaml"}]`, "neither scanned"),
		Entry("a module with no advisory", `[{"manager":"go","name":"m","file":"checkout-acme-api/go.mod"}]`, "without an advisory"),
	)
})

var _ = Describe("a repomap profile", func() {
	It("accepts its built-in profiles and refuses one that looks for nothing", func() {
		engine, err := newEngine()
		Expect(err).ToNot(HaveOccurred())
		for _, profile := range engine.Spec().BuiltInProfiles() {
			Expect(engine.Spec().ValidateConfig(profile.Config)).To(Succeed())
		}
		Expect(engine.Spec().ValidateConfig(map[string]any{"provider": repository.Provider})).
			To(MatchError(ContainSubstring("needs at least one of the scanners")))
	})

	It("only ever checks, and names the repository, which the checkout does not", func() {
		Expect(argv(map[string]any{"scanners": []any{scanImages, scanDependencies}}, target, "checkout-acme-api")).To(Equal([]string{
			"deps", "update", "checkout-acme-api", "--security", "--check", "--manager", "image,go",
			"--repo", "https://github.com/acme/api", "--json", "--no-progress", "--no-color"}))
	})

	It("says everything that is missing before it clones", func() {
		GinkgoT().Setenv("PATH", GinkgoT().TempDir())
		GinkgoT().Setenv("GITHUB_TOKEN", "")
		GinkgoT().Setenv("GH_TOKEN", "")
		_, err := prepare(engines.Run{
			Bin: "/opt/recon/bin/repomap", Config: map[string]any{"scanners": []any{scanImages, scanDependencies}},
		}, []repository.Target{{ID: "elsewhere", URL: "https://gitlab.example.com/acme/api"}})
		Expect(err).To(MatchError(And(ContainSubstring("reconctl engine install trivy"), ContainSubstring("set GITHUB_TOKEN or GH_TOKEN"),
			ContainSubstring("asks go what imports a module"), ContainSubstring("elsewhere is not a GitHub repository"))))
	})
})

package prowler

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	dbcontext "github.com/flanksource/commons-db/context"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	enginescan "github.com/flanksource/recon/internal/engines/scan"
	"github.com/flanksource/recon/internal/engines/scan/prowler/catalog"
)

const workflowScanKey = "github/githubactions_workflow_security_scan"

var _ = Describe("Prowler's workflow scan selection", func() {
	var engine Engine

	BeforeEach(func() {
		loaded, err := newEngine()
		Expect(err).ToNot(HaveOccurred())
		engine = loaded
	})

	DescribeTable("is read from the profile without the catalogue",
		func(config map[string]any, selected bool) {
			engine.catalogue = func() (*catalog.Catalog, error) { return nil, catalog.ErrNotGenerated }
			provider := "github"
			if named, ok := config["provider"].(string); ok {
				provider = named
			}
			Expect(engine.selectsWorkflowScan(provider, config)).To(Equal(selected))
		},
		Entry("every check", map[string]any{}, true),
		Entry("another provider", map[string]any{"provider": "gcp"}, false),
		Entry("named", map[string]any{"checks": []any{workflowScanCheck}}, true),
		Entry("another check named", map[string]any{"checks": []any{"organization_members_mfa_required"}}, false),
		Entry("its service", map[string]any{"services": []any{"githubactions"}}, true),
		Entry("another service", map[string]any{"services": []any{"repository"}}, false),
		Entry("its category", map[string]any{"categories": []any{"software-supply-chain"}}, true),
		Entry("another severity", map[string]any{"severities": []any{"critical"}}, false),
		Entry("excluded", map[string]any{"excluded-checks": []any{workflowScanCheck}}, false),
		Entry("its service excluded", map[string]any{"excluded-services": []any{"githubactions"}}, false),
		Entry("turned off", map[string]any{"no-github-actions": true}, false),
		Entry("turned off under a framework", map[string]any{
			"compliance": []any{"cis_1.0_github"}, "no-github-actions": true,
		}, false),
	)

	It("cannot be read from a framework without the catalogue", func() {
		engine.catalogue = func() (*catalog.Catalog, error) { return nil, catalog.ErrNotGenerated }
		_, err := engine.selectsWorkflowScan("github", map[string]any{"compliance": []any{"cis_1.0_github"}})
		Expect(err).To(MatchError(enginescan.ErrCatalogueNotBuilt))
	})

	It("agrees with the catalogue", func() {
		requireCatalogue()
		loaded, err := catalog.Embedded()
		Expect(err).ToNot(HaveOccurred())
		check, found := loaded.Check("github", workflowScanCheck)
		Expect(found).To(BeTrue())
		Expect(catalog.Check{
			Key: check.Key, ID: check.ID, Provider: check.Provider, Service: check.Service,
			Severity: check.Severity, Categories: check.Categories, ResourceGroup: check.ResourceGroup,
		}).To(Equal(workflowScanMetadata))

		for id, selected := range map[string]bool{"cis_1.0_github": false, "cis_controls_8.1": true} {
			Expect(engine.selectsWorkflowScan("github", map[string]any{"compliance": []any{id}})).
				To(Equal(selected), id)
		}
	})
})

var _ = Describe("a Prowler GitHub run", func() {
	var (
		workDir string
		run     engines.Run
		sink    *recordingSink
		engine  Engine
	)

	BeforeEach(func() {
		workDir = GinkgoT().TempDir()
		source, err := os.ReadFile(filepath.Join("testdata", "fake-prowler.sh"))
		Expect(err).ToNot(HaveOccurred())
		binary := filepath.Join(workDir, "prowler")
		Expect(os.WriteFile(binary, source, 0o755)).To(Succeed())
		tools := filepath.Join(workDir, "tools")
		Expect(os.Mkdir(tools, 0o755)).To(Succeed())
		GinkgoT().Setenv("PATH", tools+":/usr/bin:/bin")

		engine, err = newEngine()
		Expect(err).ToNot(HaveOccurred())
		engine.catalogue = func() (*catalog.Catalog, error) { return nil, catalog.ErrNotGenerated }
		sink = &recordingSink{}
		run = engines.Run{
			Context: dbcontext.NewContext(context.Background()),
			Bin:     binary, WorkDir: workDir, Out: filepath.Join(workDir, "findings.jsonl"),
			ProviderContexts: []engines.ProviderContext{{
				ID: "acme", Provider: "github", CredentialMode: api.CredentialAmbient,
				Arguments: map[string]any{"organizations": []any{"acme"}}, Class: api.ClassProd,
			}},
			Config: map[string]any{"provider": "github"},
		}
	})

	installZizmor := func() {
		Expect(os.WriteFile(filepath.Join(workDir, "tools", "zizmor"), []byte("#!/bin/sh\n"), 0o755)).To(Succeed())
	}
	prowlerReports := func(log string, records ...map[string]any) {
		body, err := json.Marshal(records)
		Expect(err).ToNot(HaveOccurred())
		Expect(os.WriteFile(filepath.Join(workDir, "findings.ocsf.json"), body, 0o600)).To(Succeed())
		Expect(os.WriteFile(filepath.Join(workDir, "prowler.log"), []byte(log), 0o600)).To(Succeed())
	}
	evaluated := func() map[string]bool {
		found := map[string]bool{}
		for _, resource := range sink.resources {
			if len(resource.Evaluated) > 0 {
				Expect(resource.Evaluated).To(Equal(api.StringList{"github/githubactions_"}))
				found[resource.Name] = true
			}
		}
		return found
	}
	passed := func() map[string][]string {
		found := map[string][]string{}
		for _, resource := range sink.resources {
			found[resource.Name] = resource.Passed
		}
		return found
	}

	It("reports the workflow scan as not run when zizmor is missing", func() {
		prowlerReports("", githubPass("repository_has_codeowners_file", "api"))

		Expect(engine.Run(context.Background(), run, sink)).To(Succeed())

		Expect(sink.logs).To(ContainElement(And(
			HavePrefix("NOT RUN: "+workflowScanKey+" on acme: zizmor is not on PATH"),
			ContainSubstring("https://docs.zizmor.sh/installation/"), ContainSubstring("no-github-actions"))))
		Expect(sink.stats).To(Equal(api.ScanStats{
			Requests: 1, Total: 2, Passed: 1, Errors: 1, Percent: 100, Hosts: 1, Templates: 1, PassRecorded: true,
		}))
		Expect(passed()).To(Equal(map[string][]string{"api": {"github/repository_has_codeowners_file"}}))
		Expect(engine.Command(run)).To(ContainElements("--log-level", "WARNING"))
	})

	It("calls the workflows judged where the scan passed or failed", func() {
		installZizmor()
		failed := githubPass("githubactions_unpinned_uses", "api")
		failed["status_code"] = "FAIL"
		prowlerReports("", failed, githubPass(workflowScanCheck, "docs"), githubPass("repository_has_codeowners_file", "web"))

		Expect(engine.Run(context.Background(), run, sink)).To(Succeed())

		Expect(evaluated()).To(Equal(map[string]bool{"api": true, "docs": true}))
	})

	It("does not call the workflows judged when the profile skips some of them", func() {
		installZizmor()
		run.Config["exclude-workflows"] = []any{"release.yml"}
		prowlerReports("", githubPass(workflowScanCheck, "docs"))

		Expect(engine.Run(context.Background(), run, sink)).To(Succeed())

		Expect(passed()).To(Equal(map[string][]string{"docs": {workflowScanKey}}))
		Expect(evaluated()).To(BeEmpty())
	})

	It("says nothing about zizmor when the profile leaves the workflow scan out", func() {
		run.Config["services"] = []any{"repository"}
		prowlerReports("", githubPass("repository_has_codeowners_file", "api"))

		Expect(engine.Run(context.Background(), run, sink)).To(Succeed())

		Expect(strings.Join(sink.logs, "\n")).ToNot(ContainSubstring("NOT RUN"))
		Expect(sink.stats.Errors).To(BeZero())
		Expect(engine.Command(run)).ToNot(ContainElement("--log-level"))
	})

	It("believes Prowler about a framework this build cannot look up", func() {
		run.Config["compliance"] = []any{"cis_controls_8.1"}
		prowlerReports("WARNING: zizmor binary not found. Skipping GitHub Actions workflow security scanning.\n",
			githubPass("repository_has_codeowners_file", "api"))

		Expect(engine.Run(context.Background(), run, sink)).To(Succeed())

		Expect(sink.logs).To(ContainElement(HavePrefix("NOT RUN: " + workflowScanKey + " on acme: zizmor is not on PATH")))
		Expect(sink.stats.Errors).To(Equal(1.0))
	})

	It("withholds the pass Prowler gives a repository it could not clone or scan", func() {
		installZizmor()
		run.Config["log-level"] = "CRITICAL"
		prowlerReports(strings.Join([]string{
			"ERROR: Failed to clone https://github.com/acme/api: HTTPUnauthorized[215]: No valid credentials provided",
			"ERROR: Error scanning repository acme/web: KeyError[70]: 'locations'",
		}, "\n")+"\n",
			githubPass(workflowScanCheck, "api"), githubPass(workflowScanCheck, "web"), githubPass(workflowScanCheck, "docs"))

		Expect(engine.Run(context.Background(), run, sink)).To(Succeed())

		Expect(passed()).To(Equal(map[string][]string{"api": {}, "web": {}, "docs": {workflowScanKey}}))
		Expect(evaluated()).To(Equal(map[string]bool{"docs": true}))
		Expect(sink.stats).To(Equal(api.ScanStats{
			Requests: 3, Total: 3, Passed: 1, Errors: 2, Percent: 100, Hosts: 1, Templates: 1, PassRecorded: true,
		}))
		Expect(sink.logs).To(ContainElement(
			"NOT RUN: " + workflowScanKey + " on acme/api, acme/web: the workflows could not be scanned"))
		Expect(engine.Command(run)).To(ContainElements("--log-level", "WARNING"))
	})

	DescribeTable("withholds every pass when a zizmor failure names no repository", func(line string) {
		installZizmor()
		prowlerReports(line+"\n", githubPass(workflowScanCheck, "api"), githubPass(workflowScanCheck, "docs"))

		Expect(engine.Run(context.Background(), run, sink)).To(Succeed())

		Expect(passed()).To(Equal(map[string][]string{"api": {}, "docs": {}}), strings.Join(sink.logs, "\n"))
		Expect(evaluated()).To(BeEmpty())
		Expect([]float64{sink.stats.Passed, sink.stats.Errors, sink.stats.Total}).To(Equal([]float64{0, 2, 2}))
		Expect(sink.logs).To(ContainElement(HavePrefix("NOT RUN: " + workflowScanKey + " on acme: zizmor failed")))
	},
		Entry("it did not run", "ERROR: Error running zizmor: TimeoutExpired[133]: timed out"),
		Entry("its output was unreadable", "WARNING: Failed to parse zizmor output as JSON: Expecting value"),
		Entry("one of its findings was lost", "ERROR: Error parsing zizmor finding: AttributeError[1]: x"),
	)
})

var _ = Describe("Prowler's GitHub profiles", func() {
	It("offers one that runs every GitHub check", func() {
		engine, err := newEngine()
		Expect(err).ToNot(HaveOccurred())
		var found engines.DefaultProfile
		for _, profile := range engine.Spec().BuiltInProfiles() {
			if profile.Name == "github-organization" {
				found = profile
			}
		}
		Expect(found.Config).To(Equal(map[string]any{"provider": "github"}))
		Expect(engine.Spec().ValidateConfig(found.Config)).To(Succeed())

		selected, err := engine.Select(found.Config)
		if errors.Is(err, enginescan.ErrCatalogueNotBuilt) {
			Skip(err.Error())
		}
		Expect(err).ToNot(HaveOccurred())
		Expect(selected).To(HaveLen(28))
	})

	It("says how much of a framework has an automated check", func() {
		requireCatalogue()
		engine, err := newEngine()
		Expect(err).ToNot(HaveOccurred())
		preview, err := engine.Preview(map[string]any{"provider": "github", "compliance": []any{"cis_1.0_github"}})
		Expect(err).ToNot(HaveOccurred())
		Expect(preview.Caveats).To(Equal([]string{
			"cis_1.0_github: 22 of 120 controls have an automated check; this profile does not test the rest",
		}))
	})
})

func githubPass(check, repository string) map[string]any {
	return map[string]any{
		"status_code": "PASS", "status": "New", "severity": "High", "time_dt": "2026-08-20T10:00:00Z",
		"metadata":  map[string]any{"event_code": check},
		"resources": []any{map[string]any{"uid": "id-" + repository, "name": repository}},
		"cloud":     map[string]any{"provider": "github", "account": map[string]any{"uid": "acme", "name": "acme"}},
	}
}

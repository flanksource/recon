package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/flanksource/commons-db/dbtest"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines/scan/repository"
	"github.com/flanksource/recon/internal/models"
	"github.com/flanksource/recon/internal/schema"
	"github.com/flanksource/recon/internal/store"
)

var _ = Describe("one vulnerability several engines report", Ordered, Label("db"), func() {
	var (
		db  *dbtest.DB
		st  *store.Store
		ctx context.Context
		run int
	)

	BeforeAll(func() {
		if testing.Short() {
			Skip("needs a database")
		}
		db = dbtest.ForGinkgo(dbtest.Options{Name: "recon_vulnerabilities", Provisioner: schema.NewProvisioner()})
		st = store.New(db.Gorm())
		ctx = context.Background()
	})

	BeforeEach(func() {
		for _, table := range []string{"scans", "resources", "checks"} {
			Expect(db.Gorm().Exec("DELETE FROM " + table).Error).To(Succeed())
		}
	})

	const api1, web = "acme-api", "acme-web"

	target := func(id string) repository.Target {
		return repository.Target{ID: id, URL: "https://github.com/acme/" + id + ".git"}
	}

	type advisory struct {
		id, pkg  string
		severity api.Severity
		aliases  []string
		// source is where the engine took the severity from.
		source string
	}

	type scanned struct {
		engine, profile, target string
		phase                   api.Phase
		found, muted            []advisory
		partial                 bool
	}

	// scan finalizes one run an hour after the last and returns when it finished.
	scan := func(result scanned) string {
		GinkgoHelper()
		run++
		if result.profile == "" {
			result.profile = "repository-dependencies"
		}
		if result.phase == "" {
			result.phase = api.PhaseDone
		}
		started := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC).Add(time.Duration(run) * time.Hour)
		row, err := st.CreateScan(ctx, models.Scan{
			Name: result.engine + "-" + started.Format("20060102150405"), Engine: result.engine, Profile: result.profile,
			Phase: string(api.PhaseRunning), StartedAt: started,
		})
		Expect(err).ToNot(HaveOccurred())

		findings := func(advisories []advisory) []api.Finding {
			var out []api.Finding
			for line, found := range advisories {
				tags := []string{"package:" + found.pkg}
				for _, alias := range found.aliases {
					tags = append(tags, "alias:"+alias)
				}
				if found.source != "" {
					tags = append(tags, "severity-source:"+found.source)
				}
				finding := repository.Record{
					Engine: result.engine, Target: target(result.target), CheckID: found.id, Title: found.id,
					Severity: found.severity, Class: "vulnerability", MatchedAt: "go.mod: " + found.pkg, Tags: tags,
				}.Finding()
				finding.LineNo = line + 1
				out = append(out, finding)
			}
			return out
		}
		finished, exitCode := started.Add(time.Minute), 0
		row.Phase, row.FinishedAt, row.ExitCode = string(result.phase), &finished, &exitCode
		row.Stats = models.Wrap(&api.ScanStats{})
		muted := findings(result.muted)
		by := map[string][]int{}
		for index := range muted {
			by["accepted"] = append(by["accepted"], index+1)
		}
		examined := repository.Resource(result.target, target(result.target).URL)
		examined.Partial = result.partial
		Expect(st.FinalizeScan(ctx, store.FinalizeScanOptions{
			Scan: row, Findings: findings(result.found), Muted: muted, MutedBy: by,
			Resources: []api.Resource{examined},
		})).To(Succeed())
		return finished.Format(time.RFC3339)
	}

	list := func(opts store.FindingStateOpts) []api.Vulnerability {
		GinkgoHelper()
		page, err := st.ListVulnerabilitiesPaged(ctx, opts)
		Expect(err).ToNot(HaveOccurred())
		return page.Data
	}

	const cve, ghsa, osv = "CVE-2026-62290", "GHSA-8rvj-mm4h-c258", "GO-2026-6889"

	It("is one row, with the worst severity and the earliest sighting", func() {
		first := scan(scanned{engine: "trivy", target: api1, found: []advisory{{id: cve, pkg: "cert-manager", severity: api.SeverityMedium, aliases: []string{ghsa}}}})
		alone := list(store.FindingStateOpts{})
		Expect(alone).To(HaveLen(1))

		last := scan(scanned{engine: "osv-scanner", target: api1, found: []advisory{{id: osv, pkg: "github.com/cert-manager", severity: api.SeverityHigh, aliases: []string{ghsa}}}})

		merged := list(store.FindingStateOpts{})
		Expect(merged).To(HaveLen(1))
		found := merged[0]
		Expect(found.ID).To(Equal(alone[0].ID), "a second engine must not rename what the first one recorded")
		Expect(found.AdvisoryID).To(Equal(cve))
		Expect(found.Aliases).To(Equal([]string{cve, ghsa, osv}))
		Expect(found.Engines).To(Equal([]string{"osv-scanner", "trivy"}))
		Expect(found.Packages).To(Equal([]string{"cert-manager", "github.com/cert-manager"}))
		Expect(found.Severity).To(Equal(api.SeverityHigh))
		Expect(found.Status).To(Equal(api.StatusOpen))
		Expect(found.FirstSeen).To(Equal(first))
		Expect(found.LastSeen).To(Equal(last))
		Expect(found.TargetID).To(Equal(api1))
	})

	It("takes Bitnami's rating only when no other engine has one", func() {
		bitnami := []advisory{{id: cve, pkg: "stdlib", severity: api.SeverityCritical, source: "BIT-golang-2026-62290"}}
		severity := func() api.Severity {
			rows := list(store.FindingStateOpts{})
			Expect(rows).To(HaveLen(1))
			return rows[0].Severity
		}
		scan(scanned{engine: "osv-scanner", target: api1, found: bitnami})
		Expect(severity()).To(Equal(api.SeverityCritical))
		scan(scanned{engine: "trivy", target: api1, found: []advisory{{id: cve, pkg: "stdlib", severity: api.SeverityUnknown}}})
		Expect(severity()).To(Equal(api.SeverityCritical))
		scan(scanned{engine: "trivy", target: api1, found: []advisory{{id: cve, pkg: "stdlib", severity: api.SeverityMedium}}})
		Expect(severity()).To(Equal(api.SeverityMedium))
	})

	It("joins two ids through a third that knows both", func() {
		scan(scanned{engine: "trivy", target: api1, found: []advisory{{id: cve, pkg: "p", severity: api.SeverityHigh}}})
		scan(scanned{engine: "grype", target: api1, found: []advisory{{id: osv, pkg: "p", severity: api.SeverityHigh}}})
		Expect(list(store.FindingStateOpts{})).To(HaveLen(2))

		scan(scanned{engine: "osv-scanner", target: api1, found: []advisory{{id: ghsa, pkg: "p", severity: api.SeverityHigh, aliases: []string{cve, osv}}}})
		Expect(list(store.FindingStateOpts{})).To(HaveLen(1))
	})

	It("keeps the same advisory in two repositories apart", func() {
		found := []advisory{{id: cve, pkg: "p", severity: api.SeverityHigh}}
		scan(scanned{engine: "trivy", target: api1, found: found})
		scan(scanned{engine: "osv-scanner", target: web, found: found})

		Expect(list(store.FindingStateOpts{})).To(HaveLen(2))
		Expect(list(store.FindingStateOpts{Target: []string{web}})).To(HaveLen(1))
	})

	It("leaves out rules, which no other engine calls by the same name", func() {
		scan(scanned{engine: "trivy", target: api1, found: []advisory{{id: "DS-0002", pkg: "p", severity: api.SeverityHigh}}})
		Expect(list(store.FindingStateOpts{})).To(BeEmpty())
	})

	Describe("once it is fixed", func() {
		found := []advisory{{id: cve, pkg: "p", severity: api.SeverityHigh}}

		BeforeEach(func() {
			scan(scanned{engine: "trivy", target: api1, found: found})
			scan(scanned{engine: "osv-scanner", target: api1, found: found})
		})

		status := func() string {
			GinkgoHelper()
			rows := list(store.FindingStateOpts{})
			Expect(rows).To(HaveLen(1))
			return rows[0].Status
		}

		It("stays open while one engine still reports it, and resolves when none does", func() {
			scan(scanned{engine: "trivy", target: api1})
			Expect(status()).To(Equal(api.StatusOpen))
			scan(scanned{engine: "osv-scanner", target: api1})
			Expect(status()).To(Equal(api.StatusResolved))
		})

		It("is not resolved by a run that failed, or one that looked for something else", func() {
			scan(scanned{engine: "osv-scanner", target: api1})
			scan(scanned{engine: "trivy", target: api1, phase: api.PhaseFailed})
			Expect(status()).To(Equal(api.StatusOpen))
			scan(scanned{engine: "trivy", target: api1, profile: "repository-secrets"})
			Expect(status()).To(Equal(api.StatusOpen))
		})

		It("is not resolved by a run that could not look for everything", func() {
			scan(scanned{engine: "osv-scanner", target: api1})
			scan(scanned{engine: "trivy", target: api1, partial: true})
			Expect(status()).To(Equal(api.StatusOpen))
			scan(scanned{engine: "trivy", target: api1})
			Expect(status()).To(Equal(api.StatusResolved))
		})
	})

	It("is muted when any engine's report of it is", func() {
		found := []advisory{{id: cve, pkg: "p", severity: api.SeverityHigh}}
		scan(scanned{engine: "trivy", target: api1, found: found})
		scan(scanned{engine: "osv-scanner", target: api1, found: found})
		scan(scanned{engine: "trivy", target: api1, muted: found})

		Expect(list(store.FindingStateOpts{Status: []string{api.StatusOpen}})).To(BeEmpty())
		Expect(list(store.FindingStateOpts{Status: []string{api.StatusMuted}})).To(HaveLen(1))
	})

	It("filters and pages merged rows, not the states behind them", func() {
		scan(scanned{engine: "trivy", target: api1, found: []advisory{
			{id: cve, pkg: "cert-manager", severity: api.SeverityMedium, aliases: []string{ghsa}},
			{id: "CVE-2026-0002", pkg: "jose", severity: api.SeverityLow},
		}})
		scan(scanned{engine: "osv-scanner", target: api1, found: []advisory{{id: cve, pkg: "cert-manager", severity: api.SeverityHigh}}})

		one := list(store.FindingStateOpts{Engine: []string{"trivy"}, Severity: []string{"high"}})
		Expect(one).To(HaveLen(1))
		Expect(one[0].Engines).To(Equal([]string{"osv-scanner", "trivy"}))
		Expect(list(store.FindingStateOpts{Check: []string{ghsa}})).To(HaveLen(1))
		Expect(list(store.FindingStateOpts{Search: "JOSE"})).To(HaveLen(1))

		page, err := st.ListVulnerabilitiesPaged(ctx, store.FindingStateOpts{Limit: 1, Offset: 1})
		Expect(err).ToNot(HaveOccurred())
		Expect(page.Page.Total).To(Equal(int64(2)))
		Expect(page.Data).To(HaveLen(1))
		Expect(page.Data[0].AdvisoryID).To(Equal("CVE-2026-0002"))
	})
})

package osvscanner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
)

type recorder struct{ logs []string }

func (*recorder) Finding(api.Finding) error   { return nil }
func (*recorder) Resource(api.Resource) error { return nil }
func (*recorder) Stats(api.ScanStats)         {}
func (r *recorder) Log(text string)           { r.logs = append(r.logs, text) }

// osv serves one response per id, and counts what it was asked.
type osv struct {
	sync.Mutex
	records map[string]string
	status  int
	asked   map[string]int
}

func (o *osv) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.Lock()
	defer o.Unlock()
	id := path.Base(r.URL.Path)
	o.asked[id]++
	record, found := o.records[id]
	switch {
	case o.status != 0:
		w.WriteHeader(o.status)
	case !found:
		w.WriteHeader(http.StatusNotFound)
	default:
		_, _ = w.Write([]byte(record))
	}
}

func lookupsAt(server *osv) *lookups {
	server.asked = map[string]int{}
	running := httptest.NewServer(server)
	DeferCleanup(running.Close)
	return newLookups(running.URL, time.Millisecond)
}

func goReport(aliases ...string) string {
	quoted := `"` + strings.Join(aliases, `", "`) + `"`
	source := `{"source": {"path": "/checkout/go.mod"}, "packages": [{"package": {"name": "stdlib", "version": "1.20", "ecosystem": "Go"},
		"vulnerabilities": [{"id": "GO-2023-2102", "summary": "HTTP/2 rapid reset", "database_specific": {"review_status": "REVIEWED"}}],
		"groups": [{"ids": ["GO-2023-2102"], "aliases": [` + quoted + `], "max_severity": ""}]}]}`
	return write(`{"results": [` + source + `, ` + strings.Replace(source, "go.mod", "tools/go.mod", 1) + `]}`)
}

func rated(ctx context.Context, report string, looked *lookups) ([]string, string, error) {
	sink := &recorder{}
	found, err := readReport(ctx, reportFile{path: report, checkout: "/checkout", target: target}, looked, sink)
	if err != nil {
		return nil, "", err
	}
	lines := []string{}
	for _, finding := range found.findings {
		line := finding.CheckID + " " + string(finding.SeverityLevel())
		for _, tag := range finding.Tags {
			if strings.HasPrefix(tag, severityTag) {
				line += " " + tag
			}
		}
		lines = append(lines, line)
	}
	return lines, strings.Join(sink.logs, "\n"), nil
}

var _ = Describe("looking up a severity the report lacks", func() {
	const cve, ghsa = "CVE-2023-44487", "GHSA-qppj-fm5r-hxr3"

	It("takes GitHub's rating, asking once however many manifests report it", func() {
		server := &osv{records: map[string]string{
			ghsa: `{"id": "GHSA-qppj-fm5r-hxr3", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L/E:H"}], "database_specific": {"severity": "MODERATE"}}`,
		}}
		looked := lookupsAt(server)
		for range 2 {
			lines, log, err := rated(context.Background(), goReport(cve, ghsa), looked)
			Expect(err).ToNot(HaveOccurred())
			line := cve + " medium severity-source:" + ghsa
			Expect(lines).To(Equal([]string{line, line}))
			Expect(log).To(Equal("1 advisories had no severity in the report: OSV's API rated 1, and 0 stay unknown"))
		}
		Expect(server.asked).To(Equal(map[string]int{ghsa: 1}))
	})

	DescribeTable("scores the CVE record when GitHub has none, from its CVSS vector",
		func(vector, severity, suffix string) {
			server := &osv{records: map[string]string{
				cve: `{"id": "CVE-2023-44487", "severity": [{"type": "CVSS_V3", "score": "` + vector + `"}]}`,
			}}
			lines, log, err := rated(context.Background(), goReport(cve, ghsa), lookupsAt(server))
			Expect(err).ToNot(HaveOccurred())
			Expect(lines).To(HaveEach(cve + " " + severity))
			Expect(log).To(HaveSuffix(suffix))
			Expect(server.asked).To(Equal(map[string]int{ghsa: 1, cve: 1}))
		},
		Entry("3.0, scored 9.8", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "critical severity-source:"+cve, "0 stay unknown"),
		Entry("3.1, scored 7.5", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "high severity-source:"+cve, "0 stay unknown"),
		Entry("4.0, scored 6.9", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N", "medium severity-source:"+cve, "0 stay unknown"),
		Entry("invalid", "CVSS:3.1/AV:N", "unknown", "1 stay unknown; 1 of those carry only a CVSS vector recon cannot read"),
	)

	It("takes Bitnami's rating when neither GitHub nor the CVE record has one", func() {
		const bitnami = "BIT-golang-2026-97044"
		server := &osv{records: map[string]string{
			bitnami: `{"id": "BIT-golang-2026-97044", "database_specific": {"severity": "High"}}`,
		}}
		lines, log, err := rated(context.Background(), goReport("CVE-2026-97044", bitnami), lookupsAt(server))
		Expect(err).ToNot(HaveOccurred())
		Expect(lines).To(HaveEach("CVE-2026-97044 high severity-source:" + bitnami))
		Expect(log).To(HaveSuffix("0 stay unknown"))
		Expect(server.asked).To(Equal(map[string]int{"CVE-2026-97044": 1, bitnami: 1}))
	})

	It("scores a vector already in the report when osv-scanner gave no score", func() {
		vector := vulnerability{}
		Expect(json.Unmarshal([]byte(`{"severity": [{"score": "CVSS:3.1/AV:N"}, {"score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]}`), &vector)).To(Succeed())
		Expect(group{}.rating([]vulnerability{vector})).To(Equal(rating{api.SeverityHigh, fromCVSS}))
		Expect(group{MaxSeverity: "5.0"}.rating([]vulnerability{vector})).To(Equal(rating{api.SeverityMedium, fromCVSS}))
	})

	DescribeTable("leaves the severity unknown and says so when the lookup fails",
		func(server *osv, reason string, attempts int) {
			lines, log, err := rated(context.Background(), goReport(ghsa), lookupsAt(server))
			Expect(err).ToNot(HaveOccurred())
			Expect(lines).To(Equal([]string{ghsa + " unknown", ghsa + " unknown"}))
			Expect(log).To(And(ContainSubstring("the lookup failed for 1"), ContainSubstring(reason)))
			Expect(server.asked[ghsa]).To(Equal(attempts))
		},
		Entry("an outage", &osv{status: http.StatusServiceUnavailable}, "OSV answered 503", lookupAttempts),
		Entry("a refusal", &osv{status: http.StatusForbidden}, "OSV answered 403", 1),
		Entry("another record", &osv{records: map[string]string{ghsa: `{"id": "GHSA-other"}`}}, `answered with "GHSA-other"`, 1),
	)

	It("does not rate from a withdrawn record", func() {
		lines, _, err := rated(context.Background(), goReport(ghsa), lookupsAt(&osv{records: map[string]string{
			ghsa: `{"id": "GHSA-qppj-fm5r-hxr3", "withdrawn": "2024-01-01T00:00:00Z", "database_specific": {"severity": "HIGH"}}`,
		}}))
		Expect(err).ToNot(HaveOccurred())
		Expect(lines).To(HaveEach(ghsa + " unknown"))
	})

	It("stops when the run is cancelled", func() {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, _, err := rated(ctx, goReport(ghsa), lookupsAt(&osv{}))
		Expect(err).To(MatchError(context.Canceled))
	})

	It("asks nothing about an advisory the report rates", func() {
		server := &osv{}
		lines, _, err := rated(context.Background(), filepath.Join("testdata", "repository-report.json"), lookupsAt(server))
		Expect(err).ToNot(HaveOccurred())
		Expect(lines[0]).To(Equal("CVE-2026-62290 high severity-source:advisory"))
		Expect(server.asked).To(Equal(map[string]int{"GHSA-6mp9-8xrw-74r4": 1}))
	})
})

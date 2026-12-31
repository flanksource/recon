package scorecard

import (
	"encoding/json"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func shown(scored check) evidence {
	GinkgoHelper()
	entries, err := scored.evidence(origin{Source: sourceLocal, Date: "2026-12-30", Commit: "abc"})
	Expect(err).ToNot(HaveOccurred())
	Expect(entries).To(HaveLen(1))
	Expect(entries[0].Name).To(Equal(scored.Name))
	var decoded evidence
	Expect(json.Unmarshal(entries[0].Data, &decoded)).To(Succeed())
	return decoded
}

var _ = Describe("the evidence behind a score", func() {
	It("names the file and line, with the warnings first", func() {
		const warning = "Warn: third-party GitHubAction not pinned by hash: .github/workflows/build.yml:24: update your workflow using https://app.stepsecurity.io/secureworkflow/acme/api/build.yml/main?enable=pin"
		Expect(shown(check{Name: "Pinned-Dependencies", Details: []string{
			"Debug: skipped", "Info:   2 out of   3 GitHub-owned GitHubAction dependencies pinned", warning, "Warn: second",
		}})).To(Equal(evidence{
			origin: origin{Source: sourceLocal, Date: "2026-12-30", Commit: "abc"},
			Details: []string{warning, "Warn: second",
				"Info:   2 out of   3 GitHub-owned GitHubAction dependencies pinned", "Debug: skipped"},
		}))
	})

	It("counts what it leaves out, and leaves out the notes before the warnings", func() {
		details := []string{"Info: noted"}
		for range maxDetails {
			details = append(details, "Warn: unpinned")
		}
		bounded := shown(check{Name: "Pinned-Dependencies", Details: details})
		Expect(bounded.Details).To(HaveLen(maxDetails))
		Expect(bounded.Details).ToNot(ContainElement("Info: noted"))
		Expect(bounded.Omitted).To(Equal(1))

		large := shown(check{Name: "SAST", Details: []string{"Warn: " + strings.Repeat("x", maxDetailBytes), "Warn: small"}})
		Expect(large.Details).To(Equal([]string{"Warn: small"}))
		Expect(large.Omitted).To(Equal(1))
	})
})

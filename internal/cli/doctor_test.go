package cli_test

import (
	"bytes"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/cli"
	"github.com/flanksource/recon/internal/engines/scan/nuclei"
)

var _ = Describe("doctor", func() {
	It("checks all registered engines and reports failed startup and missing templates without opening the database", func() {
		bin := GinkgoT().TempDir()
		GinkgoT().Setenv("PATH", bin)
		GinkgoT().Setenv(nuclei.TemplatesEnv, GinkgoT().TempDir())
		Expect(os.WriteFile(filepath.Join(bin, "dnsx"), []byte("#!/bin/sh\nprintf 'missing runtime dependency\\n' >&2\nexit 1\n"), 0o755)).To(Succeed())
		var out bytes.Buffer
		root := cli.New()
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs([]string{"doctor", "--bin-dir", bin, "--db-url", "not-a-database-url"})

		Expect(root.Execute()).To(MatchError("10 of 10 engine checks failed"))
		Expect(out.String()).To(ContainSubstring("FAIL dnsx: version check"))
		Expect(out.String()).To(ContainSubstring("missing runtime dependency"))
		Expect(out.String()).To(ContainSubstring("FAIL nuclei: no readable templates"))
		Expect(out.String()).To(ContainSubstring("FAIL prowler: prowler is not installed on PATH"))
		Expect(out.String()).To(ContainSubstring("FAIL trivy: trivy is not installed"))
	})
})

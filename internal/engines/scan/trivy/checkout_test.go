package trivy

import (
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

var _ = Describe("scanning a repository", func() {
	It("gives trivy a directory at the named revision, and removes it when trivy fails", func(ctx SpecContext) {
		dir := filepath.Join(gittest.GitHub(), "acme", "api")
		first := gittest.Commit(dir, map[string]string{"README": "first"})
		gittest.Commit(dir, map[string]string{"README": "second"})
		work := GinkgoT().TempDir()
		seen := filepath.Join(work, "seen")
		bin := filepath.Join(work, "trivy")
		script := "#!/bin/sh\necho \"$@\" > \"" + seen + "\"\nfor last; do :; done\ncat \"$last/README\" >> \"" + seen + "\"\nexit 3\n"
		Expect(os.WriteFile(bin, []byte(script), 0o755)).To(Succeed())
		cache := &git.Cache{Root: GinkgoT().TempDir()}

		err := Engine{}.Run(ctx, engines.Run{
			Bin: bin, WorkDir: work, Out: filepath.Join(work, "findings.jsonl"), GitCache: cache,
			Config: map[string]any{"provider": ProviderRepository},
			ProviderContexts: []engines.ProviderContext{{
				ID: "acme-api", Provider: ProviderRepository, CredentialMode: api.CredentialAmbient,
				Arguments: map[string]any{repository.Subject: "git@github.com:acme/api.git", "commit": first},
			}},
		}, &sink{})

		Expect(err).To(MatchError(ContainSubstring("trivy against acme-api")))
		ran, err := os.ReadFile(seen)
		Expect(err).ToNot(HaveOccurred())
		Expect(string(ran)).To(And(HaveSuffix("first"), Not(ContainSubstring("--commit")), Not(ContainSubstring("git@github.com"))))
		Expect(filepath.Glob(filepath.Join(cache.Root, "v2", "*", "worktrees", "*"))).To(BeEmpty())
	})
})

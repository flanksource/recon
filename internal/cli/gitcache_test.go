package cli

import (
	"context"
	"os"
	"path/filepath"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/engines/scan/repository"
	"github.com/flanksource/recon/internal/engines/scan/repository/gittest"
)

var _ = Describe("the git cache", func() {
	It("is in the user cache directory unless a flag says otherwise", func() {
		Expect(gitCache("")).To(HaveField("Root", HaveSuffix(filepath.Join("recon", "git"))))
		Expect(gitCache("somewhere")).To(HaveField("Root", And(HaveSuffix("somewhere"), Satisfy(filepath.IsAbs))))
	})

	It("is the same directory through a link, before and after it exists", func() {
		root, err := filepath.EvalSymlinks(GinkgoT().TempDir())
		Expect(err).ToNot(HaveOccurred())
		link := filepath.Join(GinkgoT().TempDir(), "link")
		Expect(os.Symlink(root, link)).To(Succeed())
		Expect(gitCache(filepath.Join(link, "recon", "git"))).To(HaveField("Root", filepath.Join(root, "recon", "git")))
		Expect(os.MkdirAll(filepath.Join(root, "recon", "git"), 0o755)).To(Succeed())
		Expect(gitCache(filepath.Join(link, "recon", "git"))).To(HaveField("Root", filepath.Join(root, "recon", "git")))
	})

	It("forgets a commit no scan has read, and stops with the server", func(ctx SpecContext) {
		gittest.Commit(filepath.Join(gittest.GitHub(), "acme", "api"), map[string]string{"README": "x"})
		cache, err := gitCache(GinkgoT().TempDir())
		Expect(err).ToNot(HaveOccurred())
		worktree, err := repository.Checkout(ctx, cache, repository.Target{URL: "git@github.com:acme/api.git"})
		Expect(err).ToNot(HaveOccurred())
		Expect(worktree.Release()).To(Succeed())
		pins, err := filepath.Glob(filepath.Join(cache.Root, "v2", "*", "pins", "*"))
		Expect(err).ToNot(HaveOccurred())
		Expect(pins).To(HaveLen(1))
		unread := time.Now().Add(-2 * gitPinTTL)
		Expect(os.Chtimes(pins[0], unread, unread)).To(Succeed())

		running, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			maintainGitCache(running, cache, time.Hour)
		}()
		Eventually(pins[0]).WithTimeout(30 * time.Second).ShouldNot(BeAnExistingFile())
		stop()
		Eventually(done).WithTimeout(10 * time.Second).Should(BeClosed())
	})
})

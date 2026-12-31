package repository

import (
	"context"
	"os"
	"path/filepath"

	"github.com/flanksource/commons-db/git"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/engines/scan/repository/gittest"
)

const cloneURL = "git@github.com:acme/api.git"

var _ = Describe("checking out a repository", func() {
	var (
		root  string
		cache *git.Cache
	)
	BeforeEach(func() {
		root = gittest.GitHub()
		cache = &git.Cache{Root: GinkgoT().TempDir()}
	})

	readme := func(ctx context.Context, target Target) string {
		GinkgoHelper()
		worktree, err := Checkout(ctx, cache, target)
		Expect(err).ToNot(HaveOccurred())
		content, err := os.ReadFile(filepath.Join(worktree.Dir, "README"))
		Expect(err).ToNot(HaveOccurred())
		Expect(worktree.Release()).To(Succeed())
		Expect(worktree.Dir).ToNot(BeADirectory())
		return string(content)
	}

	It("reads the revision the target names, and the default branch when it names none", func(ctx SpecContext) {
		dir := filepath.Join(root, "acme", "api")
		first := gittest.Commit(dir, map[string]string{"README": "first"})
		gittest.Git(dir, "tag", "-a", "v1", "-m", "v1")
		gittest.Git(dir, "checkout", "--quiet", "-b", "next")
		gittest.Commit(dir, map[string]string{"README": "next"})
		gittest.Git(dir, "checkout", "--quiet", "main")
		gittest.Commit(dir, map[string]string{"README": "latest"})

		Expect(readme(ctx, Target{URL: cloneURL})).To(Equal("latest"))
		Expect(readme(ctx, Target{URL: cloneURL, RefKind: "commit", Ref: first})).To(Equal("first"))
		Expect(readme(ctx, Target{URL: cloneURL, RefKind: "tag", Ref: "v1"})).To(Equal("first"))
		Expect(readme(ctx, Target{URL: cloneURL, RefKind: "branch", Ref: "next"})).To(Equal("next"))

		gittest.Commit(dir, map[string]string{"README": "later"})
		Expect(readme(ctx, Target{URL: cloneURL})).To(Equal("later"))
	})

	It("says which revision a repository does not have", func(ctx SpecContext) {
		gittest.Commit(filepath.Join(root, "acme", "api"), map[string]string{"README": "x"})
		_, err := Checkout(ctx, cache, Target{URL: cloneURL, RefKind: "tag", Ref: "main"})
		Expect(err).To(MatchError(ContainSubstring("git@github.com:acme/api has no tag main")))
		_, err = Checkout(ctx, cache, Target{URL: cloneURL, RefKind: "commit", Ref: "abc123"})
		Expect(err).To(MatchError(ContainSubstring("40-character")))
	})

	It("keeps one object pool for an organisation's repositories", func(ctx SpecContext) {
		for _, name := range []string{"api", "web"} {
			gittest.Commit(filepath.Join(root, "acme", name), map[string]string{"README": name})
		}
		Expect(readme(ctx, Target{URL: cloneURL})).To(Equal("api"))
		Expect(readme(ctx, Target{URL: "git@github.com:acme/web.git"})).To(Equal("web"))
		Expect(filepath.Glob(filepath.Join(cache.Root, "v2", "pools", "*", "pool.git"))).To(HaveLen(1))
	})

	It("lets two scans of one revision run at once", func(ctx SpecContext) {
		gittest.Commit(filepath.Join(root, "acme", "api"), map[string]string{"README": "x"})
		one, err := Checkout(ctx, cache, Target{URL: cloneURL})
		Expect(err).ToNot(HaveOccurred())
		defer func() { Expect(one.Release()).To(Succeed()) }()
		Expect(readme(ctx, Target{URL: cloneURL})).To(Equal("x"))
	})

	It("needs a cache", func(ctx SpecContext) {
		_, err := Checkout(ctx, nil, Target{URL: cloneURL})
		Expect(err).To(MatchError(ContainSubstring("git cache")))
	})
})

var _ = Describe("signing in to a private repository", func() {
	const user, password = "robot", "placeholder"
	var target Target

	BeforeEach(func() {
		root := GinkgoT().TempDir()
		gittest.Commit(filepath.Join(root, "acme", "api"), map[string]string{"README": "private"})
		target = Target{URL: gittest.Private(root, user, password).URL + "/acme/api/.git"}
	})

	helper := func(body string) {
		config := filepath.Join(GinkgoT().TempDir(), "gitconfig")
		Expect(os.WriteFile(config, []byte("[credential]\n\thelper = \"!f() { "+body+"; }; f\"\n"), 0o600)).To(Succeed())
		GinkgoT().Setenv("GIT_CONFIG_GLOBAL", config)
		GinkgoT().Setenv("GIT_CONFIG_NOSYSTEM", "1")
		GinkgoT().Setenv("GIT_ASKPASS", "")
		GinkgoT().Setenv("SSH_ASKPASS", "")
	}

	It("uses the login git's credential helper has", func(ctx SpecContext) {
		helper("echo username=" + user + "; echo password=" + password)
		worktree, err := Checkout(ctx, &git.Cache{Root: GinkgoT().TempDir()}, target)
		Expect(err).ToNot(HaveOccurred())
		Expect(filepath.Join(worktree.Dir, "README")).To(BeARegularFile())
		Expect(worktree.Release()).To(Succeed())
	})

	It("fails without printing the login when it is refused", func(ctx SpecContext) {
		helper("echo username=" + user + "; echo password=wrong-secret")
		_, err := Checkout(ctx, &git.Cache{Root: GinkgoT().TempDir()}, target)
		Expect(err).To(MatchError(And(ContainSubstring("using the login from git's credential helper"), Not(ContainSubstring("wrong-secret")))))
	})

	It("says when there is no login to use", func(ctx SpecContext) {
		helper("true")
		_, err := Checkout(ctx, &git.Cache{Root: GinkgoT().TempDir()}, target)
		Expect(err).To(MatchError(ContainSubstring("no login found for 127.0.0.1")))
	})

	It("takes the first GitHub token that is set, and the first of a list", func() {
		environment := map[string]string{"GITHUB_TOKEN": " one , two", "GH_TOKEN": "three"}
		Expect(GitHubToken(func(name string) string { return environment[name] })).To(Equal("one"))
		Expect(GitHubToken(func(string) string { return "" })).To(BeEmpty())
	})
})

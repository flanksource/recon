package repository

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/flanksource/commons-db/git"
	"github.com/flanksource/commons-db/models"
)

// GitHubTokenVariables are the variables a GitHub token is read from, first set wins.
var GitHubTokenVariables = []string{"GITHUB_AUTH_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "GH_AUTH_TOKEN"}

// GitHubToken is the token the environment holds, or empty.
func GitHubToken(getenv func(string) string) string {
	for _, name := range GitHubTokenVariables {
		// Scorecard takes several tokens in one variable, separated by commas.
		first, _, _ := strings.Cut(getenv(name), ",")
		if first = strings.TrimSpace(first); first != "" {
			return first
		}
	}
	return ""
}

var commit = regexp.MustCompile(`^[0-9a-f]{40}$`)

// Checkout puts the revision the target names in a directory of its own, from a cache
// that keeps one pool of objects per organisation. The caller releases it, which
// removes the directory.
func Checkout(ctx context.Context, cache *git.Cache, target Target) (*git.Worktree, error) {
	if cache == nil {
		return nil, errors.New("this run has no git cache to check a repository out from")
	}
	if target.RefKind == "commit" && !commit.MatchString(target.Ref) {
		return nil, fmt.Errorf("commit %q of %s is not a full 40-character SHA", target.Ref, Normalize(target.URL))
	}
	repo, err := git.NewRepository(git.RepositoryOptions{URL: target.URL})
	if err != nil {
		return nil, err
	}
	sha, err := resolve(ctx, repo, target)
	if err != nil {
		return nil, err
	}
	return cache.Checkout(ctx, repo, git.CheckoutOptions{Ref: sha, Ephemeral: true})
}

// resolve finds the commit the target names, signing in when the repository is private.
// Like git, it asks without a login first: an expired one would lose a public repository.
func resolve(ctx context.Context, repo *git.Repository, target Target) (string, error) {
	sha, err := remoteCommit(ctx, repo, target)
	if err == nil || ctx.Err() != nil || errors.Is(err, errNoRevision) || !strings.HasPrefix(repo.URL.Scheme, "http") {
		return sha, err
	}
	login, source := ambientLogin(ctx, repo.URL)
	if source == "" {
		return "", fmt.Errorf("no login found for %s: %w", repo.URL.Host, err)
	}
	repo.Auth = login
	if sha, err = remoteCommit(ctx, repo, target); err != nil {
		return "", fmt.Errorf("using the login from %s: %w", source, err)
	}
	return sha, nil
}

var errNoRevision = errors.New("no such revision")

// remoteCommit asks the git binary rather than git.Repository.Resolve, which does not
// read ~/.ssh/config and so cannot use a key named only there.
func remoteCommit(ctx context.Context, repo *git.Repository, target Target) (string, error) {
	ref := "HEAD"
	switch target.RefKind {
	case "branch":
		ref = "refs/heads/" + target.Ref
	case "tag":
		ref = "refs/tags/" + target.Ref
	}
	environment, cleanup, err := repo.CommandEnv(ctx)
	if err != nil {
		return "", err
	}
	defer cleanup()
	// An annotated tag is an object of its own, and ^{} is the commit it names.
	command := exec.CommandContext(ctx, "git", "ls-remote", "--", repo.URL.Clone, ref, ref+"^{}")
	var stdout, stderr bytes.Buffer
	command.Env, command.Stdout, command.Stderr = environment, &stdout, &stderr
	if err := command.Run(); err != nil {
		return "", fmt.Errorf("read the revisions of %s: %w", Normalize(target.URL),
			cmp.Or(ctx.Err(), errors.New(git.Redact(strings.TrimSpace(stderr.String())))))
	}
	if target.RefKind == "commit" {
		return target.Ref, nil
	}
	shas := map[string]string{}
	for line := range strings.Lines(stdout.String()) {
		if sha, name, ok := strings.Cut(strings.TrimSpace(line), "\t"); ok {
			shas[name] = sha
		}
	}
	if sha := cmp.Or(shas[ref+"^{}"], shas[ref]); sha != "" {
		return sha, nil
	}
	if target.RefKind == "" {
		return "", fmt.Errorf("%s has no commits: %w", Normalize(target.URL), errNoRevision)
	}
	return "", fmt.Errorf("%s has no %s %s: %w", Normalize(target.URL), target.RefKind, target.Ref, errNoRevision)
}

// ambientLogin is the login of the environment recon runs in: a GitHub token, or what
// git's own credential helpers answer. The cache ignores git's configuration, so a
// helper has to be asked here. Nothing prompts, because nobody is there to answer.
// source says where the login came from, and is empty when there is none.
func ambientLogin(ctx context.Context, repo git.RepoURL) (login git.Auth, source string) {
	if repo.Provider == models.ConnectionTypeGithub {
		if token := GitHubToken(os.Getenv); token != "" {
			return git.Auth{Token: token}, "the GitHub token in the environment"
		}
	}
	request := fmt.Sprintf("protocol=%s\nhost=%s\npath=%s\n", repo.Scheme, repo.Host, repo.Path)
	if repo.User != "" {
		request += "username=" + repo.User + "\n"
	}
	command := exec.CommandContext(ctx, "git", "credential", "fill")
	command.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	command.Stdin = strings.NewReader(request + "\n")
	output, err := command.Output()
	if err != nil {
		return git.Auth{}, ""
	}
	for line := range strings.Lines(string(output)) {
		switch key, value, _ := strings.Cut(strings.TrimRight(line, "\r\n"), "="); key {
		case "username":
			login.Username = value
		case "password":
			login.Password = value
		}
	}
	if login.Password == "" {
		return git.Auth{}, ""
	}
	return login, "git's credential helper"
}

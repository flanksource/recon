package scorecard

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	commonshttp "github.com/flanksource/commons/http"

	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

const (
	publishedAPI      = "https://api.securityscorecards.dev"
	publishedTimeout  = 30 * time.Second
	publishedAttempts = 3
)

var (
	githubRepository = regexp.MustCompile(`^(?i:(?:(?:https?|ssh|git)://(?:[^@/]+@)?github\.com(?::\d+)?/)|(?:[^@/]+@)?github\.com[:/])([\w-]+)/([\w.-]+)$`)
	fullCommit       = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

// published reads the results OpenSSF computes and serves for public
// repositories. It needs no token, and what it returns is as old as its date.
type published struct {
	base       string
	retryDelay time.Duration
}

func (p published) scanTarget(ctx context.Context, run engines.Run, target repository.Target, sink scan.Sink) (*parsed, error) {
	project, err := publishedProject(target)
	if err != nil {
		return nil, err
	}
	sink.Log("reading the published scorecard of " + project)
	body, err := p.fetch(ctx, project, target)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(run.WorkDir, ReportFile(target.ID))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		return nil, fmt.Errorf("write scorecard report: %w", err)
	}
	report, err := loadReport(path)
	if err != nil {
		return nil, err
	}
	if err := report.describes(project, target); err != nil {
		return nil, err
	}
	sink.Log(fmt.Sprintf("the published scorecard of %s is from %s, at commit %s", project, report.Date, report.Repo.Commit))
	missing := report.choose(engines.StringList(run.Config["checks"]))
	if len(missing) > 0 {
		sink.Log("the published scorecard does not cover " + strings.Join(missing, ", "))
	}
	if len(report.Checks) == 0 {
		return nil, fmt.Errorf("the published scorecard of %s has none of the checks asked for", project)
	}
	scored, err := report.parse(target, sourcePublished)
	if err != nil {
		return nil, err
	}
	scored.notRun += len(missing)
	return scored, nil
}

// publishedProject names the target as the API does, and refuses a revision a
// published result cannot be shown to describe.
func publishedProject(target repository.Target) (string, error) {
	switch target.RefKind {
	case "":
	case "commit":
		if !fullCommit.MatchString(target.Ref) {
			return "", fmt.Errorf("a published scorecard is found by its full 40-character commit, and this target names %q", target.Ref)
		}
	default:
		return "", fmt.Errorf("a published scorecard names only the commit it scored, and this target names a %s: "+
			"remove it, or name a commit", target.RefKind)
	}
	parts := githubRepository.FindStringSubmatch(repository.Normalize(target.URL))
	if parts == nil {
		return "", fmt.Errorf("published scorecards are read for github.com repositories only")
	}
	return "github.com/" + parts[1] + "/" + parts[2], nil
}

func (p published) url(project string, target repository.Target) string {
	address := p.base + "/projects/" + project
	if target.RefKind == "commit" {
		address += "?commit=" + strings.ToLower(target.Ref)
	}
	return address
}

func (p published) fetch(ctx context.Context, project string, target repository.Target) (string, error) {
	client := commonshttp.NewClient().Timeout(publishedTimeout).RetryStrategy(commonshttp.RetryOnStatus(
		publishedAttempts, p.retryDelay, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout))
	response, err := client.R(ctx).Get(p.url(project, target))
	if err != nil {
		return "", fmt.Errorf("read published scorecard of %s: %w", project, err)
	}
	body, err := response.AsString()
	if err != nil {
		return "", fmt.Errorf("read published scorecard of %s: %w", project, err)
	}
	switch response.StatusCode {
	case http.StatusOK:
		return body, nil
	case http.StatusNotFound:
		revision := ""
		if target.RefKind == "commit" {
			revision = " at commit " + target.Ref
		}
		return "", fmt.Errorf("no published scorecard exists for %s%s: OpenSSF has not assessed it, "+
			"or its name is spelled with different capitals. Set source to %s to score it here", project, revision, sourceLocal)
	default:
		return "", fmt.Errorf("read published scorecard of %s: the API answered %d", project, response.StatusCode)
	}
}

// describes confirms the result is about the repository and commit asked for, and
// says which commit and day it is from.
func (d document) describes(project string, target repository.Target) error {
	switch {
	case d.Repo.Name != project:
		return fmt.Errorf("published scorecard is for %q, not %s", d.Repo.Name, project)
	case d.Date == "" || d.Repo.Commit == "":
		return fmt.Errorf("published scorecard of %s does not say when or at which commit it was scored", project)
	case target.RefKind == "commit" && !strings.EqualFold(d.Repo.Commit, target.Ref):
		return fmt.Errorf("published scorecard of %s is for commit %s, and this target names %s", project, d.Repo.Commit, target.Ref)
	}
	return nil
}

// choose keeps the checks asked for and returns those the result lacks. OpenSSF
// leaves out the checks that cost it the most API calls.
func (d *document) choose(names []string) (missing []string) {
	if len(names) == 0 {
		names = slices.DeleteFunc(checkNames(), func(name string) bool { return name == webhooks })
	} else {
		d.Checks = slices.DeleteFunc(d.Checks, func(scored check) bool { return !slices.Contains(names, scored.Name) })
	}
	for _, name := range names {
		if !slices.ContainsFunc(d.Checks, func(scored check) bool { return scored.Name == name }) {
			missing = append(missing, name)
		}
	}
	return missing
}

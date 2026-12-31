// Package githubalerts reads the security alerts GitHub itself keeps about a
// repository: Dependabot, code scanning and secret scanning.
//
// The other repository engines examine the code. This one asks what GitHub has
// already concluded, so an alert somebody dismissed there is not raised again
// here, and results other tools uploaded to code scanning are included.
package githubalerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

// EngineName is the identifier used in profiles, runs and the API.
const EngineName = "github"

const (
	publicAPI  = "https://api.github.com/"
	apiVersion = "2022-11-28"

	// closedWindow is how far back closed alerts are read. The store keeps a verdict, so
	// this only has to outlast the gap between two runs. Reading further would cost a
	// request per hundred alerts, and write a row for every check closed before then.
	closedWindow = 365 * 24 * time.Hour
)

// Engine reads one repository's alerts at a time.
type Engine struct {
	spec    engines.Spec
	baseURL string
}

var _ scan.Engine = Engine{}

func init() {
	engine, err := newEngine()
	if err != nil {
		panic(fmt.Sprintf("load github engine: %v", err))
	}
	scan.Register(engine)
}

func newEngine() (Engine, error) {
	names := make([]string, len(alertTypes))
	for i, kind := range alertTypes {
		names[i] = kind.name
	}
	variant, err := repository.Variant(
		"Security alerts GitHub holds about a git repository's default branch.",
		repository.Title+" GitHub alert options", engines.Sections{{
			ID:          "scan",
			Title:       "Scan",
			Description: "Which alerts are read.",
			SourceURL:   "https://docs.github.com/en/code-security",
			Properties: []engines.Field{engines.EnumList("alerts", "Alerts",
				"Read only these alerts. Empty reads every type.", names...)},
		}})
	if err != nil {
		return Engine{}, err
	}
	engine := Engine{baseURL: publicAPI, spec: engines.Spec{
		Name:        EngineName,
		Subject:     engines.SubjectProviderContexts,
		Title:       "GitHub security alerts",
		Description: "Open Dependabot, code scanning and secret scanning alerts of a GitHub repository.",
		DocsURL:     "https://docs.github.com/en/rest/dependabot/alerts",
		InProcess:   true,
		Version:     apiVersion,
		Options:     engines.OptionCatalog{Discriminator: "provider", Variants: []engines.OptionVariant{variant}},
		Defaults: engines.DefaultProfile{
			Name: "security-alerts",
			Comment: "Every open Dependabot, code scanning and secret scanning alert. Read-only:\n" +
				"alerts are read through the GitHub API, using the token in GITHUB_AUTH_TOKEN.",
			Config: map[string]any{"provider": repository.Provider},
		},
	}}
	if err := engine.spec.Validate(); err != nil {
		return Engine{}, err
	}
	return engine, nil
}

func (e Engine) Spec() engines.Spec { return e.spec }

// Risk is always safe: everything is read through GitHub's API.
func (Engine) Risk(map[string]any) engines.Risk { return engines.Safe() }

// source is a target known to be a GitHub repository whose alerts can answer for it.
type source struct {
	repository.Target
	slug slug
}

func sources(subjects []engines.ProviderContext) ([]source, error) {
	targets, err := repository.Targets(EngineName, subjects)
	if err != nil {
		return nil, err
	}
	out := make([]source, len(targets))
	for i, target := range targets {
		name, err := parseSlug(target.URL)
		if err != nil {
			return nil, fmt.Errorf("provider context %s: %w", target.ID, err)
		}
		if target.RefKind != "" && target.RefKind != "branch" {
			return nil, fmt.Errorf("provider context %s: GitHub's alerts describe the default branch, and this target names a %s", target.ID, target.RefKind)
		}
		out[i] = source{Target: target, slug: name}
	}
	return out, nil
}

// Run reads every repository the selector resolved, in sequence: they share one
// token and its rate limit.
func (e Engine) Run(ctx context.Context, run engines.Run, sink scan.Sink) (err error) {
	targets, err := sources(run.ProviderContexts)
	if err != nil {
		return err
	}
	credential, err := token(os.Getenv)
	if err != nil {
		return err
	}
	client, err := newClient(e.baseURL, credential, sink.Log)
	if err != nil {
		return err
	}
	file, err := os.Create(run.Out)
	if err != nil {
		return fmt.Errorf("create github findings: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	encoder := json.NewEncoder(file)
	stats := api.ScanStats{}
	var unread []error
	for index, target := range targets {
		read, err := client.readTarget(ctx, target, selected(run.Config))
		if err != nil {
			return fmt.Errorf("github alerts of %s: %w", target.ID, err)
		}
		// A repository nothing was read from was not examined. The others still are.
		if len(read.ran) == 0 {
			unread = append(unread, fmt.Errorf("no alert type ran on %s: %s not enabled there or not visible to the token",
				target.ID, strings.Join(read.notRun, ", ")))
		} else {
			if err := read.report(target, encoder, sink); err != nil {
				return err
			}
			stats.Hosts++
		}
		stats.Matched += float64(len(read.findings))
		stats.Errors += float64(len(read.notRun))
		stats.Total = stats.Matched + stats.Errors
		stats.Percent = float64(index+1) / float64(len(targets)) * 100
		sink.Stats(stats)
	}
	return errors.Join(unread...)
}

func selected(config map[string]any) []alertType {
	names := engines.StringList(config["alerts"])
	if len(names) == 0 {
		return alertTypes
	}
	var kinds []alertType
	for _, kind := range alertTypes {
		for _, name := range names {
			if kind.name == name {
				kinds = append(kinds, kind)
				break
			}
		}
	}
	return kinds
}

// reading is what GitHub answered about one repository.
type reading struct {
	findings []api.Finding
	// passed and suppressed are the checks whose every alert is closed: fixed, or
	// dismissed with the cause still there.
	passed, suppressed []string
	ran                []string
	// notRun are the alert types GitHub does not produce for the repository.
	notRun []string
}

// readTarget reads every selected alert type completely or fails: findings from
// part of a list would let the rest read as fixed.
func (c *client) readTarget(ctx context.Context, target source, kinds []alertType) (*reading, error) {
	branch, err := c.defaultBranch(ctx, target.slug)
	if err != nil {
		return nil, err
	}
	if target.Ref != "" && target.Ref != branch {
		return nil, fmt.Errorf("GitHub's alerts describe the default branch %q, and this target names branch %q", branch, target.Ref)
	}
	out := &reading{}
	for _, kind := range kinds {
		alerts, err := kind.readAll(ctx, c, target)
		var off *notRunError
		switch {
		case errors.As(err, &off):
			c.log(fmt.Sprintf("%s alerts did not run on %s: %s", kind.name, target.ID, off.reason))
			out.notRun = append(out.notRun, kind.name)
			continue
		case err != nil:
			return nil, kind.explain(err)
		}
		before := len(out.findings)
		out.ran = append(out.ran, kind.name)
		out.add(alerts)
		c.log(fmt.Sprintf("%s: %d open %s alerts", target.slug, len(out.findings)-before, kind.name))
	}
	return out, nil
}

// readAll reads the open alerts, then those closed lately. In that order an alert
// closed between the two is in both, and counts as open until the next run.
func (a alertType) readAll(ctx context.Context, c *client, target source) ([]entry, error) {
	request := listing{owner: "repos/" + target.slug.String(), state: "open", target: target.Target}
	open, err := a.read(ctx, c, request)
	if err != nil {
		return nil, err
	}
	request.state, request.since = a.closed, time.Now().Add(-closedWindow)
	closed, err := a.read(ctx, c, request)
	var off *notRunError
	if errors.As(err, &off) {
		return nil, fmt.Errorf("GitHub listed the open alerts but not the closed ones: %s", off.reason)
	}
	if err != nil {
		return nil, err
	}
	return append(open, closed...), nil
}

// add files one type's alerts. Several share a check, and the worst of them decides:
// open, then dismissed, then hidden, which says nothing, then fixed.
func (r *reading) add(alerts []entry) {
	checks := map[verdict]map[string]bool{stillOpen: {}, dismissed: {}, hidden: {}, fixed: {}}
	for _, alert := range alerts {
		checks[alert.verdict][alert.CheckID] = true
		if alert.verdict == stillOpen {
			r.findings = append(r.findings, alert.Finding())
		}
	}
	for _, check := range slices.Sorted(maps.Keys(checks[dismissed])) {
		if !checks[stillOpen][check] {
			r.suppressed = append(r.suppressed, check)
		}
	}
	for _, check := range slices.Sorted(maps.Keys(checks[fixed])) {
		if !checks[stillOpen][check] && !checks[dismissed][check] && !checks[hidden][check] {
			r.passed = append(r.passed, check)
		}
	}
}

func (r *reading) report(target source, encoder *json.Encoder, sink scan.Sink) error {
	resource := repository.Resource(target.ID, target.URL)
	resource.Passed, resource.Suppressed = r.passed, r.suppressed
	// Only Dependabot's alerts are advisories, and an advisory is what the store reads
	// as fixed once a run that looked for them leaves one out.
	resource.Partial = !slices.Contains(r.ran, dependabot)
	if err := sink.Resource(resource); err != nil {
		return err
	}
	for _, finding := range r.findings {
		if err := encoder.Encode(finding); err != nil {
			return fmt.Errorf("write github finding: %w", err)
		}
		if err := sink.Finding(finding); err != nil {
			return err
		}
	}
	return nil
}

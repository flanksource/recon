// Package scorecard drives OpenSSF Scorecard against a git repository.
//
// The other repository engines ask what is wrong with the code. Scorecard asks
// how the project is run: whether changes are reviewed, workflows hold more
// permission than they need, and releases are signed. Most of that is not in the
// repository's files, so it is read from the forge's API and needs a token.
package scorecard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/flanksource/deps/pkg/types"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

// EngineName is the identifier used in profiles, runs and the API.
const EngineName = "scorecard"

// Version is the constraint deps resolves.
const Version = ">=5.0.0"

// Where a score comes from. Published is chosen, never fallen back to: it can be
// days old and leaves checks out.
const (
	sourceLocal     = "local"
	sourcePublished = "published"
)

// credentials are the variables scorecard itself reads a GitHub identity from.
var credentials = []string{
	"GITHUB_AUTH_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "GH_AUTH_TOKEN", "GITHUB_APP_KEY_PATH",
}

// Engine runs scorecard against one repository at a time.
type Engine struct {
	spec      engines.Spec
	published published
}

var (
	_ scan.Engine         = Engine{}
	_ scan.BinaryOptional = Engine{}
)

func init() {
	engine, err := newEngine()
	if err != nil {
		panic(fmt.Sprintf("load scorecard engine: %v", err))
	}
	scan.Register(engine)
}

func newEngine() (Engine, error) {
	variant, err := repository.Variant(
		"How a git repository is maintained, scored by OpenSSF Scorecard from its forge's API.",
		repository.Title+" scorecard options", engines.Sections{{
			ID:          "scan",
			Title:       "Scan",
			Description: "Where the scores come from, and which checks run.",
			SourceURL:   "https://github.com/ossf/scorecard/blob/main/docs/checks.md",
			Properties: []engines.Field{
				engines.Enum("source", "Source",
					"local, the default, runs Scorecard and needs a GitHub token. published reads the result OpenSSF "+
						"already computed for a public repository, which needs none and may be days old.",
					sourceLocal, sourcePublished),
				engines.EnumList("checks", "Checks",
					"Run only these checks. Empty runs every one except Webhooks, which is experimental and has to be named.",
					checkNames()...),
			},
		}})
	if err != nil {
		return Engine{}, err
	}
	engine := Engine{published: published{base: publishedAPI, retryDelay: time.Second}, spec: engines.Spec{
		Name:        EngineName,
		Subject:     engines.SubjectProviderContexts,
		Binary:      EngineName,
		Title:       "OpenSSF Scorecard",
		Description: "Supply-chain practices of a repository: reviews, workflow permissions, pinning and signing.",
		DocsURL:     "https://scorecard.dev/",
		Install:     installPackage(),
		Version:     Version,
		Options:     engines.OptionCatalog{Discriminator: "provider", Variants: []engines.OptionVariant{variant}},
		Defaults: engines.DefaultProfile{
			Name: "all-checks",
			Comment: "Every Scorecard check. Read-only: the repository and its settings are read\n" +
				"through the GitHub API, using the token in GITHUB_AUTH_TOKEN.",
			Config: map[string]any{"provider": repository.Provider},
		},
		Profiles: []engines.DefaultProfile{{
			Name: "published-score",
			Comment: "The score OpenSSF already published for a public GitHub repository. Needs no\n" +
				"token. It can be days old, and leaves out the checks OpenSSF does not run.",
			Config: map[string]any{"provider": repository.Provider, "source": sourcePublished},
		}},
	}}
	if err := engine.spec.Validate(); err != nil {
		return Engine{}, err
	}
	return engine, nil
}

func (e Engine) Spec() engines.Spec { return e.spec }

// NeedsBinary is false for a published result, which is read rather than computed.
func (Engine) NeedsBinary(config map[string]any) bool { return config["source"] != sourcePublished }

// Risk is always safe: everything is read through the forge's API.
func (Engine) Risk(map[string]any) engines.Risk { return engines.Safe() }

func installPackage() types.Package {
	assets := map[string]string{}
	for _, platform := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"} {
		assets[platform] = "scorecard_{{.version}}_{{.os}}_{{.arch}}.tar.gz"
	}
	return types.Package{
		Name:            EngineName,
		Manager:         "github_release",
		Repo:            "ossf/scorecard",
		AssetPatterns:   assets,
		ChecksumFile:    "scorecard_checksums.txt",
		PreInstalled:    []string{EngineName},
		VersionCommand:  "version",
		VersionRegex:    `GitVersion:\s+v?(\d+\.\d+\.\d+)`,
		FallbackVersion: "latest",
	}
}

// ReportFile names the retained report for one target. It holds the checks that
// passed as well, with their scores, which findings do not.
func ReportFile(targetID string) string { return "scorecard-" + scan.ContextSlug(targetID) + ".json" }

// Run scores every repository the selector resolved, in sequence: they share one
// token and its rate limit.
func (e Engine) Run(ctx context.Context, run engines.Run, sink scan.Sink) (err error) {
	targets, err := repository.Targets(EngineName, run.ProviderContexts)
	if err != nil {
		return err
	}
	score := scanTarget
	if run.Config["source"] == sourcePublished {
		score = e.published.scanTarget
	} else if !authenticated(os.LookupEnv) {
		return fmt.Errorf("scorecard needs a GitHub token: set %s in the environment recon runs in", credentials[0])
	}
	file, err := os.Create(run.Out)
	if err != nil {
		return fmt.Errorf("create scorecard findings: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	encoder := json.NewEncoder(file)
	stats := api.ScanStats{PassRecorded: true}
	verdicts := map[string]int{}
	for index, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		report, err := score(ctx, run, target, sink)
		if err != nil {
			return fmt.Errorf("scorecard against %s: %w", target.ID, err)
		}
		if err := report.record(encoder, sink); err != nil {
			return err
		}
		stats.Hosts++
		stats.Matched += float64(len(report.findings))
		stats.Passed += float64(len(report.resource.Passed))
		stats.Errors += float64(report.notRun)
		stats.Total = stats.Matched + stats.Passed + stats.Errors
		stats.Percent = float64(index+1) / float64(len(targets)) * 100
		report.count(verdicts)
		// A finished run resolves a check it did not restate on one repository when it
		// has a verdict on another. A check that did not run says nothing, so a run with
		// such a gap must not claim every check has a verdict.
		if index == len(targets)-1 && uneven(verdicts, len(targets)) {
			stats.PassRecorded = false
			sink.Log("some checks ran on only some of the repositories: findings this run does not mention stay open")
		}
		sink.Stats(stats)
	}
	return nil
}

func (p parsed) record(encoder *json.Encoder, sink scan.Sink) error {
	if err := sink.Resource(p.resource); err != nil {
		return err
	}
	for _, finding := range p.findings {
		if err := encoder.Encode(finding); err != nil {
			return fmt.Errorf("write scorecard finding: %w", err)
		}
		if err := sink.Finding(finding); err != nil {
			return err
		}
	}
	return nil
}

func scanTarget(ctx context.Context, run engines.Run, target repository.Target, sink scan.Sink) (*parsed, error) {
	report := filepath.Join(run.WorkDir, ReportFile(target.ID))
	args, err := argv(run.Config, target, report)
	if err != nil {
		return nil, err
	}
	sink.Log("scoring " + repository.Normalize(target.URL))
	invocation := &engines.Invocation{
		Bin: run.Bin, Args: args, WorkDir: run.WorkDir, Env: environment(run.Config),
		Stdout: scan.LogWriter{Sink: sink}, Stderr: scan.LogWriter{Sink: sink},
	}
	result := invocation.Run(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Scorecard writes its report and then exits non-zero when any one check hit a
	// runtime error. That check is recorded as not run and the rest are still
	// answers, so the exit code only decides when there is no usable report.
	scored, err := readReport(report, target)
	if err != nil {
		return nil, errors.Join(err, result.Err)
	}
	if result.ExitCode != 0 {
		sink.Log(fmt.Sprintf("scorecard exited %d: %d checks did not run", result.ExitCode, scored.notRun))
	}
	return scored, nil
}

// environment turns on the one check scorecard refuses to run otherwise.
func environment(config map[string]any) map[string]string {
	if !slices.Contains(engines.StringList(config["checks"]), webhooks) {
		return nil
	}
	return map[string]string{"SCORECARD_EXPERIMENTAL": "1"}
}

func argv(config map[string]any, target repository.Target, report string) ([]string, error) {
	args := []string{"--repo=" + repository.Normalize(target.URL), "--format=json", "--show-details", "--output=" + report}
	switch target.RefKind {
	case "":
	case "commit":
		args = append(args, "--commit="+target.Ref)
	default:
		return nil, fmt.Errorf("scorecard scores the default branch or one commit, and this target names a %s", target.RefKind)
	}
	if checks := engines.StringList(config["checks"]); len(checks) > 0 {
		args = append(args, "--checks="+strings.Join(checks, ","))
	}
	return args, nil
}

func authenticated(lookup func(string) (string, bool)) bool {
	for _, name := range credentials {
		if value, _ := lookup(name); value != "" {
			return true
		}
	}
	return false
}

// Command renders the equivalent command line for the record kept on the scan.
// It describes the first target only, as trivy's does.
func (e Engine) Command(run engines.Run) []string {
	bin := run.Bin
	if bin == "" {
		bin = EngineName
	}
	targets, err := repository.Targets(EngineName, run.ProviderContexts)
	if err == nil && run.Config["source"] == sourcePublished {
		if project, err := publishedProject(targets[0]); err == nil {
			return []string{"curl", "--fail", e.published.url(project, targets[0])}
		}
	} else if err == nil {
		var args []string
		if args, err = argv(run.Config, targets[0], filepath.Join(run.WorkDir, ReportFile(targets[0].ID))); err == nil {
			return append([]string{bin}, args...)
		}
	}
	return []string{bin, "<invalid scorecard command>"}
}

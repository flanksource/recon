// Package repomap drives flanksource's repomap against a git repository.
//
// It answers two questions the other repository engines do not. Which container
// images the repository names, in Dockerfiles and Kubernetes manifests, are
// vulnerable: trivy scans the images a target names and never follows the ones a
// repository runs on. And why a vulnerable Go module is there: the import chain
// that brings it in, and a version no open alert covers.
//
// What it leaves out is deliberate. An outdated dependency is not a finding, and
// GitHub Actions on mutable refs are zizmor's and scorecard's to report.
package repomap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/flanksource/deps/pkg/types"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

// EngineName is the identifier used in profiles, runs and the API.
const EngineName = "repomap"

// Version is the release the report fixtures were recorded with. The report says
// which items failed, and nothing in it says which version wrote it.
const Version = ">=0.7.0"

// The values of the scanners option.
const (
	scanImages       = "images"
	scanDependencies = "dependencies"
)

// managers is what repomap calls the files each scanner reads.
//
// Go alone for dependencies. For npm and pnpm repomap runs the package manager
// inside the checkout, where npm expands ${GITHUB_TOKEN} in a committed .npmrc and
// sends it to whichever registry that file names.
var managers = map[string]string{scanImages: "image", scanDependencies: "go"}

// Engine runs repomap against one repository at a time.
type Engine struct{ spec engines.Spec }

var _ scan.Engine = Engine{}

func init() {
	engine, err := newEngine()
	if err != nil {
		panic(fmt.Sprintf("load repomap engine: %v", err))
	}
	scan.Register(engine)
}

var options = engines.Sections{{
	ID:          "scan",
	Title:       "Scan",
	Description: "What is looked for in the repository.",
	SourceURL:   "https://github.com/flanksource/repomap",
	Properties: []engines.Field{
		engines.EnumList("scanners", "Scanners",
			"images scans the container images named in Dockerfiles and Kubernetes manifests, and needs trivy. "+
				"dependencies explains the open Dependabot alerts on Go modules, and needs go and a GitHub token.",
			scanImages, scanDependencies),
	},
}}

func newEngine() (Engine, error) {
	variant, err := repository.Variant(
		"Vulnerable container images a git repository uses, and why its vulnerable Go modules are there.",
		repository.Title+" repomap options", options)
	if err != nil {
		return Engine{}, err
	}
	engine := Engine{spec: engines.Spec{
		Name:            EngineName,
		Subject:         engines.SubjectProviderContexts,
		Binary:          EngineName,
		Title:           "repomap",
		Description:     "Vulnerable container images a repository uses, and why its vulnerable Go modules are there.",
		DocsURL:         "https://github.com/flanksource/repomap",
		Install:         installPackage(),
		Version:         Version,
		Options:         engines.OptionCatalog{Discriminator: "provider", Variants: []engines.OptionVariant{variant}},
		ValidateOptions: validateOptions,
		Defaults: engines.DefaultProfile{
			Name: "deployed-images",
			Comment: "The container images named in a repository's Dockerfiles and Kubernetes\n" +
				"manifests, scanned with trivy, with the tag that fixes them. Read-only: the\n" +
				"repository is cloned and the images are read from their registries.",
			Config: map[string]any{"provider": repository.Provider, "scanners": []any{scanImages}},
		},
		Profiles: []engines.DefaultProfile{{
			Name: "go-dependency-fixes",
			Comment: "Open Dependabot alerts on Go modules, with what imports each one and the version\n" +
				"to upgrade to. Reads the alerts with the token in GITHUB_TOKEN or GH_TOKEN.",
			Config: map[string]any{"provider": repository.Provider, "scanners": []any{scanDependencies}},
		}},
	}}
	if err := engine.spec.Validate(); err != nil {
		return Engine{}, err
	}
	return engine, nil
}

func validateOptions(config map[string]any) error {
	if len(engines.StringList(config["scanners"])) == 0 {
		return fmt.Errorf("repomap needs at least one of the scanners %s and %s", scanImages, scanDependencies)
	}
	return nil
}

func (e Engine) Spec() engines.Spec { return e.spec }

// Risk is always safe: the repository is cloned and read, and repomap only checks.
func (Engine) Risk(map[string]any) engines.Risk { return engines.Safe() }

func installPackage() types.Package {
	assets := map[string]string{}
	for _, platform := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"} {
		assets[platform] = "repomap-{{.os}}-{{.arch}}"
	}
	return types.Package{
		Name:            EngineName,
		Manager:         "github_release",
		Repo:            "flanksource/repomap",
		AssetPatterns:   assets,
		ChecksumFile:    "checksums.txt",
		PreInstalled:    []string{EngineName},
		VersionCommand:  "version",
		VersionRegex:    `repomap v?(\d+\.\d+\.\d+)`,
		FallbackVersion: "latest",
	}
}

// ReportFile names the retained report for one target.
func ReportFile(targetID string) string { return "repomap-" + scan.ContextSlug(targetID) + ".json" }

// Run scans every repository the selector resolved, in sequence.
func (e Engine) Run(ctx context.Context, run engines.Run, sink scan.Sink) (err error) {
	targets, err := repository.Targets(EngineName, run.ProviderContexts)
	if err != nil {
		return err
	}
	environment, err := prepare(run, targets)
	if err != nil {
		return err
	}
	file, err := os.Create(run.Out)
	if err != nil {
		return fmt.Errorf("create repomap findings: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	encoder := json.NewEncoder(file)
	stats, total := api.ScanStats{}, coverage{}
	for index, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		report, err := scanTarget(ctx, invoker{run: run, environment: environment, sink: sink}, target)
		if err != nil {
			return fmt.Errorf("repomap against %s: %w", target.ID, err)
		}
		if err := report.record(encoder, sink); err != nil {
			return err
		}
		total.add(report.coverage)
		stats.Hosts++
		stats.Matched += float64(len(report.findings))
		stats.Errors = float64(total.notRun())
		stats.Total = stats.Matched + stats.Errors + float64(total.clean)
		stats.Percent = float64(index+1) / float64(len(targets)) * 100
		sink.Stats(stats)
	}
	return total.verdict()
}

func (p parsed) record(encoder *json.Encoder, sink scan.Sink) error {
	if err := sink.Resource(p.resource); err != nil {
		return err
	}
	for _, reason := range p.gaps {
		sink.Log("not checked: " + reason)
	}
	for _, finding := range p.findings {
		if err := encoder.Encode(finding); err != nil {
			return fmt.Errorf("write repomap finding: %w", err)
		}
		if err := sink.Finding(finding); err != nil {
			return err
		}
	}
	return nil
}

func scanTarget(ctx context.Context, in invoker, target repository.Target) (_ *parsed, err error) {
	in.sink.Log("checking out " + target.URL)
	worktree, err := repository.Checkout(ctx, in.run.GitCache, target)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, worktree.Release()) }()
	// repomap prints paths relative to its physical working directory.
	if in.checkout, err = filepath.EvalSymlinks(worktree.Dir); err != nil {
		return nil, fmt.Errorf("resolve the checkout of %s: %w", target.ID, err)
	}
	body, result, err := in.capture(ctx, argv(in.run.Config, target, filepath.Base(in.checkout)))
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(in.run.WorkDir, ReportFile(target.ID)), body, 0o600); err != nil {
		return nil, fmt.Errorf("write repomap report: %w", err)
	}
	rows, err := readRows(body, in.checkout)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("exited %d: %w", result.ExitCode, err), result.Err)
	}
	// repomap exits non-zero when any one item failed, and says which in its report.
	// Any other failure means the report is not the whole answer.
	if result.ExitCode != 0 && !slices.ContainsFunc(rows, func(r row) bool { return r.Error != "" }) {
		return nil, errors.Join(fmt.Errorf("exited %d and its report names no failure", result.ExitCode), result.Err)
	}
	found, err := in.locate(ctx, rows)
	if err != nil {
		return nil, err
	}
	return interpret(rows, found, target)
}

// invoker runs repomap for one scan.
type invoker struct {
	run         engines.Run
	environment map[string]string
	sink        scan.Sink
	checkout    string
}

func (in invoker) capture(ctx context.Context, args []string) ([]byte, engines.Result, error) {
	var stdout bytes.Buffer
	// Not run from the checkout: trivy, which repomap starts, honours a .trivyignore
	// and a trivy.yaml in its working directory. The one above holds only checkouts.
	invocation := &engines.Invocation{
		Bin: in.run.Bin, Args: args, WorkDir: filepath.Dir(in.checkout), Env: in.environment,
		Stdout: &stdout, Stderr: scan.LogWriter{Sink: in.sink},
	}
	result := invocation.Run(ctx)
	return stdout.Bytes(), result, ctx.Err()
}

var output = []string{"--json", "--no-progress", "--no-color"}

// argv is a check, which resolves and reports and never writes to the repository.
func argv(config map[string]any, target repository.Target, checkout string) []string {
	scanners := engines.StringList(config["scanners"])
	selected := make([]string, 0, len(scanners))
	for _, scanner := range scanners {
		selected = append(selected, managers[scanner])
	}
	args := []string{"deps", "update", checkout, "--security", "--check", "--manager", strings.Join(selected, ",")}
	if slices.Contains(scanners, scanDependencies) {
		// The checkout has no origin for repomap to read the repository's name from.
		args = append(args, "--repo", repository.Normalize(target.URL))
	}
	return append(args, output...)
}

// Command renders the equivalent command line for the record kept on the scan.
// It describes the first target only, as trivy's does.
func (e Engine) Command(run engines.Run) []string {
	bin := run.Bin
	if bin == "" {
		bin = EngineName
	}
	targets, err := repository.Targets(EngineName, run.ProviderContexts)
	if err != nil {
		return []string{bin, "<invalid repomap command>"}
	}
	return append([]string{bin}, argv(run.Config, targets[0], scan.ContextSlug(targets[0].ID))...)
}

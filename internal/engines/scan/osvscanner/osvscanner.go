// Package osvscanner drives Google's OSV-Scanner against a git repository.
//
// It answers the question trivy's vuln scanner answers, from a different
// database: every dependency a lockfile or manifest pins, checked against OSV.
// Running both is deliberate. Each knows advisories the other does not, and OSV
// names every id one advisory is known by, which is what lets recon recognise
// the ones they share.
package osvscanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/flanksource/deps/pkg/types"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

// EngineName is the identifier used in profiles, runs and the API.
const EngineName = "osv-scanner"

// Version is the constraint deps resolves: --allow-no-lockfiles and the scan
// source subcommand are v2, and the report shape has been stable across it.
const Version = ">=2.0.0"

// foundVulnerabilities is how osv-scanner says the scan worked and found some.
const foundVulnerabilities = 1

// Engine runs osv-scanner against one repository at a time.
type Engine struct {
	spec engines.Spec
	// advisoryAPI is where severities the report lacks are looked up.
	advisoryAPI string
}

var _ scan.Engine = Engine{}

func init() {
	engine, err := newEngine()
	if err != nil {
		panic(fmt.Sprintf("load osv-scanner engine: %v", err))
	}
	scan.Register(engine)
}

var options = engines.Sections{{
	ID:          "scan",
	Title:       "Scan",
	Description: "Which dependencies are read.",
	SourceURL:   "https://google.github.io/osv-scanner/usage/scan-source",
	Properties: []engines.Field{
		engines.StrList("exclude", "Exclude directories",
			"Directories not to read: a name, g:<glob> or r:<regex>."),
		engines.Bool("no-resolve", "Declared dependencies only",
			"Do not resolve the transitive dependencies of manifests that have no lockfile."),
	},
}}

func newEngine() (Engine, error) {
	variant, err := repository.Variant(
		"Known vulnerabilities in the dependencies a git repository's lockfiles and manifests pin.",
		repository.Title+" osv-scanner options", options)
	if err != nil {
		return Engine{}, err
	}
	engine := Engine{advisoryAPI: advisoryAPI, spec: engines.Spec{
		Name:        EngineName,
		Subject:     engines.SubjectProviderContexts,
		Binary:      EngineName,
		Title:       "OSV-Scanner",
		Description: "Known vulnerabilities in a repository's dependencies, from the OSV database.",
		DocsURL:     "https://google.github.io/osv-scanner/",
		Install:     installPackage(),
		Version:     Version,
		Options:     engines.OptionCatalog{Discriminator: "provider", Variants: []engines.OptionVariant{variant}},
		Defaults: engines.DefaultProfile{
			Name: "repository-dependencies",
			Comment: "Every dependency a repository's lockfiles and manifests pin, checked against\n" +
				"the OSV database. Read-only: the repository is cloned and analysed locally, and\n" +
				"package names, versions and advisory ids are sent to osv.dev.",
			Config: map[string]any{"provider": repository.Provider},
		},
	}}
	if err := engine.spec.Validate(); err != nil {
		return Engine{}, err
	}
	return engine, nil
}

func (e Engine) Spec() engines.Spec { return e.spec }

// Risk is always safe: the repository is cloned and read.
func (Engine) Risk(map[string]any) engines.Risk { return engines.Safe() }

func installPackage() types.Package {
	assets := map[string]string{}
	for _, platform := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"} {
		assets[platform] = "osv-scanner_{{.os}}_{{.arch}}"
	}
	return types.Package{
		Name:            EngineName,
		Manager:         "github_release",
		Repo:            "google/osv-scanner",
		AssetPatterns:   assets,
		ChecksumFile:    "osv-scanner_SHA256SUMS",
		PreInstalled:    []string{EngineName},
		VersionCommand:  "--version",
		VersionRegex:    `osv-scanner version:\s+v?(\d+\.\d+\.\d+)`,
		FallbackVersion: "latest",
	}
}

// ReportFile names the retained report for one target.
func ReportFile(targetID string) string { return "osv-scanner-" + scan.ContextSlug(targetID) + ".json" }

// Run scans every repository the selector resolved, in sequence.
func (e Engine) Run(ctx context.Context, run engines.Run, sink scan.Sink) (err error) {
	targets, err := repository.Targets(EngineName, run.ProviderContexts)
	if err != nil {
		return err
	}
	file, err := os.Create(run.Out)
	if err != nil {
		return fmt.Errorf("create osv-scanner findings: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	encoder := json.NewEncoder(file)
	stats := api.ScanStats{}
	looked := newLookups(e.advisoryAPI, time.Second)
	for index, target := range targets {
		if err := ctx.Err(); err != nil {
			return err
		}
		report, err := scanTarget(ctx, run, target, looked, sink)
		if err != nil {
			return fmt.Errorf("osv-scanner against %s: %w", target.ID, err)
		}
		// Reported even when nothing was wrong with it, so a clean repository is a
		// row rather than an absence.
		if err := sink.Resource(repository.Resource(target.ID, target.URL)); err != nil {
			return err
		}
		for _, finding := range report.findings {
			if err := encoder.Encode(finding); err != nil {
				return fmt.Errorf("write osv-scanner finding: %w", err)
			}
			if err := sink.Finding(finding); err != nil {
				return err
			}
		}
		stats.Hosts++
		stats.Matched += float64(len(report.findings))
		stats.Total += float64(len(report.findings))
		stats.Percent = float64(index+1) / float64(len(targets)) * 100
		sink.Stats(stats)
	}
	return nil
}

func scanTarget(
	ctx context.Context, run engines.Run, target repository.Target, looked *lookups, sink scan.Sink,
) (_ *parsed, err error) {
	checkout := checkoutDir(run, target)
	// The clone is scratch. Left in the run's directory it would be retained as an
	// artifact, and it is a copy of someone's source.
	defer func() { err = errors.Join(err, os.RemoveAll(checkout)) }()

	sink.Log("cloning " + target.URL)
	if err := repository.Clone(ctx, target, checkout, scan.LogWriter{Sink: sink}); err != nil {
		return nil, err
	}
	report := filepath.Join(run.WorkDir, ReportFile(target.ID))
	invocation := &engines.Invocation{
		Bin: run.Bin, Args: argv(run.Config, report, checkout), WorkDir: run.WorkDir,
		Stdout: scan.LogWriter{Sink: sink}, Stderr: scan.LogWriter{Sink: sink},
	}
	result := invocation.Run(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if result.ExitCode != 0 && result.ExitCode != foundVulnerabilities {
		return nil, errors.Join(fmt.Errorf("exited %d", result.ExitCode), result.Err)
	}
	return readReport(ctx, reportFile{path: report, checkout: checkout, target: target}, looked, sink)
}

type reportFile struct {
	path, checkout string
	target         repository.Target
}

func readReport(ctx context.Context, file reportFile, looked *lookups, sink scan.Sink) (*parsed, error) {
	report, err := loadReport(file.path)
	if err != nil {
		return nil, err
	}
	if err := looked.resolve(ctx, report.unrated(), sink.Log); err != nil {
		return nil, err
	}
	return report.parse(file.checkout, file.target, looked)
}

func checkoutDir(run engines.Run, target repository.Target) string {
	return filepath.Join(run.WorkDir, "checkout-"+scan.ContextSlug(target.ID))
}

func argv(config map[string]any, report, checkout string) []string {
	args := []string{"scan", "source", "--recursive", "--format", "json", "--output-file", report,
		// A repository with nothing to resolve is a clean one, not a failed scan.
		"--allow-no-lockfiles",
		// The checkout is in the run directory, which an enclosing repository may well
		// ignore. osv-scanner would apply that, find no manifest and report it clean.
		"--no-ignore"}
	if config["no-resolve"] == true {
		args = append(args, "--no-resolve")
	}
	for _, pattern := range engines.StringList(config["exclude"]) {
		args = append(args, "--x-exclude", pattern)
	}
	return append(args, checkout)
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
		return []string{bin, "<invalid osv-scanner command>"}
	}
	return append([]string{bin}, argv(run.Config,
		filepath.Join(run.WorkDir, ReportFile(targets[0].ID)), checkoutDir(run, targets[0]))...)
}

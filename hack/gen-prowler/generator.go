package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/flanksource/recon/internal/engines/scan/prowler/arguments"
	"github.com/flanksource/recon/internal/engines/scan/prowler/catalog"
	"github.com/flanksource/recon/internal/engines/scan/prowler/schema"
)

const prowlerRepository = "https://github.com/prowler-cloud/prowler.git"

type Options struct {
	RepositoryRoot string
	SourceDir      string
	BridgePath     string
	Check          bool
	// Catalog writes only the check catalogue, which is not committed.
	Catalog bool
}

func Generate(ctx context.Context, options Options) error {
	resolved, err := resolveOptions(options)
	if err != nil {
		return err
	}
	if resolved.SourceDir == "" {
		if resolved.SourceDir, err = fetchPinnedSource(ctx, resolved.RepositoryRoot); err != nil {
			return err
		}
	}
	if err := validatePinnedSource(ctx, resolved.SourceDir); err != nil {
		return err
	}
	if resolved.Catalog {
		return generateCatalog(resolved)
	}
	argumentData, err := exportArguments(ctx, resolved)
	if err != nil {
		return err
	}
	argumentCatalog, err := arguments.LoadJSON(argumentData)
	if err != nil {
		return err
	}
	catalogData, _, err := catalog.Generate(resolved.SourceDir)
	if err != nil {
		return err
	}
	checkCatalog, err := catalog.Unmarshal(catalogData)
	if err != nil {
		return err
	}
	artifacts, err := buildArtifacts(argumentCatalog, checkCatalog)
	if err != nil {
		return err
	}
	if err := validatePortableArtifacts(resolved.RepositoryRoot, artifacts); err != nil {
		return err
	}
	if resolved.Check {
		return checkArtifacts(os.DirFS(resolved.RepositoryRoot), artifacts)
	}
	if err := writeArtifacts(resolved.RepositoryRoot, artifacts); err != nil {
		return err
	}
	return checkArtifacts(os.DirFS(resolved.RepositoryRoot), artifacts)
}

func resolveOptions(options Options) (Options, error) {
	if options.RepositoryRoot == "" {
		options.RepositoryRoot = "."
	}
	root, err := filepath.Abs(options.RepositoryRoot)
	if err != nil {
		return Options{}, fmt.Errorf("resolve repository root: %w", err)
	}
	options.RepositoryRoot = root
	if options.SourceDir != "" && !filepath.IsAbs(options.SourceDir) {
		options.SourceDir = filepath.Join(root, options.SourceDir)
	}
	if options.BridgePath == "" {
		options.BridgePath = filepath.Join(root, "hack", "gen-prowler", "export.py")
	} else if !filepath.IsAbs(options.BridgePath) {
		options.BridgePath = filepath.Join(root, options.BridgePath)
	}
	return options, nil
}

// generateCatalog writes the catalogue once it matches the digest recorded in
// the committed schema manifest, so a build embeds exactly what was reviewed.
func generateCatalog(options Options) error {
	data, manifest, err := catalog.Generate(options.SourceDir)
	if err != nil {
		return err
	}
	registry, err := schema.Embedded()
	if err != nil {
		return err
	}
	if manifest.Digest != registry.Manifest.CatalogDigest {
		return fmt.Errorf("prowler catalogue digest is %s, but the committed schema manifest records %s: regenerate the schemas",
			manifest.Digest, registry.Manifest.CatalogDigest)
	}
	path := filepath.Join(options.RepositoryRoot, filepath.FromSlash(catalogArtifactPath))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("write the Prowler catalogue: %w", err)
	}
	return nil
}

// fetchPinnedSource returns a checkout of the pinned commit under .tmp, which it
// reuses when an earlier run already fetched it.
func fetchPinnedSource(ctx context.Context, root string) (string, error) {
	source := filepath.Join(root, ".tmp", "prowler-"+schema.PinnedCommit)
	if _, err := os.Stat(filepath.Join(source, "prowler")); err == nil {
		return source, nil
	}
	if err := os.MkdirAll(source, 0o755); err != nil {
		return "", fmt.Errorf("create the Prowler source directory: %w", err)
	}
	for _, arguments := range [][]string{
		{"init", "--quiet"},
		{"fetch", "--quiet", "--depth", "1", prowlerRepository, schema.PinnedCommit},
		{"checkout", "--quiet", "--detach", "FETCH_HEAD"},
	} {
		if _, err := gitOutput(ctx, source, arguments...); err != nil {
			return "", err
		}
	}
	return source, nil
}

func validatePinnedSource(ctx context.Context, source string) error {
	head, err := gitOutput(ctx, source, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if head != schema.PinnedCommit {
		return fmt.Errorf("prowler source commit drift: expected %s, got %s", schema.PinnedCommit, head)
	}
	status, err := gitOutput(ctx, source, "status", "--porcelain", "--untracked-files=all")
	if err != nil {
		return err
	}
	if status != "" {
		return fmt.Errorf("prowler source has local changes; generation requires the exact pinned tree:\n%s", status)
	}
	return nil
}

func gitOutput(ctx context.Context, source string, arguments ...string) (string, error) {
	commandArguments := append([]string{"-C", source}, arguments...)
	command := exec.CommandContext(ctx, "git", commandArguments...)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("git %s in the Prowler source: %w: %s", arguments[0], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(output)), nil
}

func exportArguments(ctx context.Context, options Options) ([]byte, error) {
	uv, err := exec.LookPath("uv")
	if err != nil {
		return nil, fmt.Errorf("generate Prowler schemas: uv is required: %w", err)
	}
	venv := filepath.Join(options.RepositoryRoot, ".tmp", "prowler-generator-venv")
	cache := filepath.Join(options.RepositoryRoot, ".tmp", "uv-cache")
	if err := os.MkdirAll(filepath.Dir(venv), 0o755); err != nil {
		return nil, fmt.Errorf("create Prowler generator scratch directory: %w", err)
	}
	command := exec.CommandContext(
		ctx, uv, "run", "--project", options.SourceDir, "--locked", "python",
		options.BridgePath, "--source", options.SourceDir,
	)
	command.Dir = options.SourceDir
	command.Env = append(os.Environ(), "UV_PROJECT_ENVIRONMENT="+venv, "UV_CACHE_DIR="+cache)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	output, err := command.Output()
	if err != nil {
		return nil, fmt.Errorf("export Prowler argparse metadata: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return output, nil
}

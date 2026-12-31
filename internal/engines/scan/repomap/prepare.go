package repomap

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"

	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan"
	"github.com/flanksource/recon/internal/engines/scan/repository"
	"github.com/flanksource/recon/internal/engines/scan/trivy"
)

// credentials are the variables repomap reads its GitHub token from.
var credentials = []string{"GITHUB_TOKEN", "GH_TOKEN"}

// onGitHub is every spelling of a GitHub repository repomap accepts.
var onGitHub = regexp.MustCompile(`^(https://github\.com/|ssh://git@github\.com/|git@github\.com:)[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// prepare checks everything the selected scanners need before anything is cloned,
// and returns the environment repomap runs in.
func prepare(run engines.Run, targets []repository.Target) (map[string]string, error) {
	scanners := engines.StringList(run.Config["scanners"])
	// A go.work above the run's directory is not the repository's, and go would
	// apply it to the checkout.
	environment := map[string]string{"GOWORK": "off"}
	var problems []error
	if slices.Contains(scanners, scanImages) {
		tool, err := findTrivy(run.Bin)
		if err != nil {
			problems = append(problems, fmt.Errorf("the %s scanner runs trivy: %w", scanImages, err))
		}
		environment["PATH"] = filepath.Dir(tool) + string(os.PathListSeparator) + os.Getenv("PATH")
	}
	if slices.Contains(scanners, scanDependencies) {
		problems = append(problems, dependencyRequirements(targets)...)
	}
	return environment, errors.Join(problems...)
}

// findTrivy looks where recon looks for its own trivy engine: beside repomap, which
// is recon's binary directory when recon installed it, then on PATH. repomap starts
// trivy by name, so the directory it is in has to come first on its PATH.
func findTrivy(repomap string) (string, error) {
	engine, err := scan.Get(trivy.EngineName)
	if err != nil {
		return "", err
	}
	return engines.NewProvisioner(filepath.Dir(repomap)).Resolve(engine.Spec())
}

func dependencyRequirements(targets []repository.Target) []error {
	var problems []error
	if !slices.ContainsFunc(credentials, func(name string) bool { return os.Getenv(name) != "" }) {
		problems = append(problems, fmt.Errorf("the %s scanner reads Dependabot alerts: "+
			"set %s or %s in the environment recon runs in", scanDependencies, credentials[0], credentials[1]))
	}
	if _, err := exec.LookPath("go"); err != nil {
		problems = append(problems, fmt.Errorf("the %s scanner asks go what imports a module: %w", scanDependencies, err))
	}
	for _, target := range targets {
		if url := repository.Normalize(target.URL); !onGitHub.MatchString(url) {
			problems = append(problems, fmt.Errorf("the %s scanner reads Dependabot alerts, and %s is not a GitHub repository: %s",
				scanDependencies, target.ID, url))
		}
	}
	return problems
}

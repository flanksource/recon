package engines

import (
	"context"
	"fmt"
	"time"

	"github.com/flanksource/deps/pkg/version"
)

// Check verifies an engine's local runtime without provisioning or running a scan.
func (p *Provisioner) Check(ctx context.Context, spec Spec) (string, error) {
	path, err := p.locate(spec)
	if err != nil {
		return "", err
	}
	if spec.CheckDependencies != nil {
		if err := spec.CheckDependencies(); err != nil {
			return "", err
		}
	}
	if spec.InProcess {
		return fmt.Sprintf("%s %s", spec.Version, path), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	installed, err := installedVersion(ctx, spec, path)
	if err != nil {
		return "", err
	}
	constraint, err := version.ParseConstraint(spec.Version)
	if err != nil {
		return "", err
	}
	if !constraint.Check(installed) {
		instructions := spec.InstallInstructions
		if spec.Provisioning == ProvisioningManaged {
			instructions = fmt.Sprintf("run `reconctl engine install %s --force`", spec.Name)
		}
		return "", fmt.Errorf("%s reports version %s, requires %s: %s", path, installed, spec.Version, instructions)
	}
	return fmt.Sprintf("%s (%s)", installed, path), nil
}

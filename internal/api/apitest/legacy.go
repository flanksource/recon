// Package apitest holds test support shared by packages that replay target
// documents captured before the current schema version.
package apitest

import "github.com/flanksource/recon/internal/api"

// UpgradeLegacyTarget brings a document written before TargetVersion 3 to the
// current shape: a host target's identity is its host, and its bare profile
// names were nuclei scan profiles.
func UpgradeLegacyTarget(target *api.TargetDocument) {
	if target.Version >= api.TargetVersion {
		return
	}
	target.ID = target.Host
	for i, profile := range target.Profiles {
		target.Profiles[i] = "scan:nuclei:" + profile
	}
}

// UpgradeLegacyDocument is UpgradeLegacyTarget for a document decoded as plain
// JSON, for comparisons that must not round-trip through the Go type and so
// lose a field it does not model.
func UpgradeLegacyDocument(document map[string]any) {
	version, _ := document["version"].(float64)
	if int(version) >= api.TargetVersion {
		return
	}
	document["version"] = float64(api.TargetVersion)
	document["id"] = document["host"]
	profiles, _ := document["profiles"].([]any)
	for i, profile := range profiles {
		profiles[i] = "scan:nuclei:" + profile.(string)
	}
}

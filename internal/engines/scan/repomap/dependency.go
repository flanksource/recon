package repomap

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines/scan/repository"
	"github.com/flanksource/recon/internal/ocsf"
)

// alert is a Dependabot alert as repomap passes it on.
type alert struct {
	URL      string `json:"html_url"`
	Advisory struct {
		GHSA     string `json:"ghsa_id"`
		CVE      string `json:"cve_id"`
		Summary  string `json:"summary"`
		Severity string `json:"severity"`
	} `json:"security_advisory"`
	Vulnerability struct {
		Range    string `json:"vulnerable_version_range"`
		Severity string `json:"severity"`
	} `json:"security_vulnerability"`
}

// notAffected are repomap's reasons for skipping an alert that does not hold for
// the revision it read. Every other reason leaves the alert standing.
var notAffected = []string{
	"already fixed locally",
	"not affected in the local dependency graph",
	"manifest absent locally",
}

func (p *parsed) dependency(item row, found located, target repository.Target) error {
	switch {
	case item.Error != "":
		p.unchecked++
		p.gaps = append(p.gaps, item.gap(item.Error))
		return nil
	case slices.Contains(notAffected, item.Skipped):
		p.clean++
		p.checked++
		return nil
	case len(item.Security) == 0:
		return fmt.Errorf("repomap reports %s in %s without an advisory", item.Name, item.places[0])
	}
	p.checked++
	for _, advisory := range item.Security {
		finding, err := item.dependencyFinding(advisory, found, target)
		if err != nil {
			return err
		}
		p.findings = append(p.findings, finding)
	}
	return nil
}

func (r row) dependencyFinding(advisory alert, found located, target repository.Target) (api.Finding, error) {
	checkID := cmp.Or(advisory.Advisory.CVE, advisory.Advisory.GHSA)
	if checkID == "" {
		return api.Finding{}, fmt.Errorf("repomap alert %s on %s has no advisory id", advisory.URL, r.Name)
	}
	tags := []string{"class:lang-pkgs", "package:" + r.Name, "type:" + r.Manager}
	references := []string{}
	if ghsa := advisory.Advisory.GHSA; ghsa != "" {
		references = append(references, "https://github.com/advisories/"+ghsa)
		if ghsa != checkID {
			tags = append(tags, repository.AliasKey+":"+ghsa)
		}
	}
	if advisory.URL != "" {
		references = append(references, advisory.URL)
	}
	title := cmp.Or(advisory.Advisory.Summary, checkID+" in "+r.Name)
	severity := api.ParseSeverity(cmp.Or(advisory.Advisory.Severity, advisory.Vulnerability.Severity))
	desc := r.explain(advisory, found)
	return repository.Record{
		Engine: EngineName, Target: target, CheckID: checkID,
		Title: title, Desc: desc, Severity: severity, Class: "vulnerability",
		MatchedAt: r.places[0].at() + ": " + r.Name + "@" + r.OldVersion,
		Tags:      tags, Remediation: r.dependencyRemediation(), References: references,
		Vulnerable: []ocsf.Vulnerability{{
			Title: title, Desc: desc, Severity: string(severity), References: references,
			FixAvailable: r.NewVersion != "", IsFixAvailable: r.NewVersion != "",
			CVE:              &ocsf.CVE{UID: checkID, Title: title},
			AffectedPackages: []ocsf.AffectedPackage{{Name: r.Name, Version: r.OldVersion, FixedInVersion: r.NewVersion}},
		}},
	}.Finding(), nil
}

// explain says what is installed and what brings it in.
func (r row) explain(advisory alert, found located) string {
	lines := []string{fmt.Sprintf("%s %s is vulnerable.", r.Name, r.OldVersion)}
	if affected := advisory.Vulnerability.Range; affected != "" {
		lines[0] = fmt.Sprintf("%s %s is vulnerable: the advisory covers %s.", r.Name, r.OldVersion, affected)
	}
	if advisory.Advisory.Summary != "" {
		lines = append([]string{advisory.Advisory.Summary, ""}, lines...)
	}
	switch {
	case len(r.ImportChains) > 0:
		lines = append(lines, "", "Imported through:")
		for _, chain := range r.ImportChains {
			lines = append(lines, "- "+strings.Join(chain, " -> "))
		}
	// Only an indirect dependency is asked about, and an empty answer is go's own:
	// no package of the module needs it.
	case r.NewVersion != "" && found.indirect[r.places[0].File+"\x00"+r.Name]:
		lines = append(lines, "", "No package in this module imports it, directly or through another dependency.")
	}
	return strings.Join(lines, "\n")
}

func (r row) dependencyRemediation() string {
	if r.NewVersion == "" {
		return "repomap found no version to upgrade " + r.Name + " to: " + cmp.Or(r.Skipped, "it gives no reason")
	}
	return "Upgrade " + r.Name + " from " + r.OldVersion + " to " + r.NewVersion + ", the latest release no open alert covers"
}

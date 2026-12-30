package osvscanner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines/scan/repository"
	"github.com/flanksource/recon/internal/ocsf"
)

// document is one osv-scanner JSON report.
type document struct {
	Results *[]result `json:"results"`
}

type result struct {
	Source struct {
		Path string `json:"path"`
	} `json:"source"`
	Packages []pkg `json:"packages"`
}

type pkg struct {
	Package struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
	// Groups are the vulnerabilities osv-scanner recognised as one: the same
	// advisory published by several databases.
	Groups []group `json:"groups"`
}

type group struct {
	IDs         []string `json:"ids"`
	Aliases     []string `json:"aliases"`
	MaxSeverity string   `json:"max_severity"`
}

type vulnerability struct {
	ID        string `json:"id"`
	Summary   string `json:"summary"`
	Details   string `json:"details"`
	Published string `json:"published"`
	Database  struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	Affected []struct {
		Package struct {
			Name string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

type parsed struct{ findings []api.Finding }

func readReport(path, checkout string, target repository.Target) (*parsed, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read osv-scanner report: %w", err)
	}
	var report document
	if err := json.Unmarshal(body, &report); err != nil {
		return nil, fmt.Errorf("parse osv-scanner report %s: %w", filepath.Base(path), err)
	}
	if report.Results == nil {
		return nil, fmt.Errorf("osv-scanner report %s has no results: the fields recon reads have moved", filepath.Base(path))
	}

	found := &parsed{}
	for _, examined := range *report.Results {
		source := examined.Source.Path
		if relative, err := filepath.Rel(checkout, source); err == nil && filepath.IsLocal(relative) {
			source = relative
		}
		for _, item := range examined.Packages {
			for _, advisory := range item.Groups {
				finding, err := item.finding(advisory, source, target)
				if err != nil {
					return nil, err
				}
				found.findings = append(found.findings, finding)
			}
		}
	}
	return found, nil
}

// finding renders one advisory against one package in one manifest.
func (p pkg) finding(advisory group, source string, target repository.Target) (api.Finding, error) {
	members := []vulnerability{}
	for _, candidate := range p.Vulnerabilities {
		if slices.Contains(advisory.IDs, candidate.ID) {
			members = append(members, candidate)
		}
	}
	if len(members) == 0 {
		return api.Finding{}, fmt.Errorf("osv-scanner group %v on %s names no reported vulnerability", advisory.IDs, p.Package.Name)
	}

	ids := slices.Concat(advisory.IDs, advisory.Aliases)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	checkID := canonical(ids)
	severity := advisory.severity(members)

	title, desc, fixed, references := checkID+" in "+p.Package.Name, "", []string{}, []string{}
	for _, member := range members {
		if member.Summary != "" {
			title = member.Summary
		}
		if len(member.Details) > len(desc) {
			desc = member.Details
		}
		for _, reference := range member.References {
			references = append(references, reference.URL)
		}
		fixed = append(fixed, member.fixedIn(p.Package.Name)...)
	}
	slices.Sort(references)
	slices.Sort(fixed)
	references, fixed = slices.Compact(references), slices.Compact(fixed)

	tags := []string{"class:lang-pkgs", "package:" + p.Package.Name, "type:" + p.Package.Ecosystem}
	for _, id := range ids {
		if id != checkID {
			tags = append(tags, repository.AliasKey+":"+id)
		}
	}
	remediation := "No fixed version published for " + p.Package.Name + " " + p.Package.Version
	if len(fixed) > 0 {
		remediation = "Upgrade " + p.Package.Name + " from " + p.Package.Version + ": fixed in " + strings.Join(fixed, ", ")
	}

	return repository.Record{
		Engine: EngineName, Target: target, CheckID: checkID,
		Title: title, Desc: desc, Severity: severity, Class: "vulnerability",
		MatchedAt: source + ": " + p.Package.Name + "@" + p.Package.Version,
		Tags:      tags, Time: publishedAt(members), Remediation: remediation, References: references,
		Vulnerable: []ocsf.Vulnerability{{
			Title: title, Desc: desc, Severity: string(severity), References: references,
			FixAvailable: len(fixed) > 0, IsFixAvailable: len(fixed) > 0,
			CVE: &ocsf.CVE{UID: checkID, Title: title},
			AffectedPackages: []ocsf.AffectedPackage{{
				Name: p.Package.Name, Version: p.Package.Version, FixedInVersion: strings.Join(fixed, ", "),
			}},
		}},
	}.Finding(), nil
}

// canonical picks the id a finding is filed under: the CVE, which every scanner
// knows, then the GHSA, then whatever OSV calls it.
func canonical(ids []string) string {
	for _, prefix := range []string{"CVE-", "GHSA-"} {
		for _, id := range ids {
			if strings.HasPrefix(id, prefix) {
				return id
			}
		}
	}
	return ids[0]
}

// severity prefers the rating an advisory database assigned and falls back to
// the CVSS score, on FIRST's qualitative scale. Neither is unknown, not low.
func (g group) severity(members []vulnerability) api.Severity {
	ranked := []api.Severity{api.SeverityCritical, api.SeverityHigh, api.SeverityMedium, api.SeverityLow}
	worst := len(ranked)
	for _, member := range members {
		rating := member.Database.Severity
		if strings.EqualFold(rating, "moderate") {
			rating = string(api.SeverityMedium)
		}
		if rank := slices.Index(ranked, api.ParseSeverity(rating)); rank >= 0 {
			worst = min(worst, rank)
		}
	}
	if worst < len(ranked) {
		return ranked[worst]
	}
	score, err := strconv.ParseFloat(g.MaxSeverity, 64)
	switch {
	case err != nil || score <= 0:
		return api.SeverityUnknown
	case score >= 9:
		return api.SeverityCritical
	case score >= 7:
		return api.SeverityHigh
	case score >= 4:
		return api.SeverityMedium
	default:
		return api.SeverityLow
	}
}

func (v vulnerability) fixedIn(name string) []string {
	var versions []string
	for _, affected := range v.Affected {
		if affected.Package.Name != name {
			continue
		}
		for _, span := range affected.Ranges {
			for _, event := range span.Events {
				if event.Fixed != "" {
					versions = append(versions, event.Fixed)
				}
			}
		}
	}
	return versions
}

// publishedAt is when the first of the grouped advisories was published, or zero,
// which the store keeps as NULL.
func publishedAt(members []vulnerability) int64 {
	var first int64
	for _, member := range members {
		at, err := time.Parse(time.RFC3339, member.Published)
		if err == nil && (first == 0 || at.UnixMilli() < first) {
			first = at.UnixMilli()
		}
	}
	return first
}

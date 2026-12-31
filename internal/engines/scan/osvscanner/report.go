package osvscanner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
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
	Withdrawn string `json:"withdrawn"`
	// Severity are CVSS vectors.
	Severity []struct {
		Score string `json:"score"`
	} `json:"severity"`
	Database struct {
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

func loadReport(path string) (*document, error) {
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
	return &report, nil
}

// parse renders the report. looked holds the severities the report itself lacks.
func (d document) parse(checkout string, target repository.Target, looked *lookups) (*parsed, error) {
	found := &parsed{}
	for _, examined := range *d.Results {
		source := examined.Source.Path
		if relative, err := filepath.Rel(checkout, source); err == nil && filepath.IsLocal(relative) {
			source = relative
		}
		for _, item := range examined.Packages {
			for _, advisory := range item.Groups {
				finding, err := item.finding(advisory, source, target, looked)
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
func (p pkg) finding(advisory group, source string, target repository.Target, looked *lookups) (api.Finding, error) {
	members := p.members(advisory)
	if len(members) == 0 {
		return api.Finding{}, fmt.Errorf("osv-scanner group %v on %s names no reported vulnerability", advisory.IDs, p.Package.Name)
	}

	ids := advisory.ids()
	checkID := canonical(ids)
	rated := advisory.rating(members)
	if !rated.known() {
		rated = looked.rate(ids)
	}

	told := describe(members, p.Package.Name)
	if told.title == "" {
		told.title = checkID + " in " + p.Package.Name
	}

	tags := []string{"class:lang-pkgs", "package:" + p.Package.Name, "type:" + p.Package.Ecosystem}
	for _, id := range ids {
		if id != checkID {
			tags = append(tags, repository.AliasKey+":"+id)
		}
	}
	if rated.known() {
		tags = append(tags, severityTag+":"+rated.source)
	}
	remediation := "No fixed version published for " + p.Package.Name + " " + p.Package.Version
	if len(told.fixed) > 0 {
		remediation = "Upgrade " + p.Package.Name + " from " + p.Package.Version + ": fixed in " + strings.Join(told.fixed, ", ")
	}

	return repository.Record{
		Engine: EngineName, Target: target, CheckID: checkID,
		Title: told.title, Desc: told.desc, Severity: rated.severity, Class: "vulnerability",
		MatchedAt: source + ": " + p.Package.Name + "@" + p.Package.Version,
		Tags:      tags, Time: publishedAt(members), Remediation: remediation, References: told.references,
		Vulnerable: []ocsf.Vulnerability{{
			Title: told.title, Desc: told.desc, Severity: string(rated.severity), References: told.references,
			FixAvailable: len(told.fixed) > 0, IsFixAvailable: len(told.fixed) > 0,
			CVE: &ocsf.CVE{UID: checkID, Title: told.title},
			AffectedPackages: []ocsf.AffectedPackage{{
				Name: p.Package.Name, Version: p.Package.Version, FixedInVersion: strings.Join(told.fixed, ", "),
			}},
		}},
	}.Finding(), nil
}

// account is what the grouped advisories say between them.
type account struct {
	title, desc       string
	fixed, references []string
}

func describe(members []vulnerability, name string) account {
	told := account{fixed: []string{}, references: []string{}}
	for _, member := range members {
		if member.Summary != "" {
			told.title = member.Summary
		}
		if len(member.Details) > len(told.desc) {
			told.desc = member.Details
		}
		for _, reference := range member.References {
			told.references = append(told.references, reference.URL)
		}
		told.fixed = append(told.fixed, member.fixedIn(name)...)
	}
	slices.Sort(told.references)
	slices.Sort(told.fixed)
	told.references, told.fixed = slices.Compact(told.references), slices.Compact(told.fixed)
	return told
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

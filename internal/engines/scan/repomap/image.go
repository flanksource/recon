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

// vulnerableImage prefixes the check id of an image finding, which ends in the
// image's name without its tag.
//
// Not a CVE. Findings that share an advisory id on one resource are merged into one
// vulnerability, so a CVE in a base image would be merged with the same CVE in the
// repository's go.mod, which is another problem with another fix. Without the tag,
// moving from one vulnerable tag to the next stays the same open finding.
const vulnerableImage = "vulnerable-image/"

type imageChange struct {
	Before imageReport `json:"before"`
	After  imageReport `json:"after"`
}

type imageReport struct {
	// Reference is empty when the image was not scanned.
	Reference       string               `json:"reference"`
	DigestReference string               `json:"digest_reference"`
	Vulnerabilities []imageVulnerability `json:"vulnerabilities"`
}

type imageVulnerability struct {
	ID        string `json:"VulnerabilityID"`
	Package   string `json:"PkgName"`
	Installed string `json:"InstalledVersion"`
	Fixed     string `json:"FixedVersion"`
	Severity  string `json:"Severity"`
	URL       string `json:"PrimaryURL"`
}

// images reports one finding per vulnerable image reference, however many files
// use it: the fix is one tag, whatever the number of CVEs behind it.
func (p *parsed) images(rows []row, target repository.Target) error {
	byReference := map[string]int{}
	vulnerable := []row{}
	clean, open := map[string]bool{}, map[string]bool{}
	for _, item := range rows {
		switch {
		case item.Image == nil || item.Image.Before.Reference == "":
			open[item.Name] = true
			if err := p.unscannedImage(item); err != nil {
				return err
			}
		case len(item.Image.Before.Vulnerabilities) == 0:
			clean[item.Name] = true
			p.scanned++
			p.clean++
		default:
			open[item.Name] = true
			p.scanned++
			at, seen := byReference[item.Image.Before.Reference]
			if !seen {
				byReference[item.Image.Before.Reference] = len(vulnerable)
				vulnerable = append(vulnerable, item)
				continue
			}
			vulnerable[at].places = append(vulnerable[at].places, item.places...)
		}
	}
	for _, item := range vulnerable {
		p.findings = append(p.findings, item.imageFinding(target))
	}
	// Worst first: two tags of one image share a check, and its state takes the first.
	slices.SortStableFunc(p.findings, func(a, b api.Finding) int { return bySeverity(a.SeverityLevel(), b.SeverityLevel()) })
	// A pass is the only thing that resolves an image finding, so it is claimed only
	// when every use of the image was scanned and none is vulnerable.
	for name := range clean {
		if !open[name] {
			p.resource.Passed = append(p.resource.Passed, vulnerableImage+name)
		}
	}
	slices.Sort(p.resource.Passed)
	return nil
}

func (p *parsed) unscannedImage(item row) error {
	reason := cmp.Or(item.Error, item.Skipped)
	if reason == "" {
		return fmt.Errorf("repomap neither scanned %s nor says why", item.Name)
	}
	p.gaps = append(p.gaps, item.gap(reason))
	if item.Error == "" || item.Scope == discovery {
		p.unread++
	} else {
		p.unscanned++
	}
	return nil
}

func (r row) imageFinding(target repository.Target) api.Finding {
	reference := r.Image.Before.Reference
	known := advisories(r.Image.Before.Vulnerabilities)
	fixable, ids := 0, map[api.Severity][]string{}
	for _, vulnerability := range known {
		severity := api.ParseSeverity(vulnerability.Severity)
		ids[severity] = append(ids[severity], vulnerability.CVE.UID)
		if vulnerability.FixAvailable {
			fixable++
		}
	}
	desc := []string{
		fmt.Sprintf("%s has %d known vulnerabilities. %d of them have a fixed package version.", reference, len(known), fixable),
		"", "Used at:",
	}
	for _, at := range r.places {
		desc = append(desc, "- "+at.String())
	}
	desc = append(desc, "")
	for _, severity := range api.Severities() {
		if len(ids[severity]) > 0 {
			desc = append(desc, fmt.Sprintf("%s: %s", severity, strings.Join(ids[severity], ", ")))
		}
	}
	return repository.Record{
		Engine: EngineName, Target: target, CheckID: vulnerableImage + r.Name,
		Title: "Vulnerable container image " + reference, Desc: strings.Join(desc, "\n"),
		Severity: api.ParseSeverity(known[0].Severity), Class: "vulnerability",
		MatchedAt: r.places[0].at() + ": " + reference,
		Tags:      []string{"class:container-image", "image:" + reference},
		// Every CVE is kept here and in the description, and none as an alias tag.
		Remediation: r.imageRemediation(known), Vulnerable: known,
	}.Finding()
}

func (r row) imageRemediation(known []ocsf.Vulnerability) string {
	if r.NewVersion == "" {
		return "repomap could not confirm a tag that fixes it: " + cmp.Or(r.Error, r.Skipped, "it gives no reason")
	}
	remaining, added := 0, 0
	for _, vulnerability := range advisories(r.Image.After.Vulnerabilities) {
		if slices.ContainsFunc(known, func(k ocsf.Vulnerability) bool { return k.CVE.UID == vulnerability.CVE.UID }) {
			remaining++
		} else {
			added++
		}
	}
	text := fmt.Sprintf("Use %s instead of %s: it fixes %d of the %d known vulnerabilities",
		cmp.Or(r.Image.After.Reference, r.Name+":"+r.NewVersion), r.Image.Before.Reference, len(known)-remaining, len(known))
	if added > 0 {
		text += fmt.Sprintf(" and has %d others", added)
	}
	if digest := r.Image.After.DigestReference; digest != "" {
		text += ". Its digest is " + digest
	}
	return text
}

// advisories groups a scan by CVE, worst first. trivy reports one per package.
func advisories(reported []imageVulnerability) []ocsf.Vulnerability {
	at := map[string]int{}
	out := []ocsf.Vulnerability{}
	for _, item := range reported {
		index, seen := at[item.ID]
		if !seen {
			index = len(out)
			at[item.ID] = index
			out = append(out, ocsf.Vulnerability{
				Title: item.ID, CVE: &ocsf.CVE{UID: item.ID}, Severity: string(api.SeverityUnknown),
			})
		}
		entry := &out[index]
		if severity := api.ParseSeverity(item.Severity); bySeverity(severity, api.Severity(entry.Severity)) < 0 {
			entry.Severity = string(severity)
		}
		if item.URL != "" && !slices.Contains(entry.References, item.URL) {
			entry.References = append(entry.References, item.URL)
		}
		if item.Fixed != "" {
			entry.FixAvailable, entry.IsFixAvailable = true, true
		}
		affected := ocsf.AffectedPackage{Name: item.Package, Version: item.Installed, FixedInVersion: item.Fixed}
		if !slices.ContainsFunc(entry.AffectedPackages, func(p ocsf.AffectedPackage) bool {
			return p.Name == affected.Name && p.Version == affected.Version && p.FixedInVersion == affected.FixedInVersion
		}) {
			entry.AffectedPackages = append(entry.AffectedPackages, affected)
		}
	}
	slices.SortStableFunc(out, func(a, b ocsf.Vulnerability) int {
		return cmp.Or(bySeverity(api.Severity(a.Severity), api.Severity(b.Severity)), cmp.Compare(a.CVE.UID, b.CVE.UID))
	})
	return out
}

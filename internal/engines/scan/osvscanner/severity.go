package osvscanner

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	gocvss30 "github.com/pandatix/go-cvss/30"
	gocvss31 "github.com/pandatix/go-cvss/31"
	gocvss40 "github.com/pandatix/go-cvss/40"

	"github.com/flanksource/recon/internal/api"
)

const (
	// severityTag records who rated a finding: advisory, cvss or the id of the
	// record it was looked up under. An unrated finding has none.
	severityTag  = "severity-source"
	fromAdvisory = "advisory"
	fromCVSS     = "cvss"
)

var ranked = []api.Severity{api.SeverityCritical, api.SeverityHigh, api.SeverityMedium, api.SeverityLow}

// rating is a severity and where it came from.
type rating struct {
	severity api.Severity
	source   string
}

func (r rating) known() bool { return r.source != "" }

func unrated() rating { return rating{severity: api.SeverityUnknown} }

// worse keeps the more severe of two ratings, and the first of two equal ones.
func worse(a, b rating) rating {
	switch {
	case !b.known():
		return a
	case !a.known() || slices.Index(ranked, b.severity) < slices.Index(ranked, a.severity):
		return b
	default:
		return a
	}
}

// rating is what the advisory's own database called it.
func (v vulnerability) rating(source string) rating {
	word := v.Database.Severity
	if strings.EqualFold(word, "moderate") {
		word = string(api.SeverityMedium)
	}
	if severity := api.ParseSeverity(word); slices.Contains(ranked, severity) {
		return rating{severity: severity, source: source}
	}
	return unrated()
}

// rating prefers the word an advisory database assigned, then the score osv-scanner
// gave the group, then the vectors it was given. None is unknown, not low.
func (g group) rating(members []vulnerability) rating {
	worst := unrated()
	for _, member := range members {
		worst = worse(worst, member.rating(fromAdvisory))
	}
	if worst.known() {
		return worst
	}
	if score, err := strconv.ParseFloat(g.MaxSeverity, 64); err == nil && score > 0 {
		return scored(score, fromCVSS)
	}
	for _, member := range members {
		fromVectors, _ := member.scoreVectors(fromCVSS)
		worst = worse(worst, fromVectors)
	}
	return worst
}

// scored places a score on FIRST's qualitative scale. Zero is no impact, which is
// not a severity.
func scored(score float64, source string) rating {
	switch {
	case score >= 9:
		return rating{api.SeverityCritical, source}
	case score >= 7:
		return rating{api.SeverityHigh, source}
	case score >= 4:
		return rating{api.SeverityMedium, source}
	case score > 0:
		return rating{api.SeverityLow, source}
	default:
		return unrated()
	}
}

// scoreVectors rates the record by the worst of its CVSS vectors, and counts those
// it could not read.
func (v vulnerability) scoreVectors(source string) (worst rating, unreadable int) {
	worst = unrated()
	for _, vector := range v.Severity {
		score, err := baseScore(vector.Score)
		if err != nil {
			unreadable++
			continue
		}
		worst = worse(worst, scored(score, source))
	}
	return worst, unreadable
}

func baseScore(vector string) (float64, error) {
	switch {
	case strings.HasPrefix(vector, "CVSS:3.0/"):
		parsed, err := gocvss30.ParseVector(vector)
		if err != nil {
			return 0, err
		}
		return parsed.BaseScore(), nil
	case strings.HasPrefix(vector, "CVSS:3.1/"):
		parsed, err := gocvss31.ParseVector(vector)
		if err != nil {
			return 0, err
		}
		return parsed.BaseScore(), nil
	case strings.HasPrefix(vector, "CVSS:4.0/"):
		parsed, err := gocvss40.ParseVector(vector)
		if err != nil {
			return 0, err
		}
		return parsed.Score(), nil
	default:
		return 0, fmt.Errorf("unsupported CVSS vector %q", vector)
	}
}

// ids are every id the advisory is known by, sorted.
func (g group) ids() []string {
	ids := slices.Concat(g.IDs, g.Aliases)
	slices.Sort(ids)
	return slices.Compact(ids)
}

// members are the reported vulnerabilities the group joins.
func (p pkg) members(advisory group) []vulnerability {
	return slices.DeleteFunc(slices.Clone(p.Vulnerabilities), func(candidate vulnerability) bool {
		return !slices.Contains(advisory.IDs, candidate.ID)
	})
}

// unrated lists the ids of each advisory the report gives no severity for.
func (d document) unrated() [][]string {
	var advisories [][]string
	for _, examined := range *d.Results {
		for _, item := range examined.Packages {
			for _, advisory := range item.Groups {
				if !advisory.rating(item.members(advisory)).known() {
					advisories = append(advisories, advisory.ids())
				}
			}
		}
	}
	return advisories
}

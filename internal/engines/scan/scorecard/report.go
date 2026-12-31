package scorecard

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

// maxScore is full marks for one check.
const maxScore = 10

// webhooks is experimental: scorecard leaves it out unless it is asked for.
const webhooks = "Webhooks"

// risks are the severities Scorecard's own documentation assigns each check. The
// report does not carry them.
var risks = map[string]api.Severity{
	"Binary-Artifacts":       api.SeverityHigh,
	"Branch-Protection":      api.SeverityHigh,
	"CI-Tests":               api.SeverityLow,
	"CII-Best-Practices":     api.SeverityLow,
	"Code-Review":            api.SeverityHigh,
	"Contributors":           api.SeverityLow,
	"Dangerous-Workflow":     api.SeverityCritical,
	"Dependency-Update-Tool": api.SeverityHigh,
	"Fuzzing":                api.SeverityMedium,
	"License":                api.SeverityLow,
	"Maintained":             api.SeverityHigh,
	"Packaging":              api.SeverityMedium,
	"Pinned-Dependencies":    api.SeverityMedium,
	"SAST":                   api.SeverityMedium,
	"Security-Policy":        api.SeverityMedium,
	"Signed-Releases":        api.SeverityHigh,
	"Token-Permissions":      api.SeverityHigh,
	"Vulnerabilities":        api.SeverityHigh,
	webhooks:                 api.SeverityCritical,
}

func checkNames() []string { return slices.Sorted(maps.Keys(risks)) }

type document struct {
	Date string `json:"date"`
	Repo struct {
		Name   string `json:"name"`
		Commit string `json:"commit"`
	} `json:"repo"`
	Checks []check `json:"checks"`
}

type check struct {
	Name          string   `json:"name"`
	Score         int      `json:"score"`
	Reason        string   `json:"reason"`
	Details       []string `json:"details"`
	Documentation struct {
		Short string `json:"short"`
		URL   string `json:"url"`
	} `json:"documentation"`
}

type parsed struct {
	resource api.Resource
	findings []api.Finding
	// notRun counts the checks scorecard could not evaluate.
	notRun int
}

func loadReport(path string) (*document, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scorecard report: %w", err)
	}
	var report document
	if err := json.Unmarshal(body, &report); err != nil {
		return nil, fmt.Errorf("parse scorecard report %s: %w", filepath.Base(path), err)
	}
	return &report, nil
}

func readReport(path string, target repository.Target) (*parsed, error) {
	report, err := loadReport(path)
	if err != nil {
		return nil, err
	}
	return report.parse(target, sourceLocal)
}

// parse separates the three answers a check gives: full marks is a pass, less is
// a finding, and a negative score means it did not run. The last is neither,
// because recording it either way would say something nobody checked.
func (d document) parse(target repository.Target, source string) (*parsed, error) {
	at, err := scoredAt(d.Date)
	if err != nil {
		return nil, err
	}
	from := origin{Source: source, Date: d.Date, Commit: d.Repo.Commit}
	found := &parsed{resource: repository.Resource(target.ID, target.URL)}
	for _, scored := range d.Checks {
		switch {
		case scored.Name == "":
			return nil, fmt.Errorf("scorecard check has no name")
		case scored.Score < 0:
			found.notRun++
		case scored.Score >= maxScore:
			found.resource.Passed = append(found.resource.Passed, scored.Name)
		default:
			finding, err := scored.finding(target, from)
			if err != nil {
				return nil, err
			}
			finding.Time = at
			found.findings = append(found.findings, finding)
		}
	}
	if len(found.findings)+len(found.resource.Passed) == 0 {
		return nil, fmt.Errorf("scorecard evaluated no check on %s: %d did not run", repository.Normalize(target.URL), found.notRun)
	}
	return found, nil
}

// scoredAt reads when the report was made. Older versions of scorecard wrote only
// the day.
func scoredAt(date string) (int64, error) {
	if date == "" {
		return 0, nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if at, err := time.Parse(layout, date); err == nil {
			return at.UnixMilli(), nil
		}
	}
	return 0, fmt.Errorf("scorecard report date %q is neither a timestamp nor a day", date)
}

func (c check) finding(target repository.Target, from origin) (api.Finding, error) {
	severity, known := risks[c.Name]
	if !known {
		severity = api.SeverityUnknown
	}
	score := strconv.Itoa(c.Score)
	record := repository.Record{
		Engine: EngineName, Target: target, CheckID: c.Name,
		Title: c.Name + ": " + c.Reason, Desc: c.Documentation.Short,
		Severity: severity, Class: "practice",
		MatchedAt: c.Name + " scored " + score + " of " + strconv.Itoa(maxScore),
		Tags:      []string{"class:practice", "score:" + score},
	}
	if c.Documentation.URL != "" {
		record.References = []string{c.Documentation.URL}
	}
	shown, err := c.evidence(from)
	if err != nil {
		return api.Finding{}, err
	}
	finding := record.Finding()
	finding.Evidences = shown
	return finding, nil
}

// count adds the checks this repository has a verdict on.
func (p parsed) count(verdicts map[string]int) {
	for _, name := range p.resource.Passed {
		verdicts[name]++
	}
	for _, finding := range p.findings {
		verdicts[finding.CheckID]++
	}
}

// uneven reports a check with a verdict on some of the repositories only.
func uneven(verdicts map[string]int, repositories int) bool {
	for _, count := range verdicts {
		if count != repositories {
			return true
		}
	}
	return false
}

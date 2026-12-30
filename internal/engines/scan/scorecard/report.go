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
}

func checkNames() []string { return slices.Sorted(maps.Keys(risks)) }

type document struct {
	Date   string  `json:"date"`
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

func readReport(path string, target repository.Target) (*parsed, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read scorecard report: %w", err)
	}
	var report document
	if err := json.Unmarshal(body, &report); err != nil {
		return nil, fmt.Errorf("parse scorecard report %s: %w", filepath.Base(path), err)
	}
	return report.parse(target)
}

// parse separates the three answers a check gives: full marks is a pass, less is
// a finding, and a negative score means it did not run. The last is neither,
// because recording it either way would say something nobody checked.
func (d document) parse(target repository.Target) (*parsed, error) {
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
			found.findings = append(found.findings, scored.finding(d.Date, target))
		}
	}
	if len(found.findings)+len(found.resource.Passed) == 0 {
		return nil, fmt.Errorf("scorecard evaluated no check on %s: %d did not run", repository.Normalize(target.URL), found.notRun)
	}
	return found, nil
}

func (c check) finding(date string, target repository.Target) api.Finding {
	severity, known := risks[c.Name]
	if !known {
		severity = api.SeverityUnknown
	}
	score := strconv.Itoa(c.Score)
	var at int64
	if parsed, err := time.Parse(time.RFC3339, date); err == nil {
		at = parsed.UnixMilli()
	}
	record := repository.Record{
		Engine: EngineName, Target: target, CheckID: c.Name,
		Title: c.Name + ": " + c.Reason, Desc: c.Documentation.Short,
		Severity: severity, Class: "practice",
		MatchedAt: c.Name + " scored " + score + " of " + strconv.Itoa(maxScore),
		Tags:      []string{"class:practice", "score:" + score}, Time: at,
	}
	if c.Documentation.URL != "" {
		record.References = []string{c.Documentation.URL}
	}
	return record.Finding()
}

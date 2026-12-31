package prowler

import (
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"regexp"
	"slices"
	"strings"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines/scan"
	"github.com/flanksource/recon/internal/engines/scan/prowler/catalog"
)

const (
	githubProvider    = "github"
	workflowScanCheck = "githubactions_workflow_security_scan"
	workflowScanID    = githubProvider + "/" + workflowScanCheck
	// workflowRulePrefix begins the id of every failure: Prowler names the zizmor
	// rule there, and the scan as a whole only when it passes.
	workflowRulePrefix = githubProvider + "/githubactions_"

	zizmorMissing = "zizmor is not on PATH. Install it (https://docs.zizmor.sh/installation/), " +
		"or set no-github-actions in the profile to leave this check out"
)

// workflowScanMetadata is what selects the check, repeated from the catalogue
// because a build without the catalogue still has to know what it runs.
var workflowScanMetadata = catalog.Check{
	Key: workflowScanID, ID: workflowScanCheck, Provider: githubProvider, Service: "githubactions",
	Severity: "high", Categories: []string{"software-supply-chain"}, ResourceGroup: "devops",
}

// Prowler gives a repository whose workflows it could not scan the same PASS as
// one with nothing wrong, and only its log tells them apart. The messages are
// those of githubactions_service.py at the pinned commit.
var (
	workflowRepositoryFailure = regexp.MustCompile(
		`(?:Failed to clone https://github\.com/|Error scanning repository )([^\s:]+): `)
	workflowFailures = []string{
		"Error running zizmor: ",
		"Failed to parse zizmor output as JSON: ",
		"Error parsing zizmor finding: ",
		"Could not extract workflow file from zizmor location",
		"Error extracting workflow file from location: ",
	}
)

type workflowSelection int

const (
	workflowsUnselected workflowSelection = iota
	workflowsSelected
	// workflowsUnknown is a framework in a build without the catalogue: only
	// Prowler's log says whether the check ran.
	workflowsUnknown
)

func (e Engine) workflowSelection(provider string, profile map[string]any) (workflowSelection, error) {
	selected, err := e.selectsWorkflowScan(provider, profile)
	switch {
	case errors.Is(err, scan.ErrCatalogueNotBuilt):
		return workflowsUnknown, nil
	case err != nil:
		return workflowsUnselected, err
	case selected:
		return workflowsSelected, nil
	default:
		return workflowsUnselected, nil
	}
}

func (e Engine) selectsWorkflowScan(provider string, config map[string]any) (bool, error) {
	check := workflowScanMetadata
	if off, _ := config["no-github-actions"].(bool); off || provider != githubProvider ||
		contains(stringValues(config["excluded-checks"]), check.ID) ||
		contains(stringValues(config["excluded-services"]), check.Service) {
		return false, nil
	}
	if severities := lowerSet(stringValues(config["severities"])); len(severities) > 0 && !severities[check.Severity] {
		return false, nil
	}
	if compliance := stringValues(config["compliance"]); len(compliance) > 0 {
		loaded, err := e.metadataCatalogue()
		if err != nil {
			return false, err
		}
		checks, _, err := primarySelection(loaded, provider, config)
		return slices.ContainsFunc(checks, func(c catalog.Check) bool { return c.ID == check.ID }), err
	}
	if checks := stringValues(config["checks"]); len(checks) > 0 {
		return contains(checks, check.ID), nil
	}
	matched, _, err := filterProviderChecks(&catalog.Catalog{Checks: []catalog.Check{check}}, provider, config)
	return len(matched) > 0, err
}

// logsWarnings reports whether a log level shows warnings. Prowler's default,
// CRITICAL, does not.
func logsWarnings(level any) bool {
	return level == "WARNING" || level == "INFO" || level == "DEBUG"
}

// workflowScan reads what became of the workflow scan out of one context's log.
type workflowScan struct {
	sink         scan.Sink
	context      string
	selection    workflowSelection
	missing      bool
	failed       bool
	repositories map[string]struct{}
	// excludes is set when the profile skips some workflow files, whose earlier
	// findings a run therefore says nothing about.
	excludes bool
}

func newWorkflowScan(sink scan.Sink, input auditInput) *workflowScan {
	w := &workflowScan{
		sink: sink, context: input.Subject.ID, selection: input.Workflows, repositories: map[string]struct{}{},
		excludes: len(stringValues(input.Profile["exclude-workflows"])) > 0,
	}
	if w.selection == workflowsSelected {
		if _, err := exec.LookPath("zizmor"); err != nil {
			w.reportMissing()
		}
	}
	return w
}

func (w *workflowScan) observe(line string) {
	if w.selection == workflowsUnselected {
		return
	}
	if strings.Contains(line, "zizmor binary not found") {
		w.reportMissing()
	}
	if match := workflowRepositoryFailure.FindStringSubmatch(line); match != nil {
		w.repositories[match[1]] = struct{}{}
	}
	if slices.ContainsFunc(workflowFailures, func(message string) bool { return strings.Contains(line, message) }) {
		w.failed = true
	}
}

func (w *workflowScan) reportMissing() {
	if !w.missing {
		w.missing = true
		w.notRun(w.context, zizmorMissing)
	}
}

func (w *workflowScan) notRun(subject, reason string) {
	w.sink.Log(fmt.Sprintf("NOT RUN: %s on %s: %s", workflowScanID, subject, reason))
}

// settle takes back the passes nothing stands behind, and counts them as errors.
func (w *workflowScan) settle(report *ocsfReport) {
	if w.missing || w.failed || len(w.repositories) > 0 {
		w.withhold(report)
	}
	if !w.missing && !w.failed && !w.excludes {
		report.markWorkflowsEvaluated()
	}
}

func (w *workflowScan) withhold(report *ocsfReport) {
	if w.failed {
		w.notRun(w.context, "zizmor failed on a repository its log does not name, so no pass in this context is recorded")
	}
	if len(w.repositories) > 0 {
		w.notRun(strings.Join(slices.Sorted(maps.Keys(w.repositories)), ", "), "the workflows could not be scanned")
	}
	withheld := report.withholdPasses(workflowScanID, func(resource api.Resource) bool {
		_, unscanned := w.repositories[resource.Scope+"/"+resource.Name]
		return w.missing || w.failed || unscanned
	})
	notRun := max(withheld, len(w.repositories), 1)
	report.Stats.Passed -= float64(withheld)
	report.Stats.Errors += float64(notRun)
	report.Stats.Total += float64(notRun - withheld)
}

// withholdPasses drops one check's pass from the resources it cannot be trusted
// on. The resources stay: the run did examine them.
func (r *ocsfReport) withholdPasses(check string, from func(api.Resource) bool) int {
	withheld := 0
	for key, resource := range r.resources {
		if !from(resource) {
			continue
		}
		before := len(resource.Passed)
		resource.Passed = slices.DeleteFunc(resource.Passed, func(id string) bool { return id == check })
		withheld += before - len(resource.Passed)
		r.resources[key] = resource
	}
	return withheld
}

// markWorkflowsEvaluated marks the repositories the scan has a verdict on, passed
// or failed, so a workflow problem that is gone from one closes.
func (r *ocsfReport) markWorkflowsEvaluated() {
	judged := map[api.ResourceKey]bool{}
	for key, resource := range r.resources {
		judged[key] = slices.Contains(resource.Passed, workflowScanID)
	}
	for _, finding := range r.Findings {
		if strings.HasPrefix(finding.CheckID, workflowRulePrefix) {
			for _, ref := range finding.Resources {
				judged[api.ResourceKey{Provider: ref.Provider, Scope: ref.Scope, UID: ref.UID}] = true
			}
		}
	}
	for key, resource := range r.resources {
		if judged[key] {
			resource.Evaluated = api.StringList{workflowRulePrefix}
			r.resources[key] = resource
		}
	}
}

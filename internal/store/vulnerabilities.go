package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/lib/pq"
	"gorm.io/gorm"

	"github.com/flanksource/recon/internal/api"
)

// advisoryState is one engine's state on one advisory, and what else that
// advisory is called.
type advisoryState struct {
	ID         string         `gorm:"column:id"`
	ResourceID string         `gorm:"column:resource_id"`
	Engine     string         `gorm:"column:engine"`
	CheckID    string         `gorm:"column:check_id"`
	Status     string         `gorm:"column:status"`
	Severity   string         `gorm:"column:severity"`
	FirstSeen  time.Time      `gorm:"column:first_seen"`
	LastSeen   time.Time      `gorm:"column:last_seen"`
	Title      string         `gorm:"column:title"`
	Aliases    pq.StringArray `gorm:"column:aliases;type:text[]"`
	Packages   pq.StringArray `gorm:"column:packages;type:text[]"`
	Locations  pq.StringArray `gorm:"column:locations;type:text[]"`
	TargetID   *string        `gorm:"column:target_id"`
	// LastResort says the severity is Bitnami's, which stands only where no other
	// engine rates the advisory.
	LastResort bool `gorm:"column:last_resort"`

	Provider string `gorm:"column:provider"`
	Scope    string `gorm:"column:scope"`
	UID      string `gorm:"column:uid"`
	Name     string `gorm:"column:name"`
	Type     string `gorm:"column:type"`
}

// ids are every id the state's advisory is known by.
func (s advisoryState) ids() []string { return append([]string{s.CheckID}, s.Aliases...) }

// advisoryStatesSQL reads the states whose check is an advisory rather than a
// rule: an id in a namespace that is the same in every scanner.
//
// Superseded is what stops a fixed vulnerability staying open for ever. Neither
// trivy nor osv-scanner reports passes, so their states never resolve. But a
// later run of the same profile examined this resource and did not restate the
// advisory, and that is an answer. The same profile, because a run that looked
// only for secrets says nothing about a CVE.
//
// Packages and locations come from the run that last reported it rather than from
// the state's one evidence row: an advisory can be in several manifests.
const advisoryStatesSQL = `
SELECT s.id, s.resource_id, s.engine, s.check_id, s.severity, s.first_seen, s.last_seen, s.target_id,
       CASE WHEN s.status IN ('open', 'manual') AND coverage.last_scan_id <> s.last_scan_id
                 AND coverage.last_seen > s.last_seen
            THEN 'resolved'
            WHEN s.status = 'manual' THEN 'open'
            ELSE s.status END AS status,
       COALESCE(NULLIF(c.name, ''), s.check_id) AS title,
       COALESCE(c.aliases, '{}') AS aliases,
       COALESCE(evidence.packages, '{}') AS packages,
       COALESCE(evidence.locations, '{}') AS locations,
       COALESCE(evidence.last_resort, false) AS last_resort,
       r.provider, r.scope, r.uid, r.name, r.type
FROM finding_states s
JOIN resources r ON r.id = s.resource_id
LEFT JOIN checks c ON c.engine = s.engine AND c.check_id = s.check_id
LEFT JOIN scans last ON last.id = s.last_scan_id
LEFT JOIN resource_coverage coverage
       ON coverage.resource_id = s.resource_id AND coverage.engine = s.engine AND coverage.profile = last.profile
LEFT JOIN LATERAL (
    SELECT array_agg(DISTINCT substr(tag, 9)) FILTER (WHERE tag LIKE 'package:%') AS packages,
           array_agg(DISTINCT f.matched_at) FILTER (WHERE f.matched_at <> '') AS locations,
           bool_or(tag LIKE 'severity-source:BIT-%') AS last_resort
    FROM findings f LEFT JOIN LATERAL unnest(f.tags) AS tag ON true
    WHERE f.scan_id = s.last_scan_id AND f.resource_id = s.resource_id AND f.check_id = s.check_id
) evidence ON true
WHERE s.id IN (?) AND s.check_id ~ '^(GHSA-|[A-Z]+-[0-9]{4}-[0-9]+$)'
ORDER BY s.first_seen, s.id`

// recordCoverageSQL notes that a completed run examined a resource, whatever it
// found there.
const recordCoverageSQL = `
INSERT INTO resource_coverage (resource_id, engine, profile, last_scan_id, last_seen)
SELECT DISTINCT examined, CAST(@engine AS text), CAST(@profile AS text), CAST(@scan AS uuid), CAST(@at AS timestamptz)
FROM unnest(CAST(@resources AS uuid[])) AS examined
ON CONFLICT (resource_id, engine, profile) DO UPDATE SET
    last_scan_id = EXCLUDED.last_scan_id,
    last_seen    = EXCLUDED.last_seen
WHERE EXCLUDED.last_seen >= resource_coverage.last_seen`

type runCoverage struct {
	ScanID, Engine, Profile string
	At                      time.Time
	Resources               []string
}

func recordCoverage(db *gorm.DB, run runCoverage) error {
	if len(run.Resources) == 0 {
		return nil
	}
	if err := db.Exec(recordCoverageSQL, map[string]any{
		"scan": run.ScanID, "engine": run.Engine, "profile": run.Profile, "at": run.At,
		"resources": stringArray(run.Resources),
	}).Error; err != nil {
		return fmt.Errorf("record what %s covered: %w", run.ScanID, err)
	}
	return nil
}

// ListVulnerabilitiesPaged merges the finding states that are the same advisory on
// the same resource.
//
// Engine, check, status and severity select merged rows, not the states behind
// them. Applied first they would change the answer: filtering to one engine would
// hide that another also reports it, and filtering to open would drop the mute.
func (s *Store) ListVulnerabilitiesPaged(ctx context.Context, opts FindingStateOpts) (api.VulnerabilityPage, error) {
	if err := opts.Validate(); err != nil {
		return api.VulnerabilityPage{}, err
	}
	selected := opts
	selected.Engine, selected.Check, selected.Status, selected.Severity, selected.Search = nil, nil, nil, nil, ""
	query, err := s.stateQuery(ctx, selected)
	if err != nil {
		return api.VulnerabilityPage{}, err
	}
	var rows []advisoryState
	if err := s.DB(ctx).Raw(advisoryStatesSQL, query.Select("finding_states.id")).Scan(&rows).Error; err != nil {
		return api.VulnerabilityPage{}, fmt.Errorf("list vulnerabilities: %w", err)
	}

	merged := slices.DeleteFunc(mergeAdvisories(rows), func(v api.Vulnerability) bool { return !matches(v, opts) })
	sortVulnerabilities(merged, opts)
	page := api.PageInfo{Limit: opts.Limit, Offset: opts.Offset, Total: int64(len(merged))}
	merged = merged[min(opts.Offset, len(merged)):]
	if opts.Limit > 0 {
		merged = merged[:min(opts.Limit, len(merged))]
	}
	return api.VulnerabilityPage{Data: merged, Page: page}, nil
}

// mergeAdvisories groups the states of each resource that share an id, directly or
// through another state. Rows arrive oldest first, which is what makes the first
// of a group the one that names it.
func mergeAdvisories(rows []advisoryState) []api.Vulnerability {
	parent := make([]int, len(rows))
	var root func(int) int
	root = func(i int) int {
		if parent[i] != i {
			parent[i] = root(parent[i])
		}
		return parent[i]
	}
	seen := map[string]int{}
	for i, row := range rows {
		parent[i] = i
		for _, id := range row.ids() {
			key := row.ResourceID + "\x00" + id
			if other, found := seen[key]; found {
				// The older root wins, so a group's root is always its first row.
				a, b := root(other), root(i)
				parent[max(a, b)] = min(a, b)
			} else {
				seen[key] = i
			}
		}
	}

	groups := make(map[int][]advisoryState, len(rows))
	order := []int{}
	for i, row := range rows {
		at := root(i)
		if _, found := groups[at]; !found {
			order = append(order, at)
		}
		groups[at] = append(groups[at], row)
	}
	merged := make([]api.Vulnerability, 0, len(order))
	for _, at := range order {
		merged = append(merged, mergeStates(groups[at]))
	}
	return merged
}

func mergeStates(states []advisoryState) api.Vulnerability {
	first := states[0]
	out := api.Vulnerability{
		ID: first.ID, Title: first.Title, Severity: mergedSeverity(states), Status: api.StatusResolved,
		FirstSeen: first.FirstSeen.UTC().Format(time.RFC3339),
		Resource: api.ResourceRef{
			ID: first.ResourceID, Provider: first.Provider, Scope: first.Scope, UID: first.UID, Name: first.Name, Type: first.Type,
		},
	}
	last := first.LastSeen
	for _, state := range states {
		out.Aliases = append(out.Aliases, state.ids()...)
		out.Engines = append(out.Engines, state.Engine)
		out.Packages = append(out.Packages, state.Packages...)
		out.Locations = append(out.Locations, state.Locations...)
		if statusRank(state.Status) < statusRank(out.Status) {
			out.Status = state.Status
		}
		if state.LastSeen.After(last) {
			last = state.LastSeen
		}
		if out.TargetID == "" && state.TargetID != nil {
			out.TargetID = *state.TargetID
		}
	}
	out.LastSeen = last.UTC().Format(time.RFC3339)
	for _, list := range []*[]string{&out.Aliases, &out.Engines, &out.Packages, &out.Locations} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	out.AdvisoryID = CitedAdvisory(out.Aliases)
	return out
}

// mergedSeverity is the worst rating any engine gave. A last-resort rating counts
// only when it is all there is.
func mergedSeverity(states []advisoryState) api.Severity {
	worst := func(lastResort bool) api.Severity {
		out := api.SeverityUnknown
		for _, state := range states {
			severity := api.Severity(state.Severity)
			if state.LastResort == lastResort && severityOrder(severity) < severityOrder(out) {
				out = severity
			}
		}
		return out
	}
	if rated := worst(false); rated != api.SeverityUnknown {
		return rated
	}
	return worst(true)
}

// CitedAdvisory picks the id to cite out of a sorted list: the CVE, else the
// GHSA, else the first.
func CitedAdvisory(ids []string) string {
	for _, prefix := range []string{"CVE-", "GHSA-"} {
		for _, id := range ids {
			if strings.HasPrefix(id, prefix) {
				return id
			}
		}
	}
	return ids[0]
}

func severityOrder(severity api.Severity) int {
	if rank := slices.Index(api.Severities(), severity); rank >= 0 {
		return rank
	}
	return len(api.Severities())
}

// statusRank orders the statuses by which one the merged row takes.
func statusRank(status string) int {
	return slices.Index([]string{api.StatusMuted, api.StatusOpen, api.StatusResolved}, status)
}

func matches(v api.Vulnerability, opts FindingStateOpts) bool {
	overlaps := func(wanted, held []string) bool {
		return len(wanted) == 0 || slices.ContainsFunc(wanted, func(value string) bool { return slices.Contains(held, value) })
	}
	statuses := opts.Status
	if slices.Contains(statuses, api.StatusManual) {
		statuses = append(slices.Clone(statuses), api.StatusOpen)
	}
	if !overlaps(opts.Engine, v.Engines) || !overlaps(opts.Check, v.Aliases) ||
		!overlaps(statuses, []string{v.Status}) || !overlaps(opts.Severity, []string{string(v.Severity)}) {
		return false
	}
	text := strings.Join(slices.Concat(v.Aliases, v.Packages, []string{v.Title, v.Resource.Name}), "\n")
	return strings.Contains(strings.ToLower(text), strings.ToLower(opts.Search))
}

func sortVulnerabilities(rows []api.Vulnerability, opts FindingStateOpts) {
	slices.SortStableFunc(rows, func(a, b api.Vulnerability) int {
		var order int
		switch opts.Sort {
		case "check":
			order = cmp.Compare(a.AdvisoryID, b.AdvisoryID)
		case "last-seen":
			order = cmp.Compare(a.LastSeen, b.LastSeen)
		default:
			order = cmp.Compare(severityOrder(a.Severity), severityOrder(b.Severity))
		}
		if strings.EqualFold(opts.Order, "desc") {
			order = -order
		}
		return cmp.Or(order, cmp.Compare(a.Resource.UID, b.Resource.UID), cmp.Compare(a.AdvisoryID, b.AdvisoryID), cmp.Compare(a.ID, b.ID))
	})
}

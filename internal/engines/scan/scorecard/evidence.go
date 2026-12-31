package scorecard

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/flanksource/recon/internal/ocsf"
)

const (
	// maxDetails and maxDetailBytes bound what one finding carries. A repository
	// with hundreds of unpinned actions reports a line for each.
	maxDetails     = 100
	maxDetailBytes = 32 * 1024
)

// origin says which result a finding was read from.
type origin struct {
	Source string `json:"source"`
	Date   string `json:"date,omitempty"`
	Commit string `json:"commit,omitempty"`
}

// evidence is why a check scored what it did.
type evidence struct {
	origin
	Details []string `json:"details,omitempty"`
	// Omitted counts the details left out, so a bounded list never reads as the
	// whole one.
	Omitted int `json:"omitted,omitempty"`
}

func (c check) evidence(from origin) ([]ocsf.Evidences, error) {
	shown := evidence{origin: from}
	shown.Details, shown.Omitted = boundDetails(c.Details)
	encoded, err := json.Marshal(shown)
	if err != nil {
		return nil, fmt.Errorf("encode scorecard evidence for %s: %w", c.Name, err)
	}
	return []ocsf.Evidences{{Name: c.Name, Data: encoded}}, nil
}

// boundDetails puts the warnings, which are what cost the check its score, ahead
// of what it merely noted, and counts what does not fit.
func boundDetails(details []string) (kept []string, omitted int) {
	ranked := slices.Clone(details)
	slices.SortStableFunc(ranked, func(a, b string) int { return detailRank(a) - detailRank(b) })
	size := 0
	for _, detail := range ranked {
		if len(kept) == maxDetails || size+len(detail) > maxDetailBytes {
			omitted++
			continue
		}
		kept = append(kept, detail)
		size += len(detail)
	}
	return kept, omitted
}

func detailRank(detail string) int {
	switch {
	case strings.HasPrefix(detail, "Warn:"):
		return 0
	case strings.HasPrefix(detail, "Debug:"):
		return 2
	default:
		return 1
	}
}

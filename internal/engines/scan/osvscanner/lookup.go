package osvscanner

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	commonshttp "github.com/flanksource/commons/http"
	"golang.org/x/sync/errgroup"
)

const (
	advisoryAPI = "https://api.osv.dev"

	lookupTimeout  = 10 * time.Second
	lookupAttempts = 3
	lookupWorkers  = 8
	// lookupBudget is how long one repository waits for severities. The findings
	// themselves are already in hand.
	lookupBudget = 2 * time.Minute
)

// ratedBy are the kinds of id worth looking up, best first: GitHub rates what it
// reviews, a CVE record usually carries only a CVSS vector, and Bitnami rates the Go
// standard library's advisories, which often have neither.
var ratedBy = []string{"GHSA-", "CVE-", "BIT-"}

// answer is what OSV said about one id. A record that does not exist, or that
// nobody rated, is an answer without a rating rather than a failure.
type answer struct {
	rating rating
	// vector says the only rating is a CVSS vector recon cannot read.
	vector bool
	err    error
}

// lookups asks OSV about the advisories a report leaves unrated. It lives for one
// run, so an id several manifests or repositories share is asked for once.
type lookups struct {
	base       string
	retryDelay time.Duration
	answers    map[string]answer
}

func newLookups(base string, retryDelay time.Duration) *lookups {
	return &lookups{base: base, retryDelay: retryDelay, answers: map[string]answer{}}
}

// rate is the rating found for an advisory known by these ids.
func (l *lookups) rate(ids []string) rating {
	for _, prefix := range ratedBy {
		worst := unrated()
		for _, id := range ids {
			if strings.HasPrefix(id, prefix) {
				worst = worse(worst, l.answers[id].rating)
			}
		}
		if worst.known() {
			return worst
		}
	}
	return unrated()
}

// resolve looks up what these advisories need, and says what came of it. Only a
// cancelled run is an error: a missing severity is reported, not fatal.
func (l *lookups) resolve(ctx context.Context, advisories [][]string, log func(string)) error {
	if len(advisories) == 0 {
		return nil
	}
	budget, cancel := context.WithTimeout(ctx, lookupBudget)
	defer cancel()
	for _, prefix := range ratedBy {
		pending := map[string]struct{}{}
		for _, ids := range advisories {
			if l.rate(ids).known() {
				continue
			}
			for _, id := range ids {
				if _, asked := l.answers[id]; !asked && strings.HasPrefix(id, prefix) {
					pending[id] = struct{}{}
				}
			}
		}
		if err := l.fetchAll(budget, slices.Sorted(maps.Keys(pending))); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	log(l.summary(advisories))
	return nil
}

func (l *lookups) fetchAll(ctx context.Context, ids []string) error {
	client := commonshttp.NewClient().Timeout(lookupTimeout).RetryStrategy(commonshttp.RetryOnStatus(
		lookupAttempts, l.retryDelay, http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout))
	found := make([]answer, len(ids))
	var workers errgroup.Group
	workers.SetLimit(lookupWorkers)
	for index, id := range ids {
		workers.Go(func() error {
			found[index] = l.fetch(ctx, client, id)
			return nil
		})
	}
	if err := workers.Wait(); err != nil {
		return err
	}
	for index, id := range ids {
		l.answers[id] = found[index]
	}
	return nil
}

func (l *lookups) fetch(ctx context.Context, client *commonshttp.Client, id string) answer {
	response, err := client.R(ctx).Get(l.base + "/v1/vulns/" + url.PathEscape(id))
	if err != nil {
		return answer{err: fmt.Errorf("look up %s: %w", id, err)}
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return answer{}
	default:
		return answer{err: fmt.Errorf("look up %s: OSV answered %d", id, response.StatusCode)}
	}
	var record vulnerability
	if err := response.Into(&record); err != nil {
		return answer{err: fmt.Errorf("look up %s: %w", id, err)}
	}
	if record.ID != id {
		return answer{err: fmt.Errorf("look up %s: OSV answered with %q", id, record.ID)}
	}
	// A withdrawn record is one its database no longer stands behind.
	if record.Withdrawn != "" {
		return answer{}
	}
	if rated := record.rating(id); rated.known() {
		return answer{rating: rated}
	}
	rated, unreadable := record.scoreVectors(id)
	return answer{rating: rated, vector: !rated.known() && unreadable > 0}
}

// summary counts advisories once however many manifests report them.
func (l *lookups) summary(advisories [][]string) string {
	seen := map[string]struct{}{}
	var rated, vectors, failed int
	var first error
	for _, ids := range advisories {
		key := strings.Join(ids, " ")
		if _, counted := seen[key]; counted {
			continue
		}
		seen[key] = struct{}{}
		if l.rate(ids).known() {
			rated++
			continue
		}
		vector, err := l.unanswered(ids)
		switch {
		case err != nil:
			failed++
			if first == nil {
				first = err
			}
		case vector:
			vectors++
		}
	}
	text := fmt.Sprintf("%d advisories had no severity in the report: OSV's API rated %d, and %d stay unknown",
		len(seen), rated, len(seen)-rated)
	if vectors > 0 {
		text += fmt.Sprintf("; %d of those carry only a CVSS vector recon cannot read", vectors)
	}
	if failed > 0 {
		text += fmt.Sprintf("; the lookup failed for %d, first with: %v", failed, first)
	}
	return text
}

// unanswered says why an advisory is still unrated.
func (l *lookups) unanswered(ids []string) (vector bool, err error) {
	for _, id := range ids {
		found := l.answers[id]
		vector = vector || found.vector
		if err == nil {
			err = found.err
		}
	}
	return vector, err
}

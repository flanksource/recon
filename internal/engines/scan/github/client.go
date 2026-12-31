package githubalerts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-github/v93/github"
)

const (
	pageSize       = 100
	requestTimeout = time.Minute

	// A run holds the queue while it waits, so only a short limit is waited out.
	maxLimitWait    = 2 * time.Minute
	maxLimitRetries = 3
	// secondaryWait is what GitHub asks for when a secondary limit names no time.
	secondaryWait = time.Minute
)

// tokenVariables are the variables a GitHub token is read from, first set wins.
var tokenVariables = []string{"GITHUB_AUTH_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "GH_AUTH_TOKEN"}

func token(getenv func(string) string) (string, error) {
	for _, name := range tokenVariables {
		// Scorecard takes several tokens in one variable, separated by commas.
		first, _, _ := strings.Cut(getenv(name), ",")
		if first = strings.TrimSpace(first); first != "" {
			return first, nil
		}
	}
	if getenv("GITHUB_APP_KEY_PATH") != "" {
		return "", fmt.Errorf("the github engine cannot sign in with GITHUB_APP_KEY_PATH: set %s to an installation token of the app", tokenVariables[0])
	}
	return "", fmt.Errorf("the github engine needs a GitHub token: set %s in the environment recon runs in", tokenVariables[0])
}

// slug is an owner and repository on github.com.
type slug struct{ owner, name string }

func (s slug) String() string { return s.owner + "/" + s.name }

var (
	scpURL         = regexp.MustCompile(`^git@github\.com:(.+)$`)
	repositoryPath = regexp.MustCompile(`^/([\w-]+)/([\w.-]+?)(?:\.git)?/?$`)
)

// parseSlug reads an https or ssh clone URL. Its errors leave the URL out, which may
// carry a password.
func parseSlug(cloneURL string) (slug, error) {
	if match := scpURL.FindStringSubmatch(cloneURL); match != nil {
		cloneURL = "ssh://git@github.com/" + match[1]
	}
	parsed, err := url.Parse(cloneURL)
	switch {
	case err != nil:
		return slug{}, errors.New("the repository is not a valid URL")
	case !strings.EqualFold(parsed.Host, "github.com"), parsed.Scheme != "https" && parsed.Scheme != "ssh":
		return slug{}, errors.New("the github engine reads repositories on github.com, named by an https or ssh URL")
	case parsed.Scheme == "https" && parsed.User != nil:
		return slug{}, errors.New("the repository URL carries credentials: remove them, the token is read from the environment")
	}
	match := repositoryPath.FindStringSubmatch(parsed.Path)
	if match == nil || match[2] == "." || match[2] == ".." {
		return slug{}, errors.New("the repository URL does not name one repository as github.com/owner/name")
	}
	return slug{owner: match[1], name: match[2]}, nil
}

type client struct {
	api *github.Client
	log func(string)
}

func newClient(baseURL, credential string, log func(string)) (*client, error) {
	api, err := github.NewClient(github.WithAuthToken(credential), github.WithURLs(&baseURL, nil), github.WithTimeout(requestTimeout))
	if err != nil {
		return nil, fmt.Errorf("create GitHub client: %w", err)
	}
	return &client{api: api, log: log}, nil
}

// defaultBranch also proves the token can see the repository, which is what makes a
// later 404 mean that one feature is off.
func (c *client) defaultBranch(ctx context.Context, name slug) (string, error) {
	var found github.Repository
	if _, err := c.get(ctx, "repos/"+name.String(), nil, &found); err != nil {
		if status(err) == http.StatusNotFound {
			return "", fmt.Errorf("%s does not exist or the token cannot see it: %w", name, err)
		}
		return "", refused(err, `the token needs "Metadata" read on the repository`)
	}
	if found.GetDefaultBranch() == "" {
		return "", fmt.Errorf("GitHub named no default branch for %s", name)
	}
	return found.GetDefaultBranch(), nil
}

// notRunError is a feature GitHub answers for by saying that it is off.
type notRunError struct{ reason string }

func (e *notRunError) Error() string { return "not run: " + e.reason }

// featureOff matches the 403s that mean "disabled" rather than "not allowed". GitHub
// gives no code to tell them apart, only the text. If it rewords one the read fails,
// rather than passing for a feature that is off.
var featureOff = regexp.MustCompile(`(?i)dependabot alerts are (disabled|not available for archived)|` +
	`(code|advanced) security must be enabled|code scanning is not enabled|secret scanning.*(not enabled|disabled)`)

// list reads one collection whole, or back to request.since. GitHub links the next
// page by an "after" cursor or by number, depending on the collection.
func list[T any](ctx context.Context, c *client, path string, request listing, convert func(T) (entry, error)) ([]entry, error) {
	path, query, _ := strings.Cut(path, "?")
	params, err := url.ParseQuery(query)
	if err != nil {
		return nil, err
	}
	params.Set("state", request.state)
	params.Set("per_page", strconv.Itoa(pageSize))
	if !request.since.IsZero() {
		params.Set("sort", "updated")
		params.Set("direction", "desc")
	}
	var all []entry
	for {
		var page []T
		response, err := c.get(ctx, request.owner+path, params, &page)
		if err != nil {
			return nil, listError(err, len(all))
		}
		for _, alert := range page {
			converted, err := convert(alert)
			if err != nil {
				return nil, err
			}
			if !converted.updated.IsZero() && converted.updated.Before(request.since) {
				return all, nil
			}
			all = append(all, converted)
		}
		params.Del("after")
		params.Del("page")
		switch {
		case response.After != "":
			params.Set("after", response.After)
		case response.NextPage != 0:
			params.Set("page", strconv.Itoa(response.NextPage))
		default:
			return all, nil
		}
	}
}

// listError tells a feature that is off, which GitHub says on the first page, from a
// list that stopped part way.
func listError(err error, read int) error {
	if read > 0 {
		return fmt.Errorf("the list stopped after %d alerts: %w", read, err)
	}
	if reason, off := disabled(err); off {
		return &notRunError{reason: reason}
	}
	return err
}

func disabled(err error) (string, bool) {
	var response *github.ErrorResponse
	if !errors.As(err, &response) {
		return "", false
	}
	switch response.Response.StatusCode {
	case http.StatusNotFound:
		return response.Message, true
	case http.StatusForbidden:
		return response.Message, featureOff.MatchString(response.Message)
	default:
		return "", false
	}
}

// get sends one request, waiting out a rate limit that is about to lift.
func (c *client) get(ctx context.Context, path string, params url.Values, out any) (*github.Response, error) {
	if len(params) > 0 {
		path += "?" + params.Encode()
	}
	for attempt := 0; ; attempt++ {
		request, err := c.api.NewRequest(ctx, http.MethodGet, path, nil)
		if err != nil {
			return nil, err
		}
		response, err := c.api.Do(request, out)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		wait, limited := limitWait(err)
		if !limited {
			return response, err
		}
		if wait > maxLimitWait || attempt == maxLimitRetries {
			return nil, fmt.Errorf("GitHub's rate limit is spent and lifts in %s: %w", wait.Round(time.Second), err)
		}
		c.log(fmt.Sprintf("waiting %s for GitHub's rate limit", wait.Round(time.Second)))
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

func limitWait(err error) (time.Duration, bool) {
	var primary *github.RateLimitError
	var secondary *github.AbuseRateLimitError
	var other *github.ErrorResponse
	switch {
	case errors.As(err, &primary):
		return max(time.Until(primary.Rate.Reset.Time), 0), true
	case errors.As(err, &secondary):
		if secondary.RetryAfter != nil {
			return *secondary.RetryAfter, true
		}
		return secondaryWait, true
	case errors.As(err, &other):
		seconds, parseErr := strconv.Atoi(other.Response.Header.Get("Retry-After"))
		if parseErr == nil && (other.Response.StatusCode == http.StatusForbidden || other.Response.StatusCode == http.StatusTooManyRequests) {
			return time.Duration(seconds) * time.Second, true
		}
		return secondaryWait, other.Response.StatusCode == http.StatusTooManyRequests
	default:
		return 0, false
	}
}

func status(err error) int {
	var response *github.ErrorResponse
	if errors.As(err, &response) {
		return response.Response.StatusCode
	}
	return 0
}

// refused adds what a refused token lacks. Any other error is returned as it is.
func refused(err error, needs string) error {
	switch status(err) {
	case http.StatusUnauthorized:
		return fmt.Errorf("GitHub rejected the token: %w", err)
	case http.StatusForbidden:
		return fmt.Errorf("%s: %w", needs, err)
	default:
		return err
	}
}

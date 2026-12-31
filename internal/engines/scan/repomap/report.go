package repomap

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

// row is one item of `repomap deps update --security --check --json`.
type row struct {
	Manager      string       `json:"manager"`
	Name         string       `json:"name"`
	File         string       `json:"file"`
	Scope        string       `json:"scope"`
	OldVersion   string       `json:"old_version"`
	NewVersion   string       `json:"new_version"`
	Skipped      string       `json:"skipped"`
	Error        string       `json:"error"`
	Consumers    []string     `json:"consumers"`
	ImportChains [][]string   `json:"import_chains"`
	Security     []alert      `json:"security"`
	Image        *imageChange `json:"image_security"`

	places []place
}

// place is somewhere in the repository an item is declared.
type place struct {
	File, Scope string
	Line        int
}

func (p place) at() string {
	if p.Line == 0 {
		return p.File
	}
	return p.File + ":" + strconv.Itoa(p.Line)
}

func (p place) String() string {
	if p.Scope == "" {
		return p.at()
	}
	return p.at() + " (" + p.Scope + ")"
}

var (
	// consumer is how repomap writes one of several places: "file (scope)".
	consumer = regexp.MustCompile(`^(.+) \((.+)\)$`)
	// baseImage is the scope of a Dockerfile's image, and the only place its line is.
	baseImage = regexp.MustCompile(`^base image line/(\d+)$`)
)

// discovery is the scope of a row about a file repomap could not read.
const discovery = "discovery"

// readRows parses a report. A repository with nothing to check is a JSON null.
func readRows(body []byte, checkout string) ([]row, error) {
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, fmt.Errorf("repomap wrote no report")
	}
	var rows []row
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("parse repomap report: %w", err)
	}
	for i := range rows {
		if rows[i].Manager == "" || rows[i].File == "" {
			return nil, fmt.Errorf("repomap report item %d has no manager or file: the fields recon reads have moved", i)
		}
		if err := rows[i].resolvePlaces(checkout); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

func (r *row) resolvePlaces(checkout string) error {
	places := []place{{File: r.File, Scope: r.Scope}}
	if len(r.Consumers) > 0 {
		places = nil
		for _, written := range r.Consumers {
			match := consumer.FindStringSubmatch(written)
			if match == nil {
				return fmt.Errorf("repomap reports %s at %q, which is not a file and a scope", r.Name, written)
			}
			places = append(places, place{File: match[1], Scope: match[2]})
		}
	}
	for _, at := range places {
		file := at.File
		if !filepath.IsAbs(file) {
			file = filepath.Join(filepath.Dir(checkout), file)
		}
		relative, err := filepath.Rel(checkout, file)
		if err != nil || !filepath.IsLocal(relative) {
			return fmt.Errorf("repomap reports %s in %s, which is outside the checkout", r.Name, at.File)
		}
		at.File = filepath.ToSlash(relative)
		if match := baseImage.FindStringSubmatch(at.Scope); match != nil {
			line, err := strconv.Atoi(match[1])
			if err != nil {
				return fmt.Errorf("repomap line number %q: %w", match[1], err)
			}
			at.Line, at.Scope = line, ""
		}
		r.places = append(r.places, at)
	}
	prefix := filepath.Base(checkout) + "/"
	r.Error = strings.ReplaceAll(strings.Join(strings.Fields(r.Error), " "), prefix, "")
	r.Skipped = strings.ReplaceAll(r.Skipped, prefix, "")
	return nil
}

func (r row) gap(reason string) string {
	return fmt.Sprintf("%s in %s: %s", r.Name, r.places[0], reason)
}

// coverage counts what a run did and did not get an answer about.
type coverage struct {
	clean int
	// scanned and unscanned are images trivy did and did not read.
	scanned, unscanned int
	// unread are files, and base images set by a build argument, that repomap could
	// not make an image reference out of.
	unread int
	// checked and unchecked are vulnerable dependencies repomap did and did not get
	// an answer about.
	checked, unchecked int
}

func (c *coverage) add(other coverage) {
	c.clean += other.clean
	c.scanned += other.scanned
	c.unscanned += other.unscanned
	c.unread += other.unread
	c.checked += other.checked
	c.unchecked += other.unchecked
}

func (c coverage) notRun() int { return c.unscanned + c.unread + c.unchecked }

// verdict fails a run one of whose scanners got no answer at all: a token that may
// not read alerts, or a trivy that cannot start. One gap among answers does not, or
// an image recon has no access to would fail every run.
func (c coverage) verdict() error {
	var problems []error
	if c.checked == 0 && c.unchecked > 0 {
		problems = append(problems, fmt.Errorf("none of the %d dependencies could be checked: the log says why", c.unchecked))
	}
	if c.scanned == 0 && c.unscanned > 0 {
		problems = append(problems, fmt.Errorf("none of the %d images could be scanned: the log says why", c.unscanned))
	}
	return errors.Join(problems...)
}

type parsed struct {
	coverage
	resource api.Resource
	findings []api.Finding
	gaps     []string
}

func interpret(rows []row, found located, target repository.Target) (*parsed, error) {
	out := &parsed{resource: repository.Resource(target.ID, target.URL)}
	images := []row{}
	for _, item := range rows {
		found.fill(item.places, item.Name)
		if item.Manager == managers[scanImages] {
			images = append(images, item)
			continue
		}
		if err := out.dependency(item, found, target); err != nil {
			return nil, err
		}
	}
	if err := out.images(images, target); err != nil {
		return nil, err
	}
	// An advisory a later run does not mention is shown as resolved. One this run
	// could not check would be, so the repository does not count as examined. An
	// image's check is not an advisory: nothing is read into its silence.
	out.resource.Partial = out.unchecked > 0
	return out, nil
}

// bySeverity orders worst first.
func bySeverity(a, b api.Severity) int {
	order := api.Severities()
	return slices.Index(order, a) - slices.Index(order, b)
}

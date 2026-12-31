package repomap

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/flanksource/recon/internal/engines/scan/repository"
)

// facts is the part of `repomap facts --json` that says where things are declared.
// The security check gives a file and a scope, and no line.
type facts struct {
	Dependencies []struct {
		Name     string       `json:"name"`
		Manager  string       `json:"manager"`
		Indirect bool         `json:"indirect"`
		Location *declaration `json:"location"`
	} `json:"dependencies"`
	Resources []struct {
		Ref struct {
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
		} `json:"ref"`
		Containers []struct {
			Name     string      `json:"name"`
			Location declaration `json:"location"`
		} `json:"containers"`
	} `json:"resources"`
}

type declaration struct {
	File string `json:"file"`
	Line int    `json:"start_line"`
}

// located maps a file and what is declared in it to a line. repomap lists a module
// two go.mod files require once, so the second has no line here.
type located struct {
	lines    map[string]int
	indirect map[string]bool
}

func (l located) fill(places []place, name string) {
	for i, at := range places {
		if at.Line == 0 {
			key := at.Scope
			if at.Scope == goRequire {
				key, places[i].Scope = name, ""
			}
			places[i].Line = l.lines[at.File+"\x00"+key]
		}
	}
}

// goRequire is the scope of every Go module.
const goRequire = "require"

// locate asks repomap where the reported items are declared. It reads files only.
// A failure costs the line numbers, not the findings, so it is logged.
func (in invoker) locate(ctx context.Context, target repository.Target, rows []row) (located, error) {
	found := located{lines: map[string]int{}, indirect: map[string]bool{}}
	needed := []string{}
	for _, item := range rows {
		unplaced := slices.ContainsFunc(item.places, func(at place) bool { return at.Line == 0 && at.Scope != discovery })
		if unplaced && !slices.Contains(needed, item.Manager) && item.vulnerable() {
			needed = append(needed, item.Manager)
		}
	}
	for _, manager := range needed {
		body, result, err := in.capture(ctx, append([]string{"facts", checkoutName(target), "--manager", manager}, output...))
		if err != nil {
			return located{}, err
		}
		if result.ExitCode != 0 {
			in.sink.Log(fmt.Sprintf("repomap facts exited %d: %s findings have no line numbers", result.ExitCode, manager))
			continue
		}
		var read facts
		if err := json.Unmarshal(body, &read); err != nil {
			return located{}, fmt.Errorf("parse repomap facts: %w", err)
		}
		found.add(read)
	}
	return found, nil
}

func (r row) vulnerable() bool {
	return len(r.Security) > 0 || r.Image != nil && len(r.Image.Before.Vulnerabilities) > 0
}

func (l located) add(read facts) {
	for _, dependency := range read.Dependencies {
		if dependency.Location != nil && dependency.Manager == managers[scanDependencies] {
			key := dependency.Location.File + "\x00" + dependency.Name
			l.lines[key], l.indirect[key] = dependency.Location.Line, dependency.Indirect
		}
	}
	for _, resource := range read.Resources {
		scope := []string{resource.Ref.Kind}
		for _, part := range []string{resource.Ref.Namespace, resource.Ref.Name} {
			if part != "" {
				scope = append(scope, part)
			}
		}
		for _, container := range resource.Containers {
			l.lines[container.Location.File+"\x00"+strings.Join(scope, "/")+" container/"+container.Name] = container.Location.Line
		}
	}
}

// Package repository is the `git-repository` provider: what a target of that kind
// declares, and what the engines that scan one agree it is.
//
// Several engines read the same repository, so its context schema and its
// resource identity live here rather than in any one of them. Agreeing on the
// identity is what puts their findings on one resource, and that is what lets
// one vulnerability two engines report be recognised as one.
package repository

import (
	"fmt"
	"strings"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/configdb"
	"github.com/flanksource/recon/internal/engines"
)

const (
	// Provider is the id a target names.
	Provider = "git-repository"

	// Title is what the target picker calls it.
	Title = "Git repository"

	// Subject is the context key holding the clone URL.
	Subject = "repository"

	// ResourceProvider keys the repository's resource. Not an engine's name: the
	// row belongs to every engine that reads the repository.
	ResourceProvider = "git"

	// AliasKey is the key of the tag naming another id one advisory is known by.
	// The check catalogue reads `alias:<id>` tags back into checks.aliases.
	AliasKey = "alias"
)

// refs are the context keys naming a revision, most specific first.
var refs = []string{"commit", "tag", "branch"}

// ContextSections declares the scope of a repository target.
func ContextSections() engines.Sections {
	return engines.Sections{{
		ID:          "repository-scope",
		Title:       "Repository",
		Description: "The repository this target names, and which revision of it is read.",
		Properties: []engines.Field{
			engines.Str(Subject, "Repository", "The repository to scan, as a clone URL."),
			engines.Str("branch", "Branch",
				"Scan this branch. Its head moves, so a re-run is not comparable to this one."),
			engines.Str("commit", "Commit",
				"Scan this commit. The only reference that makes a run reproducible."),
			engines.Str("tag", "Tag", "Scan this tag."),
		},
	}}
}

// ContextSchema is the one context schema every engine for this provider uses.
func ContextSchema() (engines.JSONSchema, error) {
	schema := engines.SchemaFromSections(ContextSections())
	schema["title"] = Title + " scope"
	if err := engines.RequireText(schema, Subject); err != nil {
		return nil, err
	}
	if err := engines.DenullifyItems(schema); err != nil {
		return nil, err
	}
	return schema, nil
}

// Variant builds an engine's option variant for this provider.
func Variant(description, optionsTitle string, sections engines.Sections) (engines.OptionVariant, error) {
	profile := engines.SchemaFromSections(sections)
	if err := engines.AddProvider(profile, Provider, description); err != nil {
		return engines.OptionVariant{}, err
	}
	if err := engines.DenullifyItems(profile); err != nil {
		return engines.OptionVariant{}, err
	}
	profile["title"] = optionsTitle
	context, err := ContextSchema()
	if err != nil {
		return engines.OptionVariant{}, err
	}
	return engines.OptionVariant{ID: Provider, Title: Title, Schema: profile, ContextSchema: &context}, nil
}

// Target is one repository and the revision a run reads.
type Target struct {
	ID string
	// URL is the clone URL as the target declares it.
	URL string
	// RefKind is commit, tag or branch, and Ref its value. Both are empty when the
	// target names no revision and the default branch is read.
	RefKind, Ref string
}

// Targets validates the provider contexts of a run.
func Targets(engine string, subjects []engines.ProviderContext) ([]Target, error) {
	if len(subjects) == 0 {
		return nil, fmt.Errorf("%s run has no in-memory provider contexts", engine)
	}
	seen := make(map[string]struct{}, len(subjects))
	targets := make([]Target, 0, len(subjects))
	for _, subject := range subjects {
		target, err := targetFrom(engine, subject)
		if err != nil {
			return nil, err
		}
		if _, found := seen[target.ID]; found {
			return nil, fmt.Errorf("duplicate provider context %q", target.ID)
		}
		seen[target.ID] = struct{}{}
		targets = append(targets, target)
	}
	return targets, nil
}

func targetFrom(engine string, subject engines.ProviderContext) (Target, error) {
	switch {
	case subject.ID == "":
		return Target{}, fmt.Errorf("provider context id is required")
	case subject.Provider != Provider:
		return Target{}, fmt.Errorf("provider context %s uses provider %s, not %s", subject.ID, subject.Provider, Provider)
	case !subject.CredentialMode.Valid():
		return Target{}, fmt.Errorf("provider context %s has invalid credential mode %q", subject.ID, subject.CredentialMode)
	case subject.Credentials != nil && !subject.Credentials.Empty():
		// Refused rather than ignored: the operator would believe the scan was
		// authenticated when it was not.
		return Target{}, fmt.Errorf("provider context %s carries credentials, which %s does not accept: "+
			"git credentials are read from the environment recon runs in", subject.ID, engine)
	}

	target := Target{ID: subject.ID, URL: text(subject.Arguments, Subject)}
	if target.URL == "" {
		return Target{}, fmt.Errorf("provider context %s: %s is required: there is nothing to scan", subject.ID, Subject)
	}
	for _, kind := range refs {
		value := text(subject.Arguments, kind)
		if value == "" {
			continue
		}
		if target.Ref != "" {
			return Target{}, fmt.Errorf("provider context %s names both a %s and a %s: give one", subject.ID, target.RefKind, kind)
		}
		target.RefKind, target.Ref = kind, value
	}
	return target, nil
}

func text(arguments map[string]any, key string) string {
	value, _ := arguments[key].(string)
	return strings.TrimSpace(value)
}

// Resource is the subject every engine reports for a repository target.
func Resource(targetID, url string) api.Resource {
	name := Normalize(url)
	return api.Resource{
		Provider: ResourceProvider, Scope: targetID, UID: name,
		Kind: api.KindArtifact, Type: "repository", Name: name,
		TargetID:    targetID,
		ExternalIDs: configdb.ExternalIDs(name, name),
	}
}

// Normalize drops the parts of a clone URL that do not say which repository it is.
func Normalize(url string) string {
	return strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(url), "/"), ".git")
}

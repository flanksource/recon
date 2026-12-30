package trivy

import (
	"fmt"

	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan/repository"
)

// Provider ids. They name what is scanned rather than the trivy subcommand,
// because a provider id is the vocabulary an operator picks from when adding a
// target. Prowler already owns "image" and "kubernetes"; engines may share one only
// by declaring the same context for it, as the git-repository ones do.
const (
	ProviderImage      = "container-image"
	ProviderRepository = repository.Provider
	ProviderFilesystem = "filesystem"
)

// provider is one trivy scan target kind: the subcommand it runs, the context
// field naming the thing scanned, and whatever options only apply to it.
//
// A table rather than three near-identical engines: trivy's report is the same
// document whichever of these produced it, and the difference between them is
// one subcommand plus a handful of flags.
type provider struct {
	ID          string
	Title       string
	Description string

	// Command is the trivy subcommand, and Subject the context key holding the
	// positional argument it takes.
	Command string
	Subject string

	// Profile are the options only this provider accepts, appended to the
	// options every provider shares.
	Profile engines.Sections

	// Context is the provider-owned scope: what to scan, and how to address it.
	// The subject field is declared here like any other, and made required.
	Context engines.Sections
}

// providers is the complete vocabulary, in the order the picker lists them.
var providers = []provider{
	{
		ID:      ProviderImage,
		Title:   "Container image",
		Command: "image",
		Subject: "image",
		Description: "Vulnerabilities, secrets and misconfiguration in a container image, " +
			"read from a registry or the local daemon.",
		Profile: engines.Sections{{
			ID:          "image",
			Title:       "Image",
			Description: "How the image is obtained and which of its variants is read.",
			SourceURL:   "https://trivy.dev/latest/docs/target/container_image/",
			Properties: []engines.Field{
				engines.EnumList("image-src", "Image sources",
					"Where to look for the image, in priority order. Empty uses trivy's own order.",
					"docker", "containerd", "podman", "remote"),
				engines.Str("platform", "Platform",
					"Which variant of a multi-platform image to read, as os/arch."),
				engines.EnumList("image-config-scanners", "Image config scanners",
					"Additionally scan the image's own configuration — its history and metadata — "+
						"rather than only its filesystem.",
					"misconfig", "secret"),
				engines.Bool("removed-pkgs", "Removed packages",
					"Report vulnerabilities in packages deleted by a later layer. Alpine only."),
			},
		}},
		Context: engines.Sections{{
			ID:          "image-scope",
			Title:       "Image",
			Description: "The image this target names.",
			SourceURL:   "https://trivy.dev/latest/docs/target/container_image/",
			Properties: []engines.Field{
				engines.Str("image", "Image reference",
					"The image to scan, as name:tag or name@digest. Pin a digest — a tag scanned "+
						"twice can be two different images."),
			},
		}},
	},
	{
		ID:      ProviderRepository,
		Title:   repository.Title,
		Command: "repository",
		Subject: repository.Subject,
		Description: "Vulnerabilities, secrets and misconfiguration in a git repository, " +
			"cloned from its URL.",
		Context: repository.ContextSections(),
	},
	{
		ID:      ProviderFilesystem,
		Title:   "Filesystem path",
		Command: "filesystem",
		Subject: "path",
		Description: "Vulnerabilities, secrets and misconfiguration in a directory on the " +
			"machine running recon.",
		Context: engines.Sections{{
			ID:          "filesystem-scope",
			Title:       "Path",
			Description: "The directory this target names.",
			SourceURL:   "https://trivy.dev/latest/docs/target/filesystem/",
			Properties: []engines.Field{
				engines.Str("path", "Path",
					"Absolute path to the directory to scan. Relative paths are refused: a scan "+
						"runs from its own artifact directory, so one would resolve against nothing."),
			},
		}},
	},
}

// find resolves a provider id.
func find(id string) (provider, error) {
	for _, candidate := range providers {
		if candidate.ID == id {
			return candidate, nil
		}
	}
	return provider{}, fmt.Errorf("unknown trivy provider %q", id)
}

// shared are the options every provider accepts. They are trivy's own scan,
// report and database flags, which do not vary by what is being scanned.
var shared = engines.Sections{
	{
		ID:          "scan",
		Title:       "Scan",
		Description: "What to look for and how much of the target to read.",
		SourceURL:   "https://trivy.dev/latest/docs/configuration/",
		Properties: []engines.Field{
			engines.EnumList("scanners", "Scanners",
				"Which classes of issue to detect. Required rather than defaulted: what a scan "+
					"looked for is the first thing anyone reading its findings needs to know.",
				"vuln", "misconfig", "secret", "license"),
			engines.EnumList("severity", "Severities",
				"Report only these severities. Empty reports all of them.",
				"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"),
			engines.EnumList("pkg-types", "Package types",
				"Which package inventories to read: the operating system's, the application's, or both.",
				"os", "library"),
			engines.Enum("detection-priority", "Detection priority",
				"precise minimises false positives; comprehensive finds more at the cost of some.",
				"precise", "comprehensive"),
			engines.Bool("offline-scan", "Offline scan",
				"Do not call out to package registries to identify dependencies. Faster and quieter, "+
					"at the cost of some detail."),
			engines.StrList("skip-dirs", "Skip directories",
				"Directories or globs not to read."),
			engines.StrList("skip-files", "Skip files",
				"Files or globs not to read."),
		},
	},
	{
		ID:          "vulnerabilities",
		Title:       "Vulnerabilities",
		Description: "Which vulnerability findings are worth reporting. Needs the vuln scanner.",
		SourceURL:   "https://trivy.dev/latest/docs/scanner/vulnerability/",
		Properties: []engines.Field{
			engines.Bool("ignore-unfixed", "Only fixed",
				"Report only vulnerabilities that have a fix available — the ones someone can act on today."),
			engines.EnumList("ignore-status", "Ignore statuses",
				"Drop vulnerabilities in these fix states.",
				"unknown", "not_affected", "affected", "fixed", "under_investigation",
				"will_not_fix", "fix_deferred", "end_of_life"),
		},
	},
	{
		ID:          "misconfiguration",
		Title:       "Misconfiguration",
		Description: "How configuration is checked. Needs the misconfig scanner.",
		SourceURL:   "https://trivy.dev/latest/docs/scanner/misconfiguration/",
		Properties: []engines.Field{
			engines.EnumList("misconfig-scanners", "Config formats",
				"Which configuration formats to check. Empty checks every format trivy knows.",
				"azure-arm", "cloudformation", "dockerfile", "helm", "kubernetes",
				"terraform", "terraformplan-json", "terraformplan-snapshot", "ansible"),
			engines.Bool("include-non-failures", "Include passes",
				"Record the checks that passed as well as the ones that failed. They are counted "+
					"either way; this puts them in the retained report."),
		},
	},
	{
		ID:          "licenses",
		Title:       "Licenses",
		Description: "How licences are detected. Needs the license scanner.",
		SourceURL:   "https://trivy.dev/latest/docs/scanner/license/",
		Properties: []engines.Field{
			engines.Bool("license-full", "Full detection",
				"Read source headers and licence files rather than only package metadata. Slower."),
			engines.StrList("ignored-licenses", "Ignored licences",
				"Licences not to report."),
		},
	},
	{
		ID:          "database",
		Title:       "Databases",
		Description: "The vulnerability and check databases a run resolves against.",
		SourceURL:   "https://trivy.dev/latest/docs/configuration/db/",
		Properties: []engines.Field{
			engines.Bool("skip-db-update", "Skip vulnerability DB update",
				"Use the cached vulnerability database. A scan against a stale database misses "+
					"everything published since it was fetched."),
			engines.Bool("skip-java-db-update", "Skip Java DB update",
				"Use the cached Java index database."),
			engines.Bool("skip-check-update", "Skip checks update",
				"Use the cached misconfiguration checks bundle."),
			engines.StrList("db-repository", "Vulnerability DB repositories",
				"OCI repositories to fetch the vulnerability database from, in priority order."),
			engines.Str("checks-bundle-repository", "Checks repository",
				"OCI repository to fetch the misconfiguration checks bundle from."),
		},
	},
	{
		ID:          "execution",
		Title:       "Execution",
		Description: "How the run is bounded.",
		SourceURL:   "https://trivy.dev/latest/docs/configuration/",
		Properties: []engines.Field{
			engines.Str("timeout", "Timeout",
				"How long one target may take, as a Go duration such as 10m. Trivy's own default is 5m, "+
					"which a large image can exceed."),
			engines.Int("parallel", "Parallelism",
				"How many files to analyse at once. 0 matches the machine.", 0),
		},
	},
}

// optionCatalog builds one schema variant per provider.
func optionCatalog() (engines.OptionCatalog, error) {
	variants := make([]engines.OptionVariant, 0, len(providers))
	for _, entry := range providers {
		sections := make(engines.Sections, 0, len(entry.Profile)+len(shared))
		sections = append(sections, entry.Profile...)
		sections = append(sections, shared...)

		profile := engines.SchemaFromSections(sections)
		if err := engines.AddProvider(profile, entry.ID, entry.Description); err != nil {
			return engines.OptionCatalog{}, err
		}
		if err := engines.RequireList(profile, "scanners"); err != nil {
			return engines.OptionCatalog{}, err
		}
		if err := engines.DenullifyItems(profile); err != nil {
			return engines.OptionCatalog{}, err
		}
		profile["title"] = entry.Title + " trivy options"

		context := engines.SchemaFromSections(entry.Context)
		context["title"] = entry.Title + " scope"
		if err := engines.RequireText(context, entry.Subject); err != nil {
			return engines.OptionCatalog{}, err
		}
		if err := engines.DenullifyItems(context); err != nil {
			return engines.OptionCatalog{}, err
		}
		if entry.ID == ProviderFilesystem {
			if err := engines.RequireAbsolutePath(context, entry.Subject); err != nil {
				return engines.OptionCatalog{}, err
			}
		}

		variants = append(variants, engines.OptionVariant{
			ID: entry.ID, Title: entry.Title, Schema: profile, ContextSchema: &context,
		})
	}
	return engines.OptionCatalog{Discriminator: "provider", Variants: variants}, nil
}

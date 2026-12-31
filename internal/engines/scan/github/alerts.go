package githubalerts

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/go-github/v93/github"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines/scan/repository"
	"github.com/flanksource/recon/internal/ocsf"
)

const dependabot = "dependabot"

// verdict is what GitHub holds an alert to be.
type verdict int

const (
	stillOpen verdict = iota
	// fixed is an alert closed because its cause is gone.
	fixed
	// dismissed is an alert closed with its cause still there, by a person.
	dismissed
	// hidden is an alert a Dependabot rule closed. Nobody judged it, so it must
	// neither mute what another engine reports nor pass as fixed.
	hidden
)

type entry struct {
	repository.Record
	verdict verdict
	updated time.Time
}

// listing is one list to read. The owner is that of the collection as a path,
// "repos/acme/widgets", and the target is what its alerts belong to.
type listing struct {
	owner  string
	state  string
	target repository.Target
	// since ends the list at the first alert last updated before it. Zero reads it all.
	since time.Time
}

// alertType is one of the lists GitHub keeps.
type alertType struct {
	name       string
	permission string
	// closed is the state GitHub lists this type's closed alerts under.
	closed string
	read   func(ctx context.Context, c *client, request listing) ([]entry, error)
}

var alertTypes = []alertType{
	{name: dependabot, permission: "Dependabot alerts", closed: "fixed,dismissed,auto_dismissed", read: readDependabot},
	{name: "code-scanning", permission: "Code scanning alerts", closed: "closed", read: readCodeScanning},
	{name: "secret-scanning", permission: "Secret scanning alerts", closed: "resolved", read: readSecretScanning},
}

func (a alertType) explain(err error) error {
	return fmt.Errorf("%s: %w", a.name, refused(err, fmt.Sprintf(
		"the token needs %q read, or the classic security_events scope (repo for a private repository)", a.permission)))
}

func readDependabot(ctx context.Context, c *client, request listing) ([]entry, error) {
	return list(ctx, c, "/dependabot/alerts", request, func(alert *github.DependabotAlert) (entry, error) {
		record, err := dependabotRecord(alert, request.target)
		if err != nil {
			return entry{}, err
		}
		return newEntry(record, alert.GetState(), alert.UpdatedAt)
	})
}

func readSecretScanning(ctx context.Context, c *client, request listing) ([]entry, error) {
	return list(ctx, c, "/secret-scanning/alerts?hide_secret=true", request, func(alert *secretAlert) (entry, error) {
		record, err := secretRecord(alert, request.target)
		if err != nil {
			return entry{}, err
		}
		state := alert.GetState()
		if state == "resolved" {
			// Only a revoked credential is fixed. Any other resolution leaves it working.
			state = "dismissed"
			if alert.GetResolution() == "revoked" {
				state = "fixed"
			}
		}
		return newEntry(record, state, alert.UpdatedAt)
	})
}

// readCodeScanning leaves out what Scorecard uploaded: the scorecard engine owns it.
func readCodeScanning(ctx context.Context, c *client, request listing) ([]entry, error) {
	all, err := list(ctx, c, "/code-scanning/alerts", request, func(alert *github.Alert) (entry, error) {
		record, err := codeRecord(alert, request.target)
		if err != nil {
			return entry{}, err
		}
		return newEntry(record, alert.GetState(), alert.UpdatedAt)
	})
	if err != nil {
		return nil, err
	}
	kept := slices.DeleteFunc(slices.Clone(all), func(e entry) bool {
		tool, _, _ := strings.Cut(e.CheckID, "/")
		return strings.Contains(strings.ToLower(tool), "scorecard")
	})
	if skipped := len(all) - len(kept); skipped > 0 {
		c.log(fmt.Sprintf("skipped %d %s OpenSSF Scorecard alerts of %s: the scorecard engine reports them",
			skipped, request.state, request.target.ID))
	}
	return kept, nil
}

func newEntry(record repository.Record, state string, updated *github.Timestamp) (entry, error) {
	out := entry{Record: record}
	if updated != nil {
		out.updated = updated.Time
	}
	switch state {
	case "open":
		out.verdict = stillOpen
	case "fixed":
		out.verdict = fixed
	case "dismissed":
		out.verdict = dismissed
	case "auto_dismissed":
		out.verdict = hidden
	default:
		return entry{}, fmt.Errorf("GitHub reported a %s alert in the unknown state %q", record.CheckID, state)
	}
	return out, nil
}

// dependabotRecord files the alert as the osv-scanner engine files the same
// advisory, which is what merges the two. An advisory open in several manifests is
// several alerts and several findings, all behind one state: each names its own
// package and manifest, and the store collects them.
func dependabotRecord(alert *github.DependabotAlert, target repository.Target) (repository.Record, error) {
	advisory, vulnerable := alert.GetSecurityAdvisory(), alert.GetSecurityVulnerability()
	pkg := alert.GetDependency().GetPackage()
	ids := advisoryIDs(advisory)
	if len(ids) == 0 || pkg.GetName() == "" {
		return repository.Record{}, fmt.Errorf("dependabot alert %d names no advisory or no package", alert.GetNumber())
	}
	manifest, affected := alert.GetDependency().GetManifestPath(), vulnerable.GetVulnerableVersionRange()
	patched := vulnerable.GetFirstPatchedVersion().GetIdentifier()
	severity := api.ParseSeverity(advisory.GetSeverity())

	title := advisory.GetSummary()
	if title == "" {
		title = ids[0] + " in " + pkg.GetName()
	}
	references := texts(alert.GetHTMLURL())
	for _, reference := range advisory.References {
		references = append(references, texts(reference.GetURL())...)
	}
	tags := []string{"class:lang-pkgs", "package:" + pkg.GetName(), "type:" + pkg.GetEcosystem()}
	if scope := alert.GetDependency().GetScope(); scope != "" {
		tags = append(tags, "scope:"+scope)
	}
	for _, id := range ids[1:] {
		tags = append(tags, repository.AliasKey+":"+id)
	}
	remediation := "No fixed version published for " + pkg.GetName()
	if patched != "" {
		remediation = "Upgrade " + pkg.GetName() + ": fixed in " + patched
	}
	return repository.Record{
		Engine: EngineName, Target: target, CheckID: ids[0],
		Title: title, Desc: advisory.GetDescription(), Severity: severity, Class: "vulnerability",
		MatchedAt: strings.TrimSpace(manifest + ": " + pkg.GetName() + " " + affected),
		Tags:      tags, Time: created(alert.CreatedAt), Remediation: remediation, References: references,
		Vulnerable: []ocsf.Vulnerability{{
			Title: title, Desc: advisory.GetDescription(), Severity: string(severity), References: references,
			FixAvailable: patched != "", IsFixAvailable: patched != "",
			CVE: &ocsf.CVE{UID: ids[0], Title: title},
			AffectedPackages: []ocsf.AffectedPackage{{
				// GitHub does not say which version is installed, only which are affected.
				Name: pkg.GetName(), Version: affected, FixedInVersion: patched,
				PackageManager: pkg.GetEcosystem(), Path: manifest,
			}},
		}},
	}, nil
}

// advisoryIDs are every id an advisory is known by. The first is the one to file it
// under: the CVE, which every scanner knows, else the GHSA.
func advisoryIDs(advisory *github.DependabotSecurityAdvisory) []string {
	var others []string
	for _, identifier := range advisory.Identifiers {
		others = append(others, identifier.GetValue())
	}
	slices.Sort(others)
	var ids []string
	for _, id := range texts(append([]string{advisory.GetCVEID(), advisory.GetGHSAID()}, others...)...) {
		if !slices.Contains(ids, id) {
			ids = append(ids, id)
		}
	}
	return ids
}

func codeRecord(alert *github.Alert, target repository.Target) (repository.Record, error) {
	rule, tool, instance := alert.GetRule(), alert.GetTool().GetName(), alert.GetMostRecentInstance()
	names := texts(rule.GetID(), rule.GetName())
	if len(names) == 0 || tool == "" {
		return repository.Record{}, fmt.Errorf("code scanning alert %d names no rule or no tool", alert.GetNumber())
	}
	location := alert.GetHTMLURL()
	if path := instance.GetLocation().GetPath(); path != "" {
		location = fmt.Sprintf("%s:%d", path, instance.GetLocation().GetStartLine())
	}
	return repository.Record{
		Engine: EngineName, Target: target, CheckID: tool + "/" + names[0],
		Title: texts(rule.GetDescription(), rule.GetName(), names[0])[0], Desc: instance.GetMessage().GetText(),
		Severity: codeSeverity(rule.GetSecuritySeverityLevel(), rule.GetSeverity()), Class: "code",
		MatchedAt: location, Tags: []string{"class:code", "tool:" + tool},
		Time: created(alert.CreatedAt), References: texts(alert.GetHTMLURL()),
	}, nil
}

// codeSeverity prefers the rule's security severity. A rule without one has only the
// level its tool reports at.
func codeSeverity(security, level string) api.Severity {
	if security != "" {
		return api.ParseSeverity(security)
	}
	switch level {
	case "error":
		return api.SeverityHigh
	case "warning":
		return api.SeverityMedium
	case "note":
		return api.SeverityLow
	case "none":
		return api.SeverityInfo
	default:
		return api.SeverityUnknown
	}
}

// secretAlert drops the secret while the alert is decoded, whatever GitHub sends: this
// field hides the embedded one of the same name.
type secretAlert struct {
	github.SecretScanningAlert
	Secret discarded `json:"secret"`
}

type discarded struct{}

func (*discarded) UnmarshalJSON([]byte) error { return nil }

func secretRecord(alert *secretAlert, target repository.Target) (repository.Record, error) {
	kind := alert.GetSecretType()
	if kind == "" {
		return repository.Record{}, fmt.Errorf("secret scanning alert %d names no secret type", alert.GetNumber())
	}
	location := alert.GetHTMLURL()
	if first := alert.GetFirstLocationDetected(); first.GetPath() != "" {
		location = fmt.Sprintf("%s:%d", first.GetPath(), first.GetStartline())
	}
	tags := []string{"class:secret", "type:" + kind}
	if validity := alert.GetValidity(); validity != "" {
		tags = append(tags, "validity:"+validity)
	}
	if alert.GetPushProtectionBypassed() {
		tags = append(tags, "push-protection-bypassed")
	}
	if alert.GetPubliclyLeaked() {
		tags = append(tags, "publicly-leaked")
	}
	return repository.Record{
		Engine: EngineName, Target: target, CheckID: "secret-scanning/" + kind,
		Title: texts(alert.GetSecretTypeDisplayName(), kind)[0],
		// GitHub rates no secret.
		Severity: api.SeverityHigh, Class: "secret", MatchedAt: location, Tags: tags,
		Time:        created(alert.CreatedAt),
		Remediation: "Revoke the credential where it was issued, then resolve the alert on GitHub.",
		References:  texts(alert.GetHTMLURL(), alert.GetLocationsURL()),
	}, nil
}

func created(at *github.Timestamp) int64 {
	if at == nil {
		return 0
	}
	return at.UnixMilli()
}

// texts are the values that are not empty, in order.
func texts(values ...string) []string {
	return slices.DeleteFunc(values, func(value string) bool { return strings.TrimSpace(value) == "" })
}

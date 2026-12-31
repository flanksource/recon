package githubalerts

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/flanksource/recon/internal/api"
	"github.com/flanksource/recon/internal/engines"
	"github.com/flanksource/recon/internal/engines/scan/repository"
	"github.com/flanksource/recon/internal/ocsf"
)

func TestGitHub(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "github")
}

const (
	// leaked stands in for a secret GitHub returned: nothing recon keeps may hold it.
	leaked   = "sentinel-value-that-must-not-be-kept"
	apiToken = "placeholder-token"
	acmeRepo = "/repos/acme/widgets"
)

type recorder struct {
	findings  []api.Finding
	resources []api.Resource
	stats     api.ScanStats
	logs      []string
}

func (r *recorder) Finding(f api.Finding) error   { r.findings = append(r.findings, f); return nil }
func (r *recorder) Resource(s api.Resource) error { r.resources = append(r.resources, s); return nil }
func (r *recorder) Stats(s api.ScanStats)         { r.stats = s }
func (r *recorder) Log(text string)               { r.logs = append(r.logs, text) }

// states are the alerts each state filter selects.
var states = map[string][]string{
	"open": {"open"}, "resolved": {"resolved"}, "closed": {"fixed", "dismissed"},
	"fixed,dismissed,auto_dismissed": {"fixed", "dismissed", "auto_dismissed"},
}

// fake answers as api.github.com does: 30 alerts unless per_page says otherwise, 100 at most, and
// the next page only through the Link header.
type fake struct {
	alerts map[string][]map[string]any
	// link is the parameter GitHub names the next page by.
	link string
	// answer overrides one endpoint, and reports whether it did.
	answer   func(w http.ResponseWriter, r *http.Request) bool
	requests []*url.URL
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer GinkgoRecover()
	Expect(r.Header.Get("Authorization")).To(Equal("Bearer " + apiToken))
	f.requests = append(f.requests, r.URL)
	if f.answer != nil && f.answer(w, r) {
		return
	}
	if r.URL.Path == acmeRepo {
		_, _ = fmt.Fprint(w, `{"default_branch": "main"}`)
		return
	}
	query := r.URL.Query()
	var all []map[string]any
	for _, alert := range f.alerts[strings.TrimPrefix(r.URL.Path, acmeRepo+"/")] {
		if slices.Contains(states[query.Get("state")], alert["state"].(string)) {
			all = append(all, alert)
		}
	}
	size := 30
	if perPage, err := strconv.Atoi(query.Get("per_page")); err == nil {
		size = min(perPage, 100)
	}
	start, _ := strconv.Atoi(query.Get(f.link))
	if f.link == "page" && start > 0 {
		start = (start - 1) * size
	}
	end := min(start+size, len(all))
	if end < len(all) {
		next := end
		if f.link == "page" {
			next = end/size + 1
		}
		w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com%s?%s=%d>; rel="next"`, r.URL.Path, f.link, next))
	}
	Expect(json.NewEncoder(w).Encode(append([]map[string]any{}, all[start:end]...))).To(Succeed())
}

func refuse(endpoint string, status int, message string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, endpoint) {
			return false
		}
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"message": %q}`, message)
		return true
	}
}

type outcome struct {
	recorder
	out string
	err error
}

func scanWith(ctx SpecContext, server *fake, config, context map[string]any) outcome {
	GinkgoHelper()
	for _, name := range repository.GitHubTokenVariables {
		GinkgoT().Setenv(name, "")
	}
	GinkgoT().Setenv("GITHUB_TOKEN", apiToken)
	listener := httptest.NewServer(server)
	DeferCleanup(listener.Close)
	engine, err := newEngine()
	Expect(err).ToNot(HaveOccurred())
	engine.baseURL = listener.URL + "/"

	arguments := map[string]any{repository.Subject: "https://github.com/acme/widgets.git"}
	for key, value := range context {
		arguments[key] = value
	}
	result := outcome{out: filepath.Join(GinkgoT().TempDir(), "findings.jsonl")}
	result.err = engine.Run(ctx, engines.Run{
		Out: result.out, Config: config,
		ProviderContexts: []engines.ProviderContext{{
			ID: "widgets", Provider: repository.Provider, CredentialMode: api.CredentialAmbient, Arguments: arguments,
		}},
	}, &result.recorder)
	return result
}

func dependabotAlert(number int, manifest string) map[string]any {
	return map[string]any{
		"number": number, "state": "open", "created_at": "2026-01-02T03:04:05Z",
		"html_url":   fmt.Sprintf("https://github.com/acme/widgets/security/dependabot/%d", number),
		"dependency": map[string]any{"package": map[string]any{"ecosystem": "npm", "name": "lodash"}, "manifest_path": manifest, "scope": "runtime"},
		"security_advisory": map[string]any{
			"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2026-0001", "severity": "high",
			"summary": "Prototype pollution", "description": "Details.",
			"identifiers": []any{map[string]any{"type": "GHSA", "value": "GHSA-aaaa-bbbb-cccc"},
				map[string]any{"type": "CVE", "value": "CVE-2026-0001"}, map[string]any{"type": "OTHER", "value": "SNYK-1"}},
			"references": []any{map[string]any{"url": "https://example.com/advisory"}},
		},
		"security_vulnerability": map[string]any{
			"vulnerable_version_range": "< 4.17.21", "first_patched_version": map[string]any{"identifier": "4.17.21"},
		},
	}
}

func codeAlert(number int, tool string) map[string]any {
	return map[string]any{
		"number": number, "state": "open", "created_at": "2026-01-02T03:04:05Z",
		"html_url": fmt.Sprintf("https://github.com/acme/widgets/security/code-scanning/%d", number),
		"rule":     map[string]any{"id": "js/xss", "severity": "error", "security_severity_level": "medium", "description": "Cross-site scripting"},
		"tool":     map[string]any{"name": tool, "version": "2.0"},
		"most_recent_instance": map[string]any{"message": map[string]any{"text": "User input reaches the page."},
			"location": map[string]any{"path": "src/app.js", "start_line": 12}},
	}
}

func secretAlertBody(number int) map[string]any {
	return map[string]any{
		"number": number, "state": "open", "created_at": "2026-01-02T03:04:05Z",
		"html_url":      fmt.Sprintf("https://github.com/acme/widgets/security/secret-scanning/%d", number),
		"locations_url": fmt.Sprintf("https://api.github.com/repos/acme/widgets/secret-scanning/alerts/%d/locations", number),
		"secret_type":   "acme_api_key", "secret_type_display_name": "Acme API Key", "secret": leaked,
		"validity": "active", "push_protection_bypassed": true,
	}
}

func numbered(count int, build func(int) map[string]any) []map[string]any {
	alerts := make([]map[string]any, count)
	for i := range alerts {
		alerts[i] = build(i + 1)
	}
	return alerts
}

const (
	dependabotPath = "dependabot/alerts"
	codePath       = "code-scanning/alerts"
	secretPath     = "secret-scanning/alerts"
)

var _ = Describe("reading a repository's alerts", func() {
	for _, link := range []string{"after", "page"} {
		It("reads every page of each type when GitHub links pages by "+link, func(ctx SpecContext) {
			server := &fake{link: link, alerts: map[string][]map[string]any{
				dependabotPath: numbered(250, func(n int) map[string]any { return dependabotAlert(n, fmt.Sprintf("%d/package.json", n)) }),
				codePath:       numbered(250, func(n int) map[string]any { return codeAlert(n, "CodeQL") }),
				secretPath:     numbered(250, secretAlertBody),
			}}
			result := scanWith(ctx, server, nil, nil)

			Expect(result.err).ToNot(HaveOccurred())
			Expect(result.findings).To(HaveLen(750))
			Expect(result.stats).To(Equal(api.ScanStats{Hosts: 1, Matched: 750, Total: 750, Percent: 100}))
			Expect(result.resources).To(Equal([]api.Resource{repository.Resource("widgets", "https://github.com/acme/widgets.git")}))
			Expect(server.requests).To(HaveLen(13))
			for _, request := range server.requests[1:] {
				Expect(request.Query()).To(And(HaveKeyWithValue("per_page", []string{"100"}), HaveKey("state")))
				Expect(request.Query().Get("hide_secret") == "true").To(Equal(strings.HasSuffix(request.Path, secretPath)))
			}
		})
	}

	It("records a Dependabot alert as the vulnerability other scanners report, once per manifest", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{alerts: map[string][]map[string]any{
			dependabotPath: {dependabotAlert(1, "package.json"), dependabotAlert(2, "ui/package-lock.json")},
		}}, map[string]any{"alerts": []any{"dependabot"}}, nil)

		Expect(result.err).ToNot(HaveOccurred())
		Expect(result.findings).To(HaveLen(2))
		references := []string{"https://github.com/acme/widgets/security/dependabot/1", "https://example.com/advisory"}
		Expect(result.findings[0]).To(Equal(repository.Record{
			Engine: EngineName, Target: repository.Target{ID: "widgets", URL: "https://github.com/acme/widgets.git"},
			CheckID: "CVE-2026-0001", Title: "Prototype pollution", Desc: "Details.",
			Severity: api.SeverityHigh, Class: "vulnerability", MatchedAt: "package.json: lodash < 4.17.21",
			Tags: []string{"alias:GHSA-aaaa-bbbb-cccc", "alias:SNYK-1", "class:lang-pkgs",
				"package:lodash", "scope:runtime", "type:npm"},
			Time: 1767323045000, Remediation: "Upgrade lodash: fixed in 4.17.21", References: references,
			Vulnerable: []ocsf.Vulnerability{{
				Title: "Prototype pollution", Desc: "Details.", Severity: "high", References: references,
				FixAvailable: true, IsFixAvailable: true,
				CVE: &ocsf.CVE{UID: "CVE-2026-0001", Title: "Prototype pollution"},
				AffectedPackages: []ocsf.AffectedPackage{{
					Name: "lodash", Version: "< 4.17.21", FixedInVersion: "4.17.21", PackageManager: "npm", Path: "package.json",
				}},
			}},
		}.Finding()))
		Expect(result.findings[1].CheckID).To(Equal("CVE-2026-0001"))
		Expect(result.findings[1].MatchedAt).To(Equal("ui/package-lock.json: lodash < 4.17.21"))
		for _, finding := range result.findings {
			ocsf.Captions(&finding.DetectionFinding)
			Expect(ocsf.Validate(finding.DetectionFinding)).To(Succeed())
		}
	})

	It("files an advisory with no CVE under its GHSA", func(ctx SpecContext) {
		alert := dependabotAlert(1, "go.mod")
		alert["security_advisory"] = map[string]any{"ghsa_id": "GHSA-aaaa-bbbb-cccc", "severity": "low"}
		alert["security_vulnerability"] = map[string]any{}
		result := scanWith(ctx, &fake{alerts: map[string][]map[string]any{dependabotPath: {alert}}}, nil, nil)

		Expect(result.err).ToNot(HaveOccurred())
		Expect(result.findings[0].CheckID).To(Equal("GHSA-aaaa-bbbb-cccc"))
		Expect(result.findings[0].Tags).ToNot(ContainElement(HavePrefix("alias:")))
		Expect(result.findings[0].Remediation.Desc).To(Equal("No fixed version published for lodash"))
	})

	It("records a code scanning alert, and leaves Scorecard's to the scorecard engine", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{alerts: map[string][]map[string]any{
			codePath: {codeAlert(1, "CodeQL"), codeAlert(2, "Scorecard")},
		}}, nil, nil)

		Expect(result.err).ToNot(HaveOccurred())
		Expect(result.findings).To(Equal([]api.Finding{repository.Record{
			Engine: EngineName, Target: repository.Target{ID: "widgets", URL: "https://github.com/acme/widgets.git"},
			CheckID: "CodeQL/js/xss", Title: "Cross-site scripting", Desc: "User input reaches the page.",
			Severity: api.SeverityMedium, Class: "code", MatchedAt: "src/app.js:12",
			Tags: []string{"class:code", "tool:CodeQL"}, Time: 1767323045000,
			References: []string{"https://github.com/acme/widgets/security/code-scanning/1"},
		}.Finding()}))
		Expect(result.logs).To(ContainElement(ContainSubstring("skipped 1 open OpenSSF Scorecard")))
	})

	It("never keeps the secret itself", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{alerts: map[string][]map[string]any{secretPath: {secretAlertBody(1)}}}, nil, nil)

		Expect(result.err).ToNot(HaveOccurred())
		Expect(result.findings).To(HaveLen(1))
		finding := result.findings[0]
		Expect(finding.CheckID).To(Equal("secret-scanning/acme_api_key"))
		Expect(finding.FindingInfo.Title).To(Equal("Acme API Key"))
		Expect(finding.SeverityLevel()).To(Equal(api.SeverityHigh))
		Expect(finding.Tags).To(Equal([]string{"class:secret", "push-protection-bypassed", "type:acme_api_key", "validity:active"}))
		Expect(finding.Remediation.References).To(ContainElement(HaveSuffix("/secret-scanning/alerts/1/locations")))

		body, err := os.ReadFile(result.out)
		Expect(err).ToNot(HaveOccurred())
		Expect(string(body) + fmt.Sprintf("%+v", result.recorder)).ToNot(ContainSubstring(leaked))
	})

	It("keeps the secret out of a failure to read the alert", func(ctx SpecContext) {
		alert := secretAlertBody(1)
		alert["number"] = leaked
		result := scanWith(ctx, &fake{alerts: map[string][]map[string]any{secretPath: {alert}}}, nil, nil)

		Expect(result.err).To(HaveOccurred())
		Expect(result.err.Error() + strings.Join(result.logs, "")).ToNot(ContainSubstring(leaked))
	})
})

var _ = Describe("an alert type GitHub does not answer for", func() {
	It("counts a disabled feature as not run", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{
			alerts: map[string][]map[string]any{dependabotPath: {dependabotAlert(1, "go.mod")}},
			answer: refuse(secretPath, http.StatusNotFound, "Secret scanning is disabled on this repository."),
		}, nil, nil)

		Expect(result.err).ToNot(HaveOccurred())
		Expect(result.stats).To(Equal(api.ScanStats{Hosts: 1, Matched: 1, Errors: 1, Total: 2, Percent: 100}))
		Expect(result.logs).To(ContainElement(ContainSubstring("secret-scanning alerts did not run on widgets: Secret scanning is disabled")))
	})

	// Partial is what keeps an advisory this run could not look for from reading as fixed.
	It("completes without Dependabot, and says the repository was only partly read", func(ctx SpecContext) {
		alerts := map[string][]map[string]any{secretPath: {secretAlertBody(1)}}
		disabled := scanWith(ctx, &fake{
			alerts: alerts, answer: refuse(dependabotPath, http.StatusForbidden, "Dependabot alerts are disabled for this repository."),
		}, nil, nil)
		Expect(disabled.err).ToNot(HaveOccurred())
		Expect(disabled.stats).To(Equal(api.ScanStats{Hosts: 1, Matched: 1, Errors: 1, Total: 2, Percent: 100}))

		unselected := scanWith(ctx, &fake{alerts: alerts}, map[string]any{"alerts": []any{"secret-scanning"}}, nil)
		Expect(unselected.err).ToNot(HaveOccurred())
		Expect(unselected.stats.Errors).To(BeZero())
		for _, result := range []outcome{disabled, unselected} {
			Expect(result.findings).To(HaveLen(1))
			Expect(result.resources).To(HaveLen(1))
			Expect(result.resources[0].Partial).To(BeTrue())
		}
	})

	It("does not report a repository clean when nothing ran", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{answer: refuse(codePath, http.StatusNotFound, "no analysis found")},
			map[string]any{"alerts": []any{"code-scanning"}}, nil)

		Expect(result.err).To(MatchError(ContainSubstring("no alert type ran on widgets")))
		Expect(result.resources).To(BeEmpty())
	})

	It("names the permission a refused token needs", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{answer: refuse(codePath, http.StatusForbidden, "Resource not accessible by personal access token")}, nil, nil)

		Expect(result.err).To(MatchError(And(ContainSubstring("widgets"), ContainSubstring(`"Code scanning alerts" read`),
			ContainSubstring("security_events"), Not(ContainSubstring(apiToken)))))
		Expect(result.findings).To(BeEmpty())
		Expect(result.resources).To(BeEmpty())
	})

	It("fails when a later page is refused, even as a disabled feature", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{
			link:   "after",
			alerts: map[string][]map[string]any{secretPath: numbered(250, secretAlertBody)},
			answer: func(w http.ResponseWriter, r *http.Request) bool {
				return r.URL.Query().Get("after") != "" && refuse(secretPath, http.StatusNotFound, "Secret scanning is disabled")(w, r)
			},
		}, nil, nil)

		Expect(result.err).To(MatchError(ContainSubstring("after 100 alerts")))
		Expect(result.findings).To(BeEmpty())
	})

	limited := func(times int, retryAfter string) func(http.ResponseWriter, *http.Request) bool {
		return func(w http.ResponseWriter, r *http.Request) bool {
			if times == 0 || !strings.HasSuffix(r.URL.Path, codePath) {
				return false
			}
			times--
			w.Header().Set("Retry-After", retryAfter)
			return refuse(codePath, http.StatusTooManyRequests, "secondary rate limit")(w, r)
		}
	}

	It("waits out a short rate limit", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{
			alerts: map[string][]map[string]any{codePath: {codeAlert(1, "CodeQL")}}, answer: limited(1, "1"),
		}, nil, nil)
		Expect(result.err).ToNot(HaveOccurred())
		Expect(result.findings).To(HaveLen(1))
	})

	It("fails on a long one rather than holding the queue", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{answer: limited(1, "3600")}, nil, nil)
		Expect(result.err).To(MatchError(And(ContainSubstring("rate limit"), ContainSubstring("1h0m0s"))))
		Expect(result.findings).To(BeEmpty())
	})
})

// closed is an alert GitHub no longer lists as open.
func closed(alert map[string]any, state, resolution string) map[string]any {
	alert["state"], alert["resolution"] = state, resolution
	alert["updated_at"] = time.Now().Add(-24 * time.Hour).Format(time.RFC3339)
	return alert
}

func advisory(alert map[string]any, cve string) map[string]any {
	alert["security_advisory"] = map[string]any{"cve_id": cve, "severity": "high"}
	return alert
}

func rule(alert map[string]any, id string) map[string]any {
	alert["rule"] = map[string]any{"id": id}
	return alert
}

func secretType(alert map[string]any, kind string) map[string]any {
	alert["secret_type"] = kind
	return alert
}

var _ = Describe("alerts GitHub has closed", func() {
	It("passes what was fixed and suppresses what was dismissed, unless one is still open", func(ctx SpecContext) {
		server := &fake{alerts: map[string][]map[string]any{
			dependabotPath: {
				advisory(dependabotAlert(1, "a/go.mod"), "CVE-2026-0001"),
				advisory(closed(dependabotAlert(2, "b/go.mod"), "fixed", ""), "CVE-2026-0001"),
				advisory(closed(dependabotAlert(3, "a/go.mod"), "fixed", ""), "CVE-2026-0002"),
				advisory(closed(dependabotAlert(4, "a/go.mod"), "auto_dismissed", ""), "CVE-2026-0003"),
				advisory(closed(dependabotAlert(5, "b/go.mod"), "fixed", ""), "CVE-2026-0003"),
				advisory(closed(dependabotAlert(6, "b/go.mod"), "dismissed", ""), "CVE-2026-0001"),
			},
			codePath: {
				rule(closed(codeAlert(1, "CodeQL"), "fixed", ""), "js/fixed"),
				rule(closed(codeAlert(2, "CodeQL"), "dismissed", ""), "js/dismissed"),
				closed(codeAlert(3, "Scorecard"), "fixed", ""),
			},
			secretPath: {
				secretType(closed(secretAlertBody(1), "resolved", "revoked"), "revoked"),
				secretType(closed(secretAlertBody(2), "resolved", "wont_fix"), "wont_fix"),
				secretType(closed(secretAlertBody(3), "resolved", "used_in_tests"), "used_in_tests"),
				secretType(closed(secretAlertBody(4), "resolved", "false_positive"), "false_positive"),
			},
		}}
		result := scanWith(ctx, server, nil, nil)

		Expect(result.err).ToNot(HaveOccurred())
		Expect(result.findings).To(HaveLen(1))
		expected := repository.Resource("widgets", "https://github.com/acme/widgets.git")
		expected.Passed = api.StringList{"CVE-2026-0002", "CodeQL/js/fixed", "secret-scanning/revoked"}
		expected.Suppressed = api.StringList{"CodeQL/js/dismissed",
			"secret-scanning/false_positive", "secret-scanning/used_in_tests", "secret-scanning/wont_fix"}
		Expect(result.resources).To(Equal([]api.Resource{expected}))
		Expect(result.stats).To(Equal(api.ScanStats{Hosts: 1, Matched: 1, Total: 1, Percent: 100}))
		Expect(fmt.Sprintf("%+v", result.recorder)).ToNot(ContainSubstring(leaked))
		for _, request := range server.requests {
			if strings.HasSuffix(request.Path, secretPath) {
				Expect(request.Query().Get("hide_secret")).To(Equal("true"))
			}
		}
	})

	It("stops at the ones closed before the window", func(ctx SpecContext) {
		server := &fake{link: "after", alerts: map[string][]map[string]any{codePath: numbered(250, func(n int) map[string]any {
			alert := rule(closed(codeAlert(n, "CodeQL"), "fixed", ""), fmt.Sprintf("js/%03d", n))
			if n > 1 {
				alert["updated_at"] = time.Now().Add(-closedWindow - time.Hour).Format(time.RFC3339)
			}
			return alert
		})}}
		result := scanWith(ctx, server, map[string]any{"alerts": []any{"code-scanning"}}, nil)

		Expect(result.err).ToNot(HaveOccurred())
		Expect(result.resources[0].Passed).To(Equal(api.StringList{"CodeQL/js/001"}))
		Expect(server.requests).To(HaveLen(3))
		last := server.requests[2].Query()
		Expect([]string{last.Get("sort"), last.Get("direction")}).To(Equal([]string{"updated", "desc"}))
	})

	It("fails when they cannot be listed, whatever GitHub says", func(ctx SpecContext) {
		result := scanWith(ctx, &fake{answer: func(w http.ResponseWriter, r *http.Request) bool {
			return r.URL.Query().Get("state") == "resolved" && refuse(secretPath, http.StatusNotFound, "Not Found")(w, r)
		}}, nil, nil)
		Expect(result.err).To(MatchError(ContainSubstring("not the closed ones")))
		Expect(result.resources).To(BeEmpty())
	})
})

var _ = Describe("what a target may name", func() {
	DescribeTable("a repository", func(cloneURL, expected string) {
		slug, err := parseSlug(cloneURL)
		if expected == "" {
			Expect(err).To(HaveOccurred())
			Expect(err.Error()).ToNot(ContainSubstring(leaked))
			return
		}
		Expect(err).ToNot(HaveOccurred())
		Expect(slug.String()).To(Equal(expected))
	},
		Entry("https", "https://github.com/acme/widgets", "acme/widgets"),
		Entry("https clone URL", "https://github.com/acme/widgets.git/", "acme/widgets"),
		Entry("ssh", "ssh://git@github.com/acme/widgets.git", "acme/widgets"),
		Entry("scp form", "git@github.com:acme/widgets.git", "acme/widgets"),
		Entry("another forge", "https://gitlab.com/acme/widgets", ""),
		Entry("a host that only ends the same", "https://notgithub.com/acme/widgets", ""),
		Entry("plain http", "http://github.com/acme/widgets", ""),
		Entry("a page of a repository", "https://github.com/acme/widgets/issues", ""),
		Entry("an organization", "https://github.com/acme", ""),
		Entry("a parent directory", "https://github.com/acme/..", ""),
		Entry("credentials", "https://acme:"+leaked+"@github.com/acme/widgets", ""),
		Entry("unparseable credentials", "https://acme:"+leaked+"%zz@github.com/acme/widgets", ""),
	)

	It("refuses a tag, a commit and a branch alerts do not describe", func(ctx SpecContext) {
		for _, kind := range []string{"tag", "commit"} {
			server := &fake{}
			result := scanWith(ctx, server, nil, map[string]any{kind: "v1"})
			Expect(result.err).To(MatchError(ContainSubstring("names a " + kind)))
			Expect(server.requests).To(BeEmpty())
		}
		Expect(scanWith(ctx, &fake{}, nil, map[string]any{"branch": "main"}).err).ToNot(HaveOccurred())
		Expect(scanWith(ctx, &fake{}, nil, map[string]any{"branch": "next"}).err).To(MatchError(ContainSubstring(`default branch "main"`)))
	})

	It("needs a token before it asks anything", func() {
		env := func(values map[string]string) func(string) string {
			return func(name string) string { return values[name] }
		}
		Expect(token(env(map[string]string{"GH_TOKEN": "b", "GITHUB_AUTH_TOKEN": "a,c"}))).To(Equal("a"))
		_, err := token(env(nil))
		Expect(err).To(MatchError(ContainSubstring("GITHUB_AUTH_TOKEN")))
		_, err = token(env(map[string]string{"GITHUB_APP_KEY_PATH": "/key.pem"}))
		Expect(err).To(MatchError(ContainSubstring("installation token")))
	})

	It("accepts its own default profile and only the alert types it knows", func() {
		engine, err := newEngine()
		Expect(err).ToNot(HaveOccurred())
		Expect(engine.Spec().ValidateConfig(engine.Spec().Defaults.Config)).To(Succeed())
		Expect(engine.Spec().ValidateConfig(map[string]any{"provider": repository.Provider, "alerts": []any{"other"}})).ToNot(Succeed())
	})
})

var _ = DescribeTable("rating a code scanning rule", func(security, level string, expected api.Severity) {
	Expect(codeSeverity(security, level)).To(Equal(expected))
},
	Entry(nil, "critical", "note", api.SeverityCritical),
	Entry(nil, "", "error", api.SeverityHigh),
	Entry(nil, "", "warning", api.SeverityMedium),
	Entry(nil, "", "note", api.SeverityLow),
	Entry(nil, "", "none", api.SeverityInfo),
	Entry(nil, "", "", api.SeverityUnknown),
)

# Nuclei security scanning

Outside-in vulnerability scanning of the Flanksource internet-facing surface with
[Nuclei](https://github.com/projectdiscovery/nuclei). This complements the inside-out
hardening already in the repo (VPC flow logs, Data Access audit logs, client-IP
capture in `clickhouse/schema/`) by continuously checking what an unauthenticated
attacker actually sees.

Scans can run **on demand or on recurring schedules** with `reconctl serve` — there
is no CI wiring and nothing is deployed into the clusters. `Taskfile.yaml` also
provides on-demand scans; the repo-root `Makefile` exposes thin `make nuclei-*` wrappers.

## Layout

```
nuclei/
  inventory/
    inventory.json          versioned manifest and discovery zones
    inventory.schema.json   Draft 2020-12 manifest schema
    target.schema.json      Draft 2020-12 target schema
    targets/<fqdn>.json     one canonical document per target
  config/                   Taskfile (`task scan:*`) configurations; reconctl reads profiles from the database
    safe.yaml               non-intrusive nuclei configuration (prod-safe)
    full.yaml               DAST/fuzzing nuclei configuration (gated)
    discovery.naabu.yaml    bounded port-discovery configuration
    discovery.httpx.yaml    HTTP metadata and login discovery configuration
    discovery-paths.txt     safe paths the Taskfile's httpx run checks on live HTTP origins
    nuclei-ignore           extra tag/id excludes
  templates/
    baseline/               our own TLS + header + cookie + redirect standard
    cloud/                  GCP/AWS metadata SSRF, public buckets, exposed k8s/kubelet
    apps/                   mission-control, kratos, tenant-controller, otel, caddy, argocd, flux, httpbin
    workflows/              flanksource-baseline.yaml
  hack/                     discovery and report helpers
  app/                      Vite + clicky-ui inventory admin UI
  .agents/skills/           reconctl inventory maintenance skill
  results/                  retained scan artifacts (gitignored)
    <engine>/<date>/<run>/  targets.txt, findings.jsonl, config.json,
                            scan.json, output.log, mutes.json
  .gen/                     rendered target lists (gitignored)
```

Every run keeps its own directory under `results/`, partitioned by engine and by
the day it started. The directory holds the endpoint list the selector resolved
to, the engine's own output in the engine's own format, the effective
configuration (the profile with the run's overrides already applied), the run's
terminal record, and the engine log. Each run records the path, and the Scans
tab links to every file in it.

## Quick start

```bash
make nuclei-tools                 # preflight: which tools are present/missing
task -d nuclei tools:install      # go install subfinder/httpx/dnsx/naabu (optional)
task -d nuclei inventory:validate # validate the canonical JSON inventory
make nuclei-validate              # validate all custom templates
make nuclei-scan                  # SAFE scan of non-prod + public (default group)
make nuclei-report                # markdown summary of the latest result
```

Or drive the Taskfile directly from this directory:

```bash
task                              # list all tasks
task scan:safe GROUP=non-prod
task scan:tls GROUP=public
task scan:takeover                # dangling-CNAME check across all + deactivated hosts
task targets:discover             # refresh discovery + drift report
task app:dev                      # admin UI: tag/bulk-edit targets, see observed state
```

## Deploy

The `Dockerfile` builds reconctl with every engine, the nuclei templates and the facet CLI. Its entrypoint is `reconctl` and its default command is `serve`. The [Helm chart](charts/recon/README.md) runs it with persistent storage, and it either deploys a facet server for report export or points at one you already run.

## Admin app

`task app:dev` (or `make nuclei-app`) opens a local Vite + clicky-ui UI at
`localhost:5280` with these tabs:

- **Inventory** — filter and bulk-edit targets by kind and class, or open `/inventory/:host` for a
  preview-first detail page. Edit mode is driven by `target.schema.json`; host identity
  and machine-owned observation fields remain read-only. **Discover targets** runs
  NS/MX resolution, subfinder, Naabu, and httpx. Newly observed identities are added as
  `unclassified` with the `safe` profile so they are visible immediately without losing
  any curated fields on targets that already exist.
- **Scans** — browse every run (severity breakdown per run) and drill into its
  findings, grouped by result type with the affected domains on each group header
  (regroup by severity/domain/none); expand a finding for remediation, references,
  reproduce-curl and the raw request. The **Execution** tab adds what the run put on
  the wire — requests, responses, bytes, and breakdowns by status code, protocol,
  error kind and detected WAF — alongside the retained artifact directory, with a
  link to every file in it.
- **Profiles** — edit the tracked Nuclei, Naabu, and httpx discovery profiles
  through a clicky-ui JSON Schema form backed by the upstream CLI options. Saves are
  type-checked and written directly to `config/*.yaml`.
- **Mutes** — the findings that have been accepted, and what each rule covers. The
  form refuses a rule that would match everything, and **What would this hide?**
  reports what a rule would have removed from runs that already finished — which is
  the only way to see its reach, because a muted finding is never recorded. See
  [Muting findings](#muting-findings).

See [app/README.md](app/README.md).

## Tags & observed state

Every target carries free-form `tags` used for filtering and bulk selection. Its single
JSON document contains both curated definition fields and machine-owned `observed`,
`network`, `http`, `tech`, `tls`, and `scan` sections. Discovery updates successful
observations and creates conservative `unclassified` records for new targets; clean
scans update `last_scan` and `last_findings` in the same document.

## Resources

A **resource** is one thing a scan examined — a bucket, a firewall rule, a container image,
an endpoint — recorded whatever the verdict. That last part is the point: a Prowler report
naming 190 check results describes 94 distinct resources, and only the ~40 that failed used
to leave any trace. "Is this bucket clean?" had no answer, because a clean resource and one
nobody had ever looked at were the same absence.

Resources live on their own **Resources** tab and under `reconctl resource`:

```bash
reconctl resource list --provider gcp
reconctl resource list --account flanksource-prod --service storage
reconctl resource list --type '!*/Bucket'          # everything except buckets
reconctl resource list --status unchecked          # nothing has reported a verdict
reconctl resource get gcp/flanksource-prod/tailscale-router
reconctl finding list --resource <id>              # the evidence behind one resource
```

A resource is identified by `(provider, account, uid)`. The account is in the key because a
uid is not unique without it — `default` is a VPC in every project — and the type is *not*,
because Prowler types the account's own pseudo-resources with whichever service each check
belongs to, which would split one project into four rows.

Resources are never deleted. When a run that covered the same account, checks and resource
types no longer sees one, it is marked `absent` and the UI says **last seen**: whether it
was decommissioned or whether an API call failed is a judgement recon cannot make.

### Open and resolved

Because passing checks are recorded, recon can say which findings a later run **fixed**.
Two runs of the same profile 1h44m apart reported 65 failures and then 49 — sixteen problems
genuinely resolved — and nothing in the findings themselves distinguished them.

`finding_states` holds one row per (resource, engine, check) with its current status:

| Status | Meaning |
|---|---|
| `open` | the check failed the last time it ran |
| `resolved` | `passed` (it ran again and passed), `resource-absent`, or `not-reported` |
| `muted` | a rule accepts it, naming the rule — so an accepted problem is visibly accepted rather than looking clean |
| `manual` | the verdict is a human's to make |

Only `passed` is a fact; the other two are inferences from a covering run's silence, and a
run may only draw them when it **finished** and its engine **reports passes**. Prowler and
InSpec do. nuclei and trivy do not — a template that matched nothing did not pass — so their
findings stay open with an ageing `last seen` rather than quietly resolving. A cancelled or
failed run resolves nothing from silence, but the passes it did record still count: cutting
a run short truncates what it said, it does not falsify it.

The **Findings** tab's **Export all open findings** menu downloads a PDF, HTML, or
JSON snapshot across the entire inventory, independent of table filters and pagination.
It includes open and manual-review states, excludes resolved and muted states, and
counts each resource/engine/check pair once rather than repeating historical detections.
The report includes severity totals, affected resources, first/last-seen timestamps,
remediation, and retained evidence; it does not claim scan coverage or a pass rate.
The endpoints are `GET /api/findings/report`, `/api/findings/report.pdf`, and
`/api/findings/report.html`. PDF and HTML use the same Facet installation as single-scan
exports (`@flanksource/facet-cli`, plus Chromium or a configured Facet server).

### Mission Control identity

Each resource carries the identity Mission Control's catalog would hold the same thing
under — `configType` (`GCP::Bucket`) and `externalIds` — generated from config-db's own
conventions by `hack/gen-configdb-identity` with a `--check` drift mode. Recon only ever
*resolves* against these; it never creates or pushes config items. Where a provider has no
mapping the fields are empty and resolution falls back to the existing ladder.

## Compliance benchmarks

Alongside the outside-in scanning, recon runs **CIS benchmarks against cloud
accounts** with [CINC Auditor](https://cinc.sh/start/auditor/) — the
license-free build of Chef InSpec. Where nuclei asks what an unauthenticated
attacker can see, this asks whether the account behind it is configured
correctly, by reading the provider's own APIs with credentials.

```bash
reconctl engine install inspec           # installs system-wide; prompts for sudo
reconctl target create kind=provider-context id=gcp-prod provider=gcp credentialMode=ambient \
    class=prod 'arguments={"project-ids":["my-project"]}'
reconctl scan --engine inspec --id gcp-prod
```

A cloud account is an inventory target like any other — classified, tagged and
filterable — but with `kind: provider-context` rather than `host`. InSpec audits
each GCP project in the `project-ids` argument of a `gcp` provider context. A
provider context has no address and no ports, so discovery, liveness probes and
endpoint-driven scans skip it; `reconctl target list --kind provider-context`
lists them.

Findings land in the same table as everything else. Only failed and errored
controls become findings: a benchmark produces a few hundred results of which
most pass, and recording those would bury the ones worth acting on. The complete
report is retained per account as `inspec-<project>.json` in the run's artifact
directory, passes included.

The `gcp-cis` profile pins the
[GCP CIS 4.0 benchmark](https://github.com/GoogleCloudPlatform/inspec-gcp-cis-benchmark)
to a commit — its releases are years behind its default branch, so a tag would
pin a benchmark four major versions out of date. Authentication is Application
Default Credentials (`gcloud auth application-default login`); recon passes the
project id and never handles the credentials itself.

`cinc-auditor` installs system-wide to `/opt/cinc-auditor` and needs sudo. That
is inherent to the package rather than a choice: an omnibus build links that
prefix into its interpreter's dylib paths and its `$LOAD_PATH`, so a copy
unpacked into `.bin/` cannot run.

### Prowler source and CLI

Prowler's argument schemas are generated from one pinned upstream commit and committed. The check catalogue comes from the same commit but isn't committed: images and tagged releases generate it, after checking it against the digest in the committed schema manifest. Other builds run Prowler scans without it, but can't list or preview checks, and `reconctl doctor` says so. To add it to a local build:

```bash
task gen:prowler:catalog
task build
```

The generated JSON is in Git LFS, so a checkout needs `git lfs install` once, or `git lfs pull` if it already has pointers.

The matching CLI is Prowler 5.55.0 built from the same upstream commit. Install it as a PATH-managed application with a Python 3.10–3.13 interpreter:

```bash
pipx install "git+https://github.com/prowler-cloud/prowler.git@1fe7b9bfb5836b03cb3ad7a2b9f8b00f425a5c9b"
prowler --version
```

If Prowler is already installed, replace it with the pinned build:

```bash
pipx install --force "git+https://github.com/prowler-cloud/prowler.git@1fe7b9bfb5836b03cb3ad7a2b9f8b00f425a5c9b"
```

When updating Prowler, move `PinnedCommit` and `ProwlerVersion` in the `catalog` and `schema` packages and the install commands to the same reviewed commit, then run `task gen:prowler`.

## Target classes

| Class         | Meaning                                                    | In default scan |
|---------------|------------------------------------------------------------|:---------------:|
| `public`      | Marketing/docs; some proxy to third parties (Webflow)      | yes             |
| `prod`        | Production app + control-plane endpoints                   | no (opt-in)     |
| `non-prod`    | Beta/demo/sandbox                                          | yes             |
| `internal`    | Private GKE endpoints — reachable only over Tailscale      | no              |
| `unclassified`| Newly discovered identity awaiting review                  | safe only       |
| `deactivated` | Retired but kept for subdomain-takeover coverage           | takeover only   |

`inventory/targets/*.json` is the single source of truth. `task targets:render` validates
every document and expands the inventory into
`.gen/<class>.txt` (and `.gen/<class>.<profile>.txt`) lists for `nuclei -l`. Never
hand-edit `.gen/` — regenerate it.

## Profiles

`reconctl` reads engine profiles from the database: each engine's built-ins
(nuclei's `safe` and `full` among them) are seeded on first use and never
overwritten, so edits survive upgrades. `reconctl profile list` shows them, and a
`full` scan of production, public or unclassified targets needs `--confirm`. The
files below configure the Taskfile's `task scan:*` and discovery runs.

- **safe** (`config/safe.yaml`) — `dns,ssl,tcp,http`, severity `low`+, rate-limited to
  50 req/s, **no fuzzing, no DAST, no brute-force, no DoS**. Safe against production.
- **full** (`config/full.yaml`) — adds `-dast` fuzzing (SQLi/XSS/SSTI/traversal) and
  default-credential checks. **Sends malicious payloads.** `task scan:full` refuses any
  group containing `prod`/`public` unless `CONFIRM=yes`.

The DAST payloads come from the **community templates** (`-t dast/`, resolved against the
`nuclei-templates` checkout), which `templates/` does not carry — `task templates:update`
installs them and `task tools:check` reports them missing. `task scan:full` loads both
roots: `templates/` (custom) + `dast/` (community). Everything the `type`/`severity`
filters in `config/full.yaml` reject is dropped, so `headless` DAST templates never run.

The **discovery** profile combines `config/discovery.naabu.yaml` and
`config/discovery.httpx.yaml`. Naabu performs a bounded top-100 CONNECT scan and limits
CDN/WAF addresses to ports 80 and 443. httpx probes the resulting endpoints plus the
safe paths in `config/discovery-paths.txt`, collecting status, response time, response
headers, and application metadata. The discovery runner still owns its input files and
machine-readable JSON output flags.

The Taskfile's nuclei configurations send `User-Agent: flanksource-security-scan/nuclei` and
`X-Flanksource-Scan` (set `header` on a database profile to do the same for `reconctl`
scans), so their requests are attributable in `telemetry.nginx_access_logs`
(the `client_ip` column added in `clickhouse/schema/001-nginx-access-logs-client-ip.sql`).

## Muting findings

A **mute rule** records a finding nobody intends to act on. Rules are stored in the
database and edited on the **Mutes** tab, on the CLI, or over the API:

```bash
reconctl mute create name=accepted-open-redirect templates=open-redirect engines=nuclei \
    comment='httpbin is a deliberate fixture'
reconctl mute list
reconctl mute preview accepted-open-redirect
```

A rule selects on any combination of `templates` (the check), `resources` (the thing
the evidence names), `tags`, `severity`, and a `targets` selector over the inventory.
The rows are ANDed and the values within a row are ORed; a row left empty is not part
of the rule. `engines` says which engines the rule is considered for and selects no
finding on its own, so a rule carrying only an engine is refused — as is a rule that
selects nothing at all, because that would mute everything.

`expr` narrows the rows above with a [CEL](https://github.com/google/cel-spec)
expression over a single `finding` variable, holding the finding exactly as the API
renders it — which is an [OCSF Detection Finding](https://schema.ocsf.io/1.5.0/classes/detection_finding)
(class 2004). The attributes are the schema's own, so an expression here is written
against published names rather than a recon invention. It is what reaches detail the
columns cannot:

```bash
reconctl mute create name=logs-buckets templates=gcp/bucket_public \
    'expr=finding.resources[0].uid.startsWith("logs-")'
```

Commonly useful paths: `finding.finding_info.title`, `finding.finding_info.desc`,
`finding.cloud.provider`, `finding.cloud.account.uid`, `finding.severity_id` (OCSF's
scale — 5 critical, 4 high, 3 medium, 2 low, 1 informational), `finding.status_code`
(the engine's own), `finding.vulnerabilities[0].cve.uid`, and `finding.checkId`,
`finding.host`, `finding.matchedAt`, `finding.tags` for recon's own identity.
`finding.unmapped` holds whatever the engine reported that OCSF has no name for and
is deliberately unchecked, so a path into it evaluates to null on an engine that does
not carry it rather than failing.

A path the schema does not define is rejected when the rule is saved rather than
quietly matching nothing, so a typo is a validation error and not a rule that silently
mutes zero findings.

> On the CLI an argument containing `==` is read as a query parameter, so escape it as
> `\=\=` — `'expr=finding.severity_id \=\= 4'`. The API and the Mutes tab take the
> expression verbatim.

A rule has two effects. Where the engine can express the same exclusion natively the
**check is never run** — nuclei's `exclude-id`/`exclude-tags`/`exclude-severity`,
Prowler's `excluded-checks`, a generated `.trivyignore` for trivy. That only happens
when the rule names exactly one row and scopes no targets or resources: engine
exclusions are a union while a rule is an intersection, so approximating one would
suppress findings the rule does not cover. Everything else — every rule with an
expression, and every rule InSpec sees, since it has no exclusion mechanism — is
applied to the results instead.

**A muted finding is not recorded as historical evidence.** It is dropped before the run is written, so it
does not appear in the historical findings, counts, or report. Its current state is recorded as `muted`,
however, so syncing the current posture silences the corresponding Mission Control insight.
The engine's own `findings.jsonl` still holds every line it produced, and
`results/<run>/mutes.json` says which rule removed which of those lines, so the
artifact directory still explains itself without Postgres. The runs list shows
`N muted` alongside the finding count, and `reconctl scan --no-mutes` runs with every
rule ignored.

Because muting drops rather than marks, `reconctl mute preview <name>` — and the
**What would this hide?** button — is the way to check a rule's reach before trusting
it. It reports what the rule would have taken out of runs that already finished.

## Safety notes

- `internal` hosts are private GKE endpoints. Scanning them is only meaningful **from
  outside the tailnet** (to confirm they stay private) — a hit on `k8s-api-anonymous`
  from a machine already on Tailscale is expected, not a finding.
- `flanksource.com` / `www.` proxy to a third-party Webflow origin — they carry
  `profiles: [safe]` only and must never be fuzzed.
- Results land in `results/` and are gitignored — they describe live infrastructure
  and must not be committed.

## Maintaining the target list

The generated CLI exposes execution and history on the same resources:

```bash
reconctl discover --domain flanksource.com --profile default
reconctl discover --host api.flanksource.com --cidr 192.0.2.0/24
reconctl discover --selector 'env=prod,tier in (frontend,api)'
reconctl discover list

reconctl scan --host api.flanksource.com --profile safe
reconctl scan --selector 'env=prod' --profile safe
reconctl scan --engine inspec --kind provider-context --provider gcp
reconctl scan list
```

Explicit `--host`, `--domain`, and `--cidr` values can be combined, but cannot be
combined with `--selector` or the other inventory filters. `--profile` defaults to
whichever profile the chosen engine ships. With no input, discovery uses the
configured zones and scan targets the whole inventory.

A scan with an endpoint-driven engine completes discovery first and stops if
discovery fails. A compliance scan skips it: discovery resolves and probes
network addresses, and a cloud account has none — `--domain` and `--cidr` are
refused there for the same reason.

The API mirrors those commands: `POST /api/v1/discover` and `POST /api/v1/scan`
execute, while `GET /api/v1/discover` and `GET /api/v1/scan` list history. Request
bodies use the flag names, for example
`{"domain":["flanksource.com"],"profile":"default"}` or
`{"selector":"env=prod","profile":"safe"}`.

## Recurring scans

The **Schedules** tab creates, views, edits, enables/disables, and deletes recurring
scan schedules. Each has its own inventory target selection, scanning engine,
stored profile, cron frequency, and IANA timezone. For example, use `0 2 * * *`
for nightly priority scans and `0 3 1 * *` for monthly comprehensive scans, with
`Asia/Katmandu` for local calendar time. Cron also accepts `@daily`, `@monthly`,
and intervals such as `@every 24h`. New schedules are enabled by default; uncheck
**Enabled** to save one without activating it.

Schedules are stored in Postgres and executed automatically by `reconctl serve`.
There is no configuration file or restart requirement: changes are picked up by
the server's one-second polling loop. Saving an enabled schedule calculates its
next future firing. Disabling or deleting stops future attempts, not a scan that
has already been accepted. The name is a stable identifier and cannot be renamed.

Target filters have the same meaning as the inventory filters, including stable
`ids`, `hosts`, `class`, `tags`, and label `selector` expressions. The advanced
selector editor accepts the stored JSON format; `{}` explicitly covers the whole
inventory. Targets and profiles are resolved afresh at each firing. Scheduled
scans use the same discovery, mute rules, confirmation gates, queue, history,
and artifacts as manual scans. Intrusive scans of production, public, or
unclassified targets require explicit authorization in the schedule.

The UI shows the next firing, last attempt, recent scan history, and execution errors.
Each scan records either the verified `creator_user_id` (a Clerk user ID, or the
email address of an OIDC user) or the schedule's
immutable `creator_schedule_id`. No local users
table is required. CLI, auth-disabled, and unattributed historical scans leave
these fields null. Schedule deletion is soft: it hides the schedule and stops future
attempts while preserving its identity for scan attribution. Deleted names remain
reserved. Existing scans without recorded attribution stay unattributed.
The API is `GET/POST /api/v1/schedule`, `PUT /api/v1/schedule` (with `id`), and
`GET/DELETE /api/v1/schedule/{name}`; the CLI exposes `reconctl schedule` CRUD.

Run exactly one Recon server per database, including during deployments: stop the
old process before starting its replacement. In-memory exclusion prevents the same
schedule from overlapping itself, and scheduled worker capacity follows scan
concurrency rather than database pool size. Shutdown gives workers ten seconds to
stop before logging a timeout and allowing the server to exit.
Firings missed while a schedule is discovering, queued, or running are skipped.
After downtime, an overdue schedule runs once, not once for every missed interval,
then resumes its calendar. A server must be running for execution; failures are
recorded and the next scheduled attempt is still eligible. This is not an
exactly-once guarantee across crashes or database connection loss; interruption
can leave an existing scan's last persisted state unfinished. Scheduling does
not generate reports, PDFs, or notifications.

## Syncing current insights to Mission Control

Current finding states can be synced to Mission Control, where each resource/check pair becomes
one stable **insight** (`config_analysis`) attached to the config item it is about:

```bash
faro auth login --server https://mission-control.example.com
reconctl finding sync --status open --dry-run
reconctl finding sync --status open
reconctl finding sync --provider gcp --account example-project --dry-run
```

These commands also work in fish. Sync uploads insights, not resources or config items.
Use `--status open,resolved,muted,manual` to sync every finding lifecycle status.
`--state present,absent` filters resource presence, not finding status.
`--resource-health` selects `failing` (open/manual checks), `clean` (recorded checks
but none open/manual), or `unchecked` (no recorded checks), with no restriction by default.
`--resource-since`, `--resource-first-seen`, and `--resource-last-seen` filter resource
observation timestamps, not finding timestamps. `--severity high,medium,critical`
syncs only findings matching any of those severities, not other findings on the same resource.
`--resource-engine` and `--resource-search` select by the resource's
describing engines and name/UID, while `--engine` and `--search` filter findings.

The credential is faro's — there is no server or token flag, and `--context`
picks between configured servers. The endpoint requires the `agent-push`
permission, which Mission Control grants to the `admin` and `agent` roles only;
`faro whoami` shows what the current context holds.

Each state is resolved against the catalog rather than given a config item of
recon's own: the resource's typed `externalIds`, its parent account's typed identity,
then the target's cluster and finally the target itself. A state that only matches one of the
scope rungs is **rolled up** — recorded against the cluster or account
containing it — one that matches nothing is reported, not synced, and one that
matches several is offered as a choice rather than guessed at. An
insight attached to the wrong resource is worse than one that is missing and
accounted for, so `--dry-run` reports the same coverage a real sync would
achieve. Finding sync defaults to open and manual-review states; `--status resolved`
and `--status muted` include lifecycle updates, and `--unresolved=error` refuses to push
anything unless every selected state resolves.

### Identities more than one config item carries

A rung that matches several config items is not a miss — the identity is right and
the catalog holds several things wearing it, which is what a second scrape of the
same estate produces. Nothing is attached by rule in that case: the preflight
reports the identity, every config item that carried it, and the root item
containing them, with the states and resources riding on the answer.

```bash
reconctl finding sync --status open --dry-run
# workload-prod-eu-02 — 412 states (web-1, web-2, …)
#     eb6a8af6-…  workload-prod-eu-02  GCP::Project
#     03525cee-…  workload-prod-eu-02  Kubernetes::Cluster
#     9f0c1d22-…  acme-root            GCP::Organization  [contains the matches]  [root]
#     choose with --config workload-prod-eu-02=<config-id>

reconctl finding sync --status open --config workload-prod-eu-02=eb6a8af6-251d-aff5-abc3-ca3311b51ef9
```

A sync that pushes writes the choice onto every resource it decided
(`resources.config_id`), so the question is asked once: later syncs attach those
resources straight to the chosen item without walking the ladder or searching the
catalog at all. A re-scan never clears it — only another choice, or `--repin`,
which ignores what is remembered and resolves everything from the catalog again.
A chosen config item that has since been deleted upstream is reported as
unresolved rather than pushed against a dangling id.

### Following a sync

A sync spends its time in the catalog, one lookup per distinct identity, so it
runs as a task: `reconctl` draws the progress bar and running tally it draws for
a scan, and the browser follows the same run through `/api/v1/tasks` while its
own request is still in flight. A run that left states unresolved or undecided
finishes as a warning rather than clean.

Syncing twice does not duplicate: an insight's identity is derived from the config,
resource provider/scope/uid, engine, and check ID, so later runs update the same row
and its `first_observed` survives. The Resources and Findings tabs expose a preview-first
**Sync insights** action, where each undecided identity is a choice and the projected
count updates as they are answered. The API exposes `POST /api/v1/resource/sync` and
`POST /api/v1/finding/sync`; the Scans tab remains historical and has no sync action.

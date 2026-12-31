> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Muting findings

A **mute rule** records a finding nobody intends to act on. Rules are stored in the database and edited on the **Mutes** tab, on the CLI, or over the API.

```bash
reconctl mute create name=accepted-open-redirect templates=open-redirect engines=nuclei \
    comment='test fixture host'
reconctl mute list
reconctl mute preview accepted-open-redirect
```

## Selecting findings

A rule selects on any combination of:

| Field       | Selects by                    |
| ----------- | ----------------------------- |
| `templates` | The check                     |
| `resources` | The thing the evidence names  |
| `tags`      | Finding tags                  |
| `severity`  | Severity                      |
| `targets`   | A selector over the inventory |

Rows are ANDed and the values within a row are ORed. A row left empty is not part of the rule.

`engines` says which engines the rule is considered for and selects no finding on its own. A rule carrying only an engine is refused, as is a rule that selects nothing at all — that would mute everything.

## CEL expressions

`expr` narrows the rows above with a [CEL](https://github.com/google/cel-spec) expression over a single `finding` variable, holding the finding exactly as the API renders it: an [OCSF Detection Finding](https://schema.ocsf.io/1.5.0/classes/detection_finding). The attribute names are the schema's own.

```bash
reconctl mute create name=logs-buckets templates=gcp/bucket_public \
    'expr=finding.resources[0].uid.startsWith("logs-")'
```

Commonly useful paths:

| Path                                                                   | Holds                                                                |
| ---------------------------------------------------------------------- | -------------------------------------------------------------------- |
| `finding.finding_info.title` / `.desc`                                 | Title and description                                                |
| `finding.cloud.provider`                                               | Cloud provider                                                       |
| `finding.cloud.account.uid`                                            | Account id                                                           |
| `finding.severity_id`                                                  | OCSF severity — 5 critical, 4 high, 3 medium, 2 low, 1 informational |
| `finding.status_code`                                                  | The engine's own status                                              |
| `finding.vulnerabilities[0].cve.uid`                                   | CVE id                                                               |
| `finding.checkId`, `finding.host`, `finding.matchedAt`, `finding.tags` | recon's own identity fields                                          |
| `finding.unmapped`                                                     | Whatever the engine reported that OCSF has no name for               |

A path the schema does not define is rejected when the rule is saved, so a typo is a validation error rather than a rule that silently mutes nothing. `finding.unmapped` is deliberately unchecked: a path into it evaluates to null on an engine that does not carry it.

:::tip
On the CLI an argument containing `==` is read as a query parameter. Escape it as `\=\=`:

```bash
reconctl mute create name=high-only 'expr=finding.severity_id \=\= 4' templates=example-check
```

The API and the Mutes tab take the expression verbatim.
:::

## How a rule is applied

Where the engine can express the same exclusion natively, the **check is never run** — nuclei's `exclude-id`, `exclude-tags` and `exclude-severity`, Prowler's `excluded-checks`, or a generated `.trivyignore` for Trivy. That only happens when the rule names exactly one row and scopes no targets or resources: engine exclusions are a union while a rule is an intersection, so approximating one would suppress findings the rule does not cover.

Everything else — every rule with an expression, and every rule InSpec sees, since it has no exclusion mechanism — is applied to the results.

## What muting records

**A muted finding is not recorded as historical evidence.** It is dropped before the run is written, so it does not appear in historical findings, counts or reports. Its current [finding state](/recon/guide/resources.md#open-and-resolved) is recorded as `muted`, so syncing current posture silences the matching Mission Control insight.

The artifact directory still explains itself without the database: the engine's `findings.jsonl` holds every line it produced, and `mutes.json` says which rule removed which line. The runs list shows `N muted` alongside the finding count.

## Previewing reach

Because muting drops rather than marks, `reconctl mute preview <name>` — the **What would this hide?** button on the Mutes tab — is the way to check a rule before trusting it. It reports what the rule would have removed from runs that already finished.

> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Scanning

A scan runs one engine over a selection of the inventory with one profile.

```bash
reconctl scan --host api.example.com --profile safe
reconctl scan --selector 'env=prod' --profile safe
reconctl scan --engine prowler --id gcp-prod
reconctl scan list
reconctl scan get <run-id>
```

With no input, a scan targets the whole inventory. A scan with an endpoint-driven engine completes discovery first and stops if discovery fails. A compliance scan skips discovery — a cloud scope has no network address — and refuses network inputs for the same reason; see [Compliance benchmarks](/recon/guide/compliance.md#selecting-what-to-audit).

`reconctl scan --no-mutes` runs with every [mute rule](/recon/guide/muting.md) ignored.

## Engines

| Engine                                         | Targets                                                            | Checks                                                  |
| ---------------------------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------- |
| [nuclei](/recon/reference/engines/nuclei.md)   | Endpoints of `host` targets, after discovery                       | Template-driven HTTP, DNS, TLS and TCP checks           |
| [trivy](/recon/reference/engines/trivy.md)     | Provider contexts: container images, git repositories, directories | Vulnerabilities, secrets, misconfiguration and licences |
| [prowler](/recon/reference/engines/prowler.md) | Provider contexts: cloud accounts and other provider scopes        | Provider-native security and compliance checks          |
| [inspec](/recon/reference/engines/inspec.md)   | GCP projects listed on `gcp` provider contexts                     | Credentialed CIS benchmarks                             |

Each engine's page lists its profiles, options, outputs and how mute rules apply to it; the [Engines overview](/recon/reference/engines.md) compares them.

## Custom nuclei templates

The repository carries its own templates under `templates/`:

| Directory    | Covers                                                                  |
| ------------ | ----------------------------------------------------------------------- |
| `baseline/`  | TLS, security headers, cookie flags and HTTPS redirects                 |
| `cloud/`     | Cloud metadata SSRF, public buckets, exposed Kubernetes API and kubelet |
| `apps/`      | Endpoints of known applications and proxies                             |
| `workflows/` | The baseline workflow tying the above together                          |

```bash
task templates:validate     # nuclei -validate over templates/
task templates:list         # which custom templates would run
```

## Run artifacts

Every run keeps its own directory under `results/<engine>/<date>/<run>/`:

| File             | Contents                                                                   |
| ---------------- | -------------------------------------------------------------------------- |
| `targets.txt`    | The endpoint list the selector resolved to                                 |
| `findings.jsonl` | The engine's own output, in the engine's own format                        |
| `config.json`    | The effective configuration — the profile with the run's overrides applied |
| `scan.json`      | The run's terminal record                                                  |
| `output.log`     | The engine log                                                             |
| `mutes.json`     | Which mute rule removed which output line                                  |

The **Scans** tab links to every file in a run's directory, and the API serves them at `GET /api/scan/{id}/files`. A per-run report is available as HTML or PDF at `GET /api/scan/{id}/report.html` and `report.pdf`.

:::danger
`results/` describes live infrastructure and is gitignored. Never commit it.
:::

## Findings

Findings from every engine are stored as [OCSF Detection Findings](https://schema.ocsf.io/1.5.0/classes/detection_finding) (class 2004):

```bash
reconctl finding list
reconctl finding list --resource <id>
reconctl finding-group list
```

The **Scans** tab groups a run's findings by result type with the affected domains on each group header, and can regroup by severity, domain or none. Expanding a finding shows remediation, references, a reproduce `curl` command and the raw request. The **Execution** tab shows what the run put on the wire — requests, responses, bytes, and breakdowns by status code, protocol, error kind and detected WAF.

## Taskfile shortcuts

The Taskfile keeps focused nuclei scans that do not go through the inventory database:

```bash
task scan:safe GROUP=non-prod
task scan:full GROUP=non-prod                 # DAST; prod/public need CONFIRM=yes
task scan:tls GROUP=public
task scan:headers
task scan:takeover                            # all known + deactivated hosts
task scan:cloud
task report                                   # markdown summary of the latest result
```

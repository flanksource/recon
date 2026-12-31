> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Introduction

recon maintains an inventory of internet-facing hosts and cloud accounts, keeps it current with pluggable discovery engines, and scans a filtered selection of it. Its CLI, `reconctl`, and its HTTP API expose the same operations: `reconctl serve` publishes every command as REST with an OpenAPI description, and the bundled admin UI is built on that API.

## Two directions of checking

recon combines two complementary views of the same estate:

- **Outside-in** — what an unauthenticated attacker actually sees. [nuclei](https://github.com/projectdiscovery/nuclei) templates check TLS, security headers, cookies, redirects, cloud metadata SSRF, public buckets, exposed control planes and known application endpoints. Trivy scans images, repositories and directories for vulnerabilities, secrets, misconfiguration and licences.
- **Inside-out** — whether the account behind the endpoint is configured correctly. Prowler runs provider-native cloud checks, and CIS benchmarks run through [CINC Auditor](https://cinc.sh/start/auditor/), the licence-free build of Chef InSpec, reading the provider's own APIs with credentials.

Findings from every engine land in one table, normalised to the [OCSF Detection Finding](https://schema.ocsf.io/1.5.0/classes/detection_finding) class (2004).

## How the pieces fit

| Piece             | What it holds                                                                                         | Where to read more                                       |
| ----------------- | ----------------------------------------------------------------------------------------------------- | -------------------------------------------------------- |
| **Target**        | One host or cloud account, with a class, tags and curated metadata, plus machine-owned observed state | [Inventory](/recon/guide/inventory.md)                   |
| **Zone**          | A DNS zone discovery enumerates when no explicit input is given                                       | [Discovery](/recon/guide/discovery.md)                   |
| **Profile**       | An engine's configuration — what to run and how hard                                                  | [Profiles](/recon/guide/profiles.md)                     |
| **Scan**          | One engine run over a selection of targets, with retained artifacts                                   | [Scanning](/recon/guide/scanning.md)                     |
| **Resource**      | One thing a scan examined — bucket, firewall rule, image, endpoint — whatever the verdict             | [Resources](/recon/guide/resources.md)                   |
| **Finding state** | The current status of one check against one resource: open, resolved, muted or manual                 | [Resources](/recon/guide/resources.md#open-and-resolved) |
| **Mute rule**     | A finding nobody intends to act on, applied before results are recorded                               | [Muting findings](/recon/guide/muting.md)                |

## Storage

State lives in PostgreSQL. With no configuration, `reconctl` starts an embedded Postgres server in the user cache directory; point it at an external database with `--db-url` or `RECON_DB_URL`. Entity commands apply the declarative schema automatically. See [CLI reference](/recon/reference/cli.md#global-flags).

## Where to go next

- [Quick start](/recon/guide/quick-start.md) — add a target, scan it and triage its findings, in the UI or on the CLI.
- [Development setup](/recon/guide/contributing.md) — build `reconctl` and the admin UI from source.
- [Safety notes](/recon/guide/safety.md) — read before scanning anything you do not own outright.

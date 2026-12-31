> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Profiles

A **profile** is an engine's configuration: which checks to run, how fast, and with which exclusions. Every engine ships at least one built-in profile, and `--profile` defaults to the engine's own default. Built-in profiles are seeded into the database on first use and are never overwritten, so an edited profile survives upgrades.

```bash
reconctl profile list
reconctl profile list --engine nuclei
reconctl profile get safe
```

Profiles can also be edited on the **Profiles** tab of the admin UI through a JSON Schema form derived from each engine's upstream CLI options. Saves are type-checked.

## Built-in profiles

| Engine                                                  | Default                 | Others                                                                                                        |
| ------------------------------------------------------- | ----------------------- | ------------------------------------------------------------------------------------------------------------- |
| [nuclei](/recon/reference/engines/nuclei.md#profiles)   | `safe`                  | `full`, the focused `static`, `dns`, `java`, `go`, `k8s`, `public` and `app`, and nuclei's community profiles |
| [trivy](/recon/reference/engines/trivy.md#profiles)     | `image-vulnerabilities` | `image-full`, `repository-secrets`, `filesystem-misconfiguration`                                             |
| [prowler](/recon/reference/engines/prowler.md#profiles) | `gcp-cis-5-0-gcp`       | One per compliance framework and provider                                                                     |
| [inspec](/recon/reference/engines/inspec.md#profiles)   | `gcp-cis`               | —                                                                                                             |
| Discovery engines                                       | `default` each          | —                                                                                                             |

### safe and full

nuclei's `safe` runs every non-intrusive template at severity low and above, rate-limited to 50 requests per second — safe against production. `full` adds DAST fuzzing (SQL injection, XSS, SSTI, path traversal) from the community `dast/` templates and **sends attack payloads**. A `full` scan of production, public or unclassified targets is refused unless the run passes `--confirm`.

Templates tagged `dos`, `fuzz`, `bruteforce` or `intrusive` never run, whatever a profile says.

## Overrides

A run can override individual options without editing the profile:

```bash
reconctl scan --host app.example.com --override '{"rate-limit":20}'
reconctl discover --host app.example.com --override '{"naabu":{"top-ports":"1000"}}'
```

`null` removes a key the profile sets. The run's artifact directory keeps `config.json` — the profile with that run's overrides already applied — so the exact configuration of any past run is recoverable.

## Attributable traffic

To make scan traffic identifiable in access logs, set request headers on the nuclei profile:

```json
{ "header": ["User-Agent: example-security-scan/nuclei", "X-Security-Scan: nuclei-safe"] }
```

The Taskfile's own nuclei configurations, `config/safe.yaml` and `config/full.yaml` used by `task scan:*`, already send a `User-Agent` and an `X-Flanksource-Scan` header. They are separate from the database profiles above.

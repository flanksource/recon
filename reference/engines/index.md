> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Engines

Engines are compiled into `reconctl` and registered by kind. The registry is the source of truth, so the catalogue always matches the binary:

```bash
reconctl engine list
reconctl engine list --kind discovery --installed
reconctl engine get nuclei
reconctl engine install [engine...] [--force]
```

Each engine describes its own options, grouped into sections, and those descriptions drive both CLI validation and the Profiles form in the admin UI. Every engine also ships at least one built-in profile, seeded on first use and never overwritten.

## Scan engines

| Engine                                                 | Targets                                              | Install                                                                                           | Default profile           |   Reports passes  | Risk                      |
| ------------------------------------------------------ | ---------------------------------------------------- | ------------------------------------------------------------------------------------------------- | ------------------------- | :---------------: | ------------------------- |
| [nuclei](/recon/reference/engines/nuclei.md)           | Endpoints found by discovery                         | Linked into `reconctl`; needs the template corpus                                                 | `safe`                    |         no        | Intrusive when DAST is on |
| [trivy](/recon/reference/engines/trivy.md)             | Provider contexts: images, repositories, directories | `engine install` (GitHub release) or `PATH`                                                       | `image-vulnerabilities`   |         no        | Always safe               |
| [osv-scanner](/recon/reference/engines/osv-scanner.md) | Provider contexts: git repositories                  | `engine install` (GitHub release) or `PATH`; needs `git`                                          | `repository-dependencies` |         no        | Always safe               |
| [scorecard](/recon/reference/engines/scorecard.md)     | Provider contexts: git repositories                  | `engine install` (GitHub release) or `PATH`; needs a GitHub token                                 | `all-checks`              |        yes        | Always safe               |
| [github](/recon/reference/engines/github.md)           | Provider contexts: git repositories on github.com    | Part of `reconctl`; needs a GitHub token                                                          | `security-alerts`         |         no        | Always safe               |
| [repomap](/recon/reference/engines/repomap.md)         | Provider contexts: git repositories                  | `engine install` (GitHub release) or `PATH`; needs `git`, and `trivy` or `go` with a GitHub token | `deployed-images`         | clean images only | Always safe               |
| [prowler](/recon/reference/engines/prowler.md)         | Provider contexts for 23 providers                   | `pipx` from a pinned commit; `PATH` only                                                          | `gcp-cis-5-0-gcp`         |        yes        | Always safe               |
| [inspec](/recon/reference/engines/inspec.md)           | GCP projects listed on `gcp` provider contexts       | `engine install` (system-wide, sudo) or `PATH`                                                    | `gcp-cis`                 |        yes        | Always safe               |

**Reports passes** decides whether a finding can resolve when a later run no longer reports it; see [Resources and finding states](/recon/guide/resources.md#when-silence-counts).

**Risk** is the engine's own judgement of a configuration. An intrusive run against production, public or unclassified targets is refused unless the scan passes `--confirm`.

## Discovery engines

Discovery engines form a chain: each declares what it accepts and what it emits, and the chain is checked when it is built.

| Engine                                             | Accepts      | Emits        | What it contributes                                 |
| -------------------------------------------------- | ------------ | ------------ | --------------------------------------------------- |
| [subfinder](/recon/reference/engines/subfinder.md) | DNS zones    | Hostnames    | New identities from passive sources                 |
| [dnsx](/recon/reference/engines/dnsx.md)           | Hostnames    | Observations | A, AAAA and CNAME records                           |
| [naabu](/recon/reference/engines/naabu.md)         | Hostnames    | Endpoints    | Which ports are actually open                       |
| [httpx](/recon/reference/engines/httpx.md)         | Endpoints    | Observations | Status, title, server, technologies, TLS, redirects |
| [tlsx](/recon/reference/engines/tlsx.md)           | Endpoints    | Observations | Certificate identity, validity and trust            |
| [katana](/recon/reference/engines/katana.md)       | Live origins | Endpoints    | Paths not linked from the root                      |

All six are ProjectDiscovery tools, provisioned into `--bin-dir` by `reconctl engine install`. An engine that is not installed reduces a sweep's coverage; check `reconctl engine list --installed` before relying on a result.

## Choosing a profile and overriding it

```bash
reconctl scan --engine nuclei --profile static --host www.example.com
reconctl scan --host app.example.com --override '{"rate-limit":20}'
reconctl scan --host app.example.com --discovery-profile naabu=default --discovery-engine httpx
```

| Flag                   | Effect                                                                                                  |
| ---------------------- | ------------------------------------------------------------------------------------------------------- |
| `--profile`            | The scan profile. Defaults to the engine's own default                                                  |
| `--override`           | Run-only configuration as JSON; `null` removes a key the profile sets. Not saved                        |
| `--discovery-profile`  | Profile for the pre-scan sweep: a name for every engine, or `engine=name`. Repeatable                   |
| `--discovery-engine`   | Discovery engines to sweep with before scanning. Repeatable                                             |
| `--discovery-override` | Run-only discovery configuration as JSON keyed by engine                                                |
| `--confirm`            | Acknowledge an intrusive scan of production, public or unclassified hosts                               |
| `--no-mutes`           | Ignore every mute rule for this run                                                                     |
| `--wait`               | Block until the scan finishes (default `true`); HTTP callers pass `false` and follow `/api/scan/events` |

## Templates and checks

```bash
reconctl template list --engine nuclei
reconctl template list --engine prowler
reconctl template get <id>
```

Templates are read from each engine's installed catalogue rather than stored in the database, so the list always matches what would actually run.

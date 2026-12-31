> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# inspec

Credentialed compliance benchmarks against cloud accounts, run with [CINC Auditor](https://cinc.sh/start/auditor/) — the same source and profiles as Chef InSpec, Apache-2.0 with no EULA, where Chef's own binaries need a paid licence for commercial use.

|                 |                                                                                                                                                   |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| Kind            | Scan                                                                                                                                              |
| Targets         | GCP projects, taken from the `project-ids` of `gcp` provider contexts                                                                             |
| Install         | `reconctl engine install inspec` — system-wide to `/opt/cinc-auditor`, prompts for sudo. An existing `cinc-auditor` or `inspec` on `PATH` is used |
| Version         | `>=7.0.0`                                                                                                                                         |
| Default profile | `gcp-cis` — CIS Google Cloud Platform Foundation Benchmark v4.0                                                                                   |
| Reports passes  | Yes                                                                                                                                               |
| Risk            | Always safe — every control is a read against the provider's management API                                                                       |
| Upstream        | [inspec-gcp-cis-benchmark](https://github.com/GoogleCloudPlatform/inspec-gcp-cis-benchmark)                                                       |

## Install

```bash
reconctl engine install inspec
```

The package resolves to an operating-system package through CINC's Omnitruck. It cannot be unpacked into `.bin/`: an omnibus build links `/opt/cinc-auditor` into its interpreter's library paths and `$LOAD_PATH`, so a copy anywhere else cannot run.

## Targets

InSpec audits GCP projects. They come from [provider-context targets](/recon/guide/compliance.md#cloud-scopes-as-targets) whose provider is `gcp`: each project id in a context's `project-ids` argument becomes one account to audit.

```bash
reconctl target create kind=provider-context id=gcp-prod provider=gcp credentialMode=ambient \
    class=prod 'arguments={"project-ids":["example-project"]}'
reconctl scan --engine inspec --id gcp-prod
reconctl scan --engine inspec --class prod
```

`--domain` and `--cidr` enumerate network addresses and are refused. A selection that matches no project fails with _no cloud accounts match_ rather than running against nothing.

## Authentication

Application Default Credentials, with at least Viewer and Security Reviewer on each project being audited:

```bash
gcloud auth application-default login
```

recon passes the project id and never handles the credentials itself.

## Profiles

| Profile   | What it runs                                                                                                                                      |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `gcp-cis` | The GCP CIS benchmark, pinned to commit `cc455029df7b89f07ab1736cadd82337062d01e0`. Service-account keys and KMS rotation both fail after 90 days |

The benchmark is pinned to a commit because the repository's newest tagged release dates from 2021, while its default branch carries the CIS 4.0 profile and is maintained. A profile URL that names `main`, `master` or `HEAD` is refused: it would resolve to different controls on different days.

## Options

| Section   | Key                           | Meaning                                                                                     |
| --------- | ----------------------------- | ------------------------------------------------------------------------------------------- |
| Benchmark | `profile`                     | The InSpec profile: a URL, git reference or local path. Required; pin it to a tag or commit |
|           | `controls`                    | Run only these control ids. Empty runs the whole benchmark                                  |
| Inputs    | `sa-key-older-than-seconds`   | Fail a service-account key older than this. CIS default: 90 days                            |
|           | `kms-rotation-period-seconds` | Fail a KMS key not rotated within this. CIS default: 90 days                                |
|           | `cis-version`                 | The benchmark version recorded on each control's tags                                       |
|           | `gce-zones`                   | Zones to search for Compute instances. Empty searches every zone, which is slower           |
|           | `gcp-gke-locations`           | Regions and zones to search for GKE clusters. Empty searches every location                 |
| Execution | `max-time`                    | Seconds before the run is cancelled. A full benchmark makes thousands of API calls          |

The Inputs keys map to the benchmark's own input names (`sa_key_older_than_seconds`, `kms_rotation_period_seconds`, `cis_version`, `gce_zones`, `gcp_gke_locations`) through an explicit table rather than a naming convention.

## What it records

- **Findings** — failed and errored controls only. A benchmark produces a few hundred results, most of which pass, and recording those as findings would bury the ones worth acting on.
- **Resources** — each project audited, as a resource of kind `account`. Passes are recorded against it, so they resolve earlier failures.
- **Report** — the complete InSpec report, passes included, retained per project as `inspec-<project>.json` in the run's artifact directory.

## Muting

InSpec has no exclusion mechanism of its own, so every mute rule is applied to the results.

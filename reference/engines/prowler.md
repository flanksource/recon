> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# prowler

Provider-native cloud security and compliance checks. Prowler reads each provider's own APIs with credentials and reports a verdict for every check it runs, passes included.

|                 |                                                                                                                               |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Kind            | Scan                                                                                                                          |
| Targets         | Provider contexts: an account, project, organisation, subscription or other provider-native scope                             |
| Install         | Must be on `PATH`; recon does not provision it. `reconctl engine get prowler` prints the `pipx` command for the pinned commit |
| Version         | Prowler 5.55.0, commit `1fe7b9bfb5836b03cb3ad7a2b9f8b00f425a5c9b`                                                             |
| Catalogue       | 23 providers, 1,690 checks, 155 compliance profiles from 116 compliance frameworks                                            |
| Default profile | `gcp-cis-5-0-gcp` — CIS Google Cloud Platform Foundation Benchmark v5.0.1                                                     |
| Reports passes  | Yes                                                                                                                           |
| Risk            | Always safe                                                                                                                   |
| Upstream        | [Prowler documentation](https://docs.prowler.com/projects/prowler-open-source/en/latest/)                                     |

## Install

```bash
pipx install "git+https://github.com/prowler-cloud/prowler.git@1fe7b9bfb5836b03cb3ad7a2b9f8b00f425a5c9b"
prowler --version
```

The provider, check and compliance metadata recon validates against is generated from the same commit, and the two must move together. The check catalogue is only in images and tagged releases; see [Prowler](/recon/guide/compliance.md#prowler).

## Targets

Prowler scans [provider-context targets](/recon/guide/compliance.md#cloud-scopes-as-targets). The profile's `provider` selects which contexts are eligible, and each context's `arguments` are validated against that provider's generated argument schema — the same flags Prowler's own CLI takes for that provider.

```bash
reconctl scan --engine prowler --id gcp-prod
reconctl scan --engine prowler --class prod --profile gcp-cis-5-0-gcp
```

Select contexts with `--id` or an inventory filter. `--host`, `--domain` and `--cidr` name network inputs and are refused.

The providers in the pinned catalogue are `alibabacloud`, `aws`, `azure`, `cloudflare`, `e2enetworks`, `gcp`, `github`, `googleworkspace`, `huaweicloud`, `iac`, `image`, `kubernetes`, `linode`, `llm`, `m365`, `mongodbatlas`, `nhn`, `okta`, `openstack`, `oraclecloud`, `scaleway`, `stackit` and `vercel`.

## Credentials

A context's `credentialMode` is either:

- `ambient` — Prowler uses whatever its provider SDK finds in the environment recon runs in.
- `configured` — the context carries environment variables or a connection reference, validated against the provider's authentication methods.

Providers with authentication methods recon knows how to configure:

| Provider                                                            | Methods                                                                                                         |
| ------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `aws`                                                               | AWS connection, or the standard `AWS_*` environment variables and profiles                                      |
| `azure`                                                             | Service principal (`AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_TENANT_ID`), Azure CLI, managed identity    |
| `gcp`                                                               | Google Cloud connection, `GOOGLE_APPLICATION_CREDENTIALS`, a credentials file, or service-account impersonation |
| `github`                                                            | Personal access token, OAuth app token, or a GitHub App                                                         |
| `cloudflare`                                                        | API token, or a global API key with its email                                                                   |
| `googleworkspace`, `m365`, `mongodbatlas`, `vercel`, `image`, `llm` | Each provider's own environment variables                                                                       |

Secret values are write-only: they are accepted on create and update and never returned. A connection reference points at a connection managed in Mission Control rather than copying its secret.

## GitHub

### The workflow scan needs zizmor

One of Prowler's 28 GitHub checks, `githubactions_workflow_security_scan`, clones each repository and runs [zizmor](https://docs.zizmor.sh/) over its workflows. Prowler does not install zizmor. The recon image includes zizmor 1.24.1, the version Prowler's own image uses; anywhere else, install it on the `PATH` recon runs with:

```bash
pipx install zizmor==1.24.1
zizmor --version
```

Every other check works without it, so `reconctl doctor` does not ask for it.

When a profile selects this check and zizmor is missing, the run's log has a line starting `NOT RUN:`, the check counts as an error in the run's stats, and nothing is recorded as passed. To leave the check out on purpose, set `no-github-actions: true` in the profile.

Prowler reports a repository it could not clone or scan as passed. recon reads Prowler's log to tell the two apart: it drops that pass, counts it as an error and names the repository. If the log doesn't say which repository failed, recon drops the pass for all of them. To see those messages recon runs Prowler with `log-level: WARNING` when the profile asks for less. One case stays invisible: when zizmor starts, fails and prints no output, Prowler logs nothing at that level and reports a pass.

A workflow finding is resolved when a later run scans that repository and no longer reports it. A run that did not scan it, or whose profile sets `exclude-workflows`, leaves earlier workflow findings as they were.

### Token permissions

Prowler documents these for a fine-grained personal access token or a GitHub App. All of them are read-only.

| Scope        | Permission        | Checks that need it                                                                                                                                |
| ------------ | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Repository   | Administration    | Branch protection, secret scanning, the repository's default workflow permissions                                                                  |
| Repository   | Contents          | `SECURITY.md` and `CODEOWNERS`                                                                                                                     |
| Repository   | Metadata          | All of them; GitHub grants it automatically                                                                                                        |
| Repository   | Dependabot alerts | `repository_dependency_scanning_enabled`                                                                                                           |
| Organization | Administration    | Required MFA, repository creation, default repository permission, the organization's default workflow permissions, Actions approving pull requests |
| Organization | Members           | Organization membership                                                                                                                            |
| Account      | Email addresses   | None; it verifies the user's email. Fine-grained tokens only, and optional                                                                         |

Organization permissions only appear on a fine-grained token when its resource owner is the organization. An OAuth app token needs the `repo`, `read:org`, `admin:org` and `read:user` scopes; `admin:org` is what the two organization Actions checks need.

`repository_branch_delete_on_merge_enabled` reports `MANUAL` with these permissions, because GitHub only returns that setting to a token that can write repository administration. Prowler advises against granting that.

Prowler's documentation gives no permission for the workflow scan, push protection, immutable releases, the verified badge or repository deletion. The workflow scan clones over HTTPS with the same token, so a private repository needs Contents.

### Which profile to use

`github-organization` runs all 28 checks. The CIS GitHub benchmark profiles, `github-cis-1-0-github` and `github-cis-1-2-0-github`, run 22, and those cover 22 of the benchmark's 120 controls; the other 98 have no Prowler check. These six checks are in neither benchmark:

- `githubactions_workflow_security_scan`
- `repository_secret_scanning_push_protection_enabled`
- `repository_immutable_releases_enabled`
- `repository_default_workflow_permissions_read_only`
- `organization_default_workflow_permissions_read_only`
- `organization_actions_pull_request_approval_disabled`

```bash
reconctl scan --engine prowler --id acme-github --profile github-organization
```

## Profiles

`github-organization` runs every GitHub check. The rest are generated: one built-in profile per compliance framework and provider Prowler ships, named `<provider>-<compliance id>` with everything but letters and digits turned into dashes. The default, `gcp-cis-5-0-gcp`, runs `compliance: [cis_5.0_gcp]` against `provider: gcp`; others include `alibabacloud-cis-2-0-alibabacloud` and `alibabacloud-dora-2022-2554`.

```bash
reconctl profile list --engine prowler
reconctl template list --engine prowler
```

Most frameworks have controls that no Prowler check covers. The profile preview says how many of a framework's controls have an automated check, and a clean run says nothing about the others.

The option schema is generated per provider from Prowler's own command-line arguments, so the Profiles form only offers the flags the chosen provider accepts. Severity is an include-list, and checks can be narrowed by service, check id or compliance framework.

## What it records

- **Findings** — failed checks, as OCSF Detection Findings; Prowler's own output is already OCSF.
- **Resources** — every resource a check examined, passed or failed, keyed by provider, account and uid.
- **Finding states** — because Prowler reports a verdict per check, a later finished run of the same coverage resolves a finding as `passed`, `resource-absent` or `not-reported`.

## Muting

A mute rule that names exactly one row of checks and scopes no targets or resources becomes Prowler's `excluded-checks`, so the check never runs — and the catalogue preview reports the reduced coverage. Severity and tags are never pushed down: Prowler's severity option is an include-list and it has no tag exclusion, so those rules are applied to the results instead.

> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# prowler

Provider-native cloud security and compliance checks. Prowler reads each provider's own APIs with credentials and reports a verdict for every check it runs, passes included.

|                 |                                                                                                                               |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Kind            | Scan                                                                                                                          |
| Targets         | Provider contexts: an account, project, organisation, subscription or other provider-native scope                             |
| Install         | Must be on `PATH`; recon does not provision it. `reconctl engine get prowler` prints the `pipx` command for the pinned commit |
| Version         | Prowler 5.40.0, commit `ba564af4f46fd7c4908d34798687eda36b88398c`                                                             |
| Catalogue       | 23 providers, 1,586 checks, 141 compliance profiles from 111 compliance frameworks                                            |
| Default profile | `gcp-cis-5-0-gcp` — CIS Google Cloud Platform Foundation Benchmark v5.0.0                                                     |
| Reports passes  | Yes                                                                                                                           |
| Risk            | Always safe                                                                                                                   |
| Upstream        | [Prowler documentation](https://docs.prowler.com/projects/prowler-open-source/en/latest/)                                     |

## Install

```bash
git submodule update --init --depth 1 third_party/prowler
pipx install "git+https://github.com/prowler-cloud/prowler.git@ba564af4f46fd7c4908d34798687eda36b88398c"
prowler --version
```

The provider, check and compliance metadata recon validates against is generated from the `third_party/prowler` submodule at the same commit. The installed CLI, the gitlink and the generated catalogue must move together; see [Prowler](/recon/guide/compliance.md#prowler).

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

## Profiles

One built-in profile per compliance framework and provider Prowler ships, named `<provider>-<compliance id>` with everything but letters and digits turned into dashes. The default, `gcp-cis-5-0-gcp`, runs `compliance: [cis_5.0_gcp]` against `provider: gcp`; others include `alibabacloud-cis-2-0-alibabacloud` and `alibabacloud-dora-2022-2554`.

```bash
reconctl profile list --engine prowler
reconctl template list --engine prowler
```

The option schema is generated per provider from Prowler's own command-line arguments, so the Profiles form only offers the flags the chosen provider accepts. Severity is an include-list, and checks can be narrowed by service, check id or compliance framework.

## What it records

- **Findings** — failed checks, as OCSF Detection Findings; Prowler's own output is already OCSF.
- **Resources** — every resource a check examined, passed or failed, keyed by provider, account and uid.
- **Finding states** — because Prowler reports a verdict per check, a later finished run of the same coverage resolves a finding as `passed`, `resource-absent` or `not-reported`.

## Muting

A mute rule that names exactly one row of checks and scopes no targets or resources becomes Prowler's `excluded-checks`, so the check never runs — and the catalogue preview reports the reduced coverage. Severity and tags are never pushed down: Prowler's severity option is an include-list and it has no tag exclusion, so those rules are applied to the results instead.

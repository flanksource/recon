> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Compliance benchmarks

Where nuclei asks what an unauthenticated attacker can see, compliance engines ask whether the account behind it is configured correctly, by reading the provider's own APIs with credentials.

## Cloud scopes as targets

A cloud account, project, organisation or repository is an inventory target like any other — classified, tagged and filterable — with `kind: provider-context` instead of `host`. It has no address and no ports, so discovery, liveness probes and endpoint-driven scans skip it.

A provider-context target carries:

| Field            | Meaning                                                                                                       |
| ---------------- | ------------------------------------------------------------------------------------------------------------- |
| `id`             | Stable identity, required, used to select it with `--id`                                                      |
| `provider`       | The provider, such as `gcp`                                                                                   |
| `credentialMode` | `ambient` uses the credentials already in the environment; `configured` uses credentials stored on the target |
| `arguments`      | Provider-native, non-secret scope arguments, validated by the provider's generated schema                     |
| `credentials`    | For `configured` mode: environment variables and connections. Secret values are write-only and never returned |

A provider-context cannot have a `host` or `ports`, and a `host` target cannot have any of the fields above.

```bash
reconctl target create kind=provider-context id=gcp-prod provider=gcp credentialMode=ambient \
    class=prod tags=gcp,prod 'arguments={"project-ids":["example-project"]}'
reconctl target list --kind provider-context
```

`arguments` takes a JSON object on the CLI. The Inventory tab's edit form is driven by the same schema and is the easiest way to fill it in for a provider.

## Selecting what to audit

Compliance scans skip network discovery and go straight to the inventory records. Select provider contexts with `--id` or an inventory filter such as `--selector`, `--class` or `--provider`:

- **Prowler** audits every provider context whose provider matches the profile's. `--host`, `--domain` and `--cidr` name network inputs and are refused.
- **InSpec** audits GCP projects: each id in the `project-ids` argument of a `gcp` provider context is one account. `--domain` and `--cidr` are refused.
- **Trivy** scans provider contexts too — container images, git repositories and directories rather than cloud accounts. See [trivy](/recon/reference/engines/trivy.md).

```bash
reconctl scan --engine prowler --id gcp-prod
reconctl scan --engine prowler --class prod
reconctl scan --engine inspec --id gcp-prod
```

## InSpec (CIS benchmarks)

recon runs CIS benchmarks with [CINC Auditor](https://cinc.sh/start/auditor/), the licence-free build of Chef InSpec.

```bash
reconctl engine install inspec           # system-wide; prompts for sudo
reconctl scan --engine inspec --id gcp-prod
```

Full options and profile details are in the [inspec reference](/recon/reference/engines/inspec.md).

`cinc-auditor` installs to `/opt/cinc-auditor` and needs sudo. That is inherent to the package: an omnibus build links that prefix into its interpreter's library paths and `$LOAD_PATH`, so a copy unpacked into `.bin/` cannot run.

The `gcp-cis` profile pins the [GCP CIS 4.0 benchmark](https://github.com/GoogleCloudPlatform/inspec-gcp-cis-benchmark) to a commit. Its tagged releases are years behind the default branch, so a tag would pin a benchmark several major versions out of date.

### Authentication

Authentication uses Application Default Credentials:

```bash
gcloud auth application-default login
```

recon passes the project id and never handles the credentials itself.

### What is recorded

Only failed and errored controls become findings — a benchmark produces a few hundred results, most of which pass. Passes are still recorded on the [resources](/recon/guide/resources.md) they cover, so they resolve earlier failures. The complete report, passes included, is retained per account as `inspec-<project>.json` in the run's artifact directory.

## Prowler

Prowler's provider, compliance and check metadata is pinned as a shallow Git submodule at `third_party/prowler`. Initialise it after cloning:

```bash
git submodule update --init --depth 1 third_party/prowler
```

The matching CLI is built from the same upstream commit. Install it with `pipx` and a Python 3.10–3.13 interpreter:

```bash
pipx install "git+https://github.com/prowler-cloud/prowler.git@<pinned-commit>"
prowler --version
```

recon does not install Prowler itself — it must be on `PATH`. `reconctl engine get prowler` prints the exact install command with the pinned commit filled in. Use `pipx install --force` to replace an existing install.

When updating Prowler, move the submodule gitlink and the `pipx` install specification to the same reviewed commit, then regenerate and verify the derived check catalogue. The upstream version, gitlink and generated catalogue must stay in sync.

Providers, credentials and profiles are in the [prowler reference](/recon/reference/engines/prowler.md).

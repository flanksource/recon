> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# trivy

Finds vulnerabilities, secrets, misconfiguration and licences in container images, git repositories and directories. Every provider reads: an image is pulled, a repository is checked out or a directory is walked, and the analysis happens locally on what came back.

|                 |                                                                                              |
| --------------- | -------------------------------------------------------------------------------------------- |
| Kind            | Scan                                                                                         |
| Targets         | Provider contexts whose provider is `container-image`, `git-repository` or `filesystem`      |
| Install         | `reconctl engine install trivy` (checksummed GitHub release), or a `trivy` already on `PATH` |
| Version         | `>=0.58.0`                                                                                   |
| Default profile | `image-vulnerabilities`                                                                      |
| Reports passes  | No                                                                                           |
| Risk            | Always safe — nothing is sent to a running service                                           |
| Upstream        | [trivy.dev](https://trivy.dev/latest/docs/)                                                  |

## Targets

trivy scans [provider-context targets](/recon/guide/compliance.md#cloud-scopes-as-targets), one at a time. The target's `provider` names what it is, and its `arguments` say where to find it:

| Provider          | Arguments                                            | Notes                                                                                      |
| ----------------- | ---------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| `container-image` | `image`                                              | `name:tag` or `name@digest`. Pin a digest: a tag scanned twice can be two different images |
| `git-repository`  | `repository`, and one of `branch`, `commit` or `tag` | Only a commit makes a run reproducible                                                     |
| `filesystem`      | `path`                                               | Absolute path on the machine running recon. Relative paths are refused                     |

Registry, cloud and git credentials are read from the environment recon runs in. A trivy target that carries stored `credentials` is refused rather than scanned unauthenticated, so use `credentialMode=ambient`.

### Git repositories

trivy, [osv-scanner](/recon/reference/engines/osv-scanner.md) and [repomap](/recon/reference/engines/repomap.md) scan a checkout that recon makes and deletes. The history behind it is kept in `--git-cache-dir`, so the next scan of a repository fetches only what is new. Repositories of one GitHub or Azure DevOps organisation share their objects there. `reconctl serve` removes what no scan has used for a while, once a day.

recon asks for a repository without a login first. If that is refused, it signs in with:

- **`https` on github.com:** the token in `GITHUB_AUTH_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN` or `GH_AUTH_TOKEN`, and otherwise git's credential helper.
- **`https` elsewhere:** git's credential helper.
- **`ssh`:** the SSH agent and `~/.ssh/config`. The host must already be in `~/.ssh/known_hosts`, or in the file `SSH_KNOWN_HOSTS` names.

The rest of your git configuration, such as `url.insteadOf`, is not used. A clone URL that contains a password is refused, and a `commit` must be the full 40 characters.

```bash
reconctl target create kind=provider-context id=api-image provider=container-image credentialMode=ambient \
    class=prod 'arguments={"image":"registry.example.com/api@sha256:<digest>"}'
reconctl scan --engine trivy --id api-image
```

The profile's `provider` must match the target's. A run whose profile is for `container-image` refuses a `git-repository` target rather than guessing.

## Profiles

| Profile                       | Provider          | What it runs                                                                                                                                                                                                         |
| ----------------------------- | ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `image-vulnerabilities`       | `container-image` | Known vulnerabilities and embedded secrets, fixable and at least medium. OS and library packages. 10-minute timeout                                                                                                  |
| `image-full`                  | `container-image` | Everything at every severity: vulnerabilities fixed or not, secrets, misconfiguration in the image configuration, and full licence detection. 30-minute timeout. For investigating one image, not sweeping an estate |
| `repository-dependencies`     | `git-repository`  | Known vulnerabilities in the packages a repository declares, at every severity. What the source pulls in, not what ships                                                                                             |
| `repository-secrets`          | `git-repository`  | Committed secrets and insecure infrastructure-as-code. Deliberately not a vulnerability scan: the image built from a repository is what ships                                                                        |
| `filesystem-misconfiguration` | `filesystem`      | Insecure infrastructure-as-code and committed secrets in a directory already on disk                                                                                                                                 |

## Options

| Section                       | Keys                                                                                                                                                                                                     |
| ----------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Image (container images only) | `image-src` (`docker`, `containerd`, `podman`, `remote`), `platform`, `image-config-scanners`, `removed-pkgs`                                                                                            |
| Scan                          | `scanners` (`vuln`, `misconfig`, `secret`, `license`; required), `severity`, `pkg-types` (`os`, `library`), `detection-priority` (`precise`, `comprehensive`), `offline-scan`, `skip-dirs`, `skip-files` |
| Vulnerabilities               | `ignore-unfixed`, `ignore-status`                                                                                                                                                                        |
| Misconfiguration              | `misconfig-scanners` (`dockerfile`, `kubernetes`, `helm`, `terraform`, `cloudformation`, `azure-arm`, `ansible`, …), `include-non-failures`                                                              |
| Licenses                      | `license-full`, `ignored-licenses`                                                                                                                                                                       |
| Databases                     | `skip-db-update`, `skip-java-db-update`, `skip-check-update`, `db-repository`, `checks-bundle-repository`                                                                                                |
| Execution                     | `timeout` (Go duration; trivy's own default of 5m is too short for a large image), `parallel`                                                                                                            |

`scanners` is required rather than defaulted: what a scan looked for is the first thing anyone reading its findings needs to know.

## What it records

- **Findings** — one per vulnerability, secret, misconfiguration or licence issue, as OCSF Detection Findings.
- **Resources** — the scanned artifact (image, repository or path) as a resource of kind `artifact`, scoped to the target.

trivy's passes are not recorded per check, so its finding states never resolve from silence.

## Muting

A mute rule that names exactly one row and scopes no targets or resources becomes an entry in a generated `.trivyignore`, so the check is never reported. Every other rule is applied to the results.

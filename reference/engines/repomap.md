> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# repomap

Follows a repository to what it runs on. It finds the container images named in Dockerfiles and Kubernetes manifests and scans them, which [trivy](/recon/reference/engines/trivy.md) does only for an image a target names. For an open Dependabot alert on a Go module, it says what imports the module and which version to move to.

|                 |                                                                                                                                                  |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| Kind            | Scan                                                                                                                                             |
| Targets         | Provider contexts whose provider is `git-repository`                                                                                             |
| Install         | `reconctl engine install repomap` (checksummed GitHub release), or a `repomap` already on `PATH`. Needs `git`, and what the chosen scanners need |
| Version         | `>=0.7.0`                                                                                                                                        |
| Default profile | `deployed-images`                                                                                                                                |
| Reports passes  | Only for an image it scanned and found clean                                                                                                     |
| Risk            | Always safe. The repository is only read. Images are read from their registries                                                                  |
| Upstream        | [github.com/flanksource/repomap](https://github.com/flanksource/repomap)                                                                         |

## Targets

The same `git-repository` targets [osv-scanner](/recon/reference/engines/osv-scanner.md) and [scorecard](/recon/reference/engines/scorecard.md) scan. recon checks the revision out, reads it, and deletes the checkout. See [how repositories are checked out](/recon/reference/engines/trivy.md#git-repositories) for private ones.

```bash
reconctl engine install repomap trivy
reconctl target create kind=provider-context id=acme-api provider=git-repository credentialMode=ambient \
    class=public 'arguments={"repository":"https://github.com/acme/api"}'
reconctl scan --engine repomap --id acme-api
```

## Options

`scanners` says what to look for. At least one is required.

| Scanner        | What it does                                                                                                                                                                  | What it needs                                                                                          |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `images`       | Scans every image in a Dockerfile `FROM`, or in a container of a Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, Job or CronJob, and looks for a newer tag that fixes it | `trivy`, and registry credentials in the Docker configuration for private images                       |
| `dependencies` | Reads the open Dependabot alerts on Go modules, checks them against this revision, and explains each one                                                                      | A GitHub repository, `go`, and a token in `GITHUB_TOKEN` or `GH_TOKEN` that may read Dependabot alerts |

Everything a scanner needs is checked before the repository is fetched. The `trivy` it uses is the one beside `repomap`, where `reconctl engine install` puts both, and otherwise the one on `PATH`.

The built-in profiles are `deployed-images`, which runs `images`, and `go-dependency-fixes`, which runs `dependencies`.

## What it records

**Images.** One finding per vulnerable image, however many files use it, because the fix is one new tag. Its check is `vulnerable-image/<name>`, without the tag, and its severity is that of the worst vulnerability. The description lists every CVE and every place the image is used. The CVEs are not reported one by one: the same CVE in a base image and in the repository's `go.mod` are two problems with two fixes, and [`reconctl vulnerability list`](/recon/guide/resources.md#one-vulnerability-several-engines) would show them as one. To list an image's CVEs separately, scan it with trivy as a `container-image` target.

**Dependencies.** One finding per advisory and module, filed under the CVE, else the GHSA, with the other id as an `alias:` tag, so it joins what other engines report about the same advisory. An alert already fixed in the revision that was scanned is not reported. An import chain shows that a package is imported, not that the vulnerable function is called.

An outdated dependency or image with no known vulnerability is not a finding.

## What it could not check

An image that cannot be pulled, a base image set by a build argument with no default, and a manifest that is not valid YAML, such as a Helm template, are counted as errors on the scan and named in its log. They are neither findings nor passes.

A dependency that could not be checked is counted and named the same way, and that scan then treats none of the repository's advisories as fixed.

The scan fails when none of the images could be scanned, or none of the dependencies could be checked, such as with a token that may not read Dependabot alerts.

An image finding is resolved by a later scan that finds every use of that image clean. If the image is removed from the repository instead, the finding stays open and is no longer updated.

## What it does not cover

- Images set in the `values` of a Flux `HelmRelease` or in a Helm chart.
- npm and pnpm alerts. For those repomap runs the package manager inside the checkout, where npm sends the GitHub token to a registry if the repository's own `.npmrc` asks it to.
- GitHub Actions on mutable refs, which [scorecard](/recon/reference/engines/scorecard.md) reports.

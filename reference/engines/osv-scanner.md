> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# osv-scanner

Checks every dependency a repository's lockfiles and manifests pin against the [OSV](https://osv.dev) database. It answers the question [trivy](/recon/reference/engines/trivy.md)'s `vuln` scanner answers, from different data: each knows advisories the other does not.

|                 |                                                                                                                        |
| --------------- | ---------------------------------------------------------------------------------------------------------------------- |
| Kind            | Scan                                                                                                                   |
| Targets         | Provider contexts whose provider is `git-repository`                                                                   |
| Install         | `reconctl engine install osv-scanner` (checksummed GitHub release), or an `osv-scanner` already on `PATH`. Needs `git` |
| Version         | `>=2.0.0`                                                                                                              |
| Default profile | `repository-dependencies`                                                                                              |
| Reports passes  | No                                                                                                                     |
| Risk            | Always safe. Package names, versions and advisory ids are sent to osv.dev                                              |
| Upstream        | [google.github.io/osv-scanner](https://google.github.io/osv-scanner/)                                                  |

## Targets

The same `git-repository` targets trivy and [scorecard](/recon/reference/engines/scorecard.md) scan, so one target serves all three. recon checks the revision out, scans it, and deletes the checkout. See [how repositories are checked out](/recon/reference/engines/trivy.md#git-repositories) for private ones.

```bash
reconctl target create kind=provider-context id=acme-api provider=git-repository credentialMode=ambient \
    class=public 'arguments={"repository":"https://github.com/acme/api"}'
reconctl scan --engine osv-scanner --id acme-api
```

An `osv-scanner.toml` in the repository is honoured, so vulnerabilities its owners ignore there are not reported.

## Options

| Key          | What it does                                                                                              |
| ------------ | --------------------------------------------------------------------------------------------------------- |
| `exclude`    | Directories not to read: a name, `g:<glob>` or `r:<regex>`                                                |
| `no-resolve` | Read only declared dependencies, without resolving the transitive ones of manifests that have no lockfile |

## What it records

One finding per advisory and package, filed under the CVE, else the GHSA, else the OSV id. Every other id is kept as an `alias:` tag, which is how [`reconctl vulnerability list`](/recon/guide/resources.md#one-vulnerability-several-engines) recognises the same advisory from another engine.

### Severity

The severity is the first of these that exists, and the `severity-source:` tag says which:

| Tag                        | Where it is from                                                                                                                                |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `severity-source:advisory` | The rating the advisory's own database gave it                                                                                                  |
| `severity-source:cvss`     | The CVSS score osv-scanner computed for the advisory, or the score of its CVSS vectors                                                          |
| `severity-source:GHSA-…`   | The rating or CVSS score in the GitHub record of the same advisory, else its CVE record, else its Bitnami record, looked up in OSV's public API |

When several engines report one vulnerability, the merged row shows the worst rating, except that a Bitnami rating counts only if no other engine rated it.

The lookup is there because some databases, Go's among them, publish no severity. Only the advisory's id is sent. An advisory nobody has rated is `unknown`, not low, and so is one whose lookup failed or whose CVSS vector cannot be read. The run log says how many stay unknown, and a failed lookup does not fail the scan.

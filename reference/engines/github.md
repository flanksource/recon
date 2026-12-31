> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# github

Reads the security alerts GitHub itself keeps: vulnerable dependencies from Dependabot, results that CodeQL and other tools sent to code scanning, and credentials that secret scanning found.

It does not clone or examine the code. An alert that was fixed or dismissed on GitHub is not reported, and an earlier finding for it is closed.

|                 |                                                                                            |
| --------------- | ------------------------------------------------------------------------------------------ |
| Kind            | Scan                                                                                       |
| Targets         | Provider contexts whose provider is `git-repository`, on github.com, on the default branch |
| Install         | Nothing to install. The engine is part of recon                                            |
| Default profile | `security-alerts`                                                                          |
| Reports passes  | No, only what GitHub has marked as fixed                                                   |
| Risk            | Always safe. Alerts are read through the GitHub API                                        |
| Upstream        | [GitHub code security](https://docs.github.com/en/code-security)                           |

## Credentials

A token is required, and the scan is refused before any request without one. It is read from the first of `GITHUB_AUTH_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN` and `GH_AUTH_TOKEN` that is set in the environment recon runs in. If that variable holds several tokens separated by commas, the first is used. A GitHub App key in `GITHUB_APP_KEY_PATH` is not supported: set an installation token instead.

| Token        | What it needs                                                                                                                                             |
| ------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Fine-grained | Read access to **Dependabot alerts**, **Code scanning alerts** and **Secret scanning alerts** on the repository. **Metadata** read is included with these |
| Classic      | `security_events`, or `repo` for a private repository                                                                                                     |

The token's owner must also be allowed to see the alerts. Leave a type out of `alerts` if the token should not read it.

## Targets

The repository is named by an `https://github.com/owner/name` or `git@github.com:owner/name` URL. Other hosts, including GitHub Enterprise Server, are refused, and so is a URL that carries a password.

Alerts describe the default branch, so a target that names a `tag`, a `commit` or any other `branch` is refused.

## Options

| Key      | What it does                                                                                    |
| -------- | ----------------------------------------------------------------------------------------------- |
| `alerts` | Read only these alerts: `dependabot`, `code-scanning`, `secret-scanning`. Empty reads all three |

## What it records

Only open alerts are findings. See [closed alerts](#closed-alerts) for the rest.

| Alert           | Filed under                                                                                                                                         | Severity                                                                                                                       |
| --------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| Dependabot      | The CVE, or the GHSA when there is none. Other ids are aliases, so an advisory that Trivy or OSV-Scanner also reports is shown as one vulnerability | The advisory's                                                                                                                 |
| Code scanning   | The tool and the rule, such as `CodeQL/js/xss`                                                                                                      | The rule's security severity. A rule without one uses its level: `error` is high, `warning` medium, `note` low and `none` info |
| Secret scanning | `secret-scanning/` and the secret type                                                                                                              | Always high, because GitHub does not rate secrets                                                                              |

A Dependabot advisory that is open in several manifests is one finding for each, with its package, manifest and vulnerable versions. GitHub reports the range of versions that is affected, not the version that is installed.

A secret scanning finding links to the alert and its locations, and says whether the credential is still active and whether push protection was bypassed. The secret itself is never stored: GitHub is asked to leave it out, and it is dropped if it is sent anyway.

OpenSSF Scorecard can upload its results to code scanning. Those alerts are skipped and counted in the log, because the [scorecard](/recon/reference/engines/scorecard.md) engine reports them.

## Closed alerts

Alerts closed in the last year are read too, so that an earlier finding does not stay open after GitHub has closed it. Alerts closed longer ago are left out, to limit the requests and the history recon stores.

| On GitHub                                                                                                              | In recon                                                                             |
| ---------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Fixed, or a secret resolved as revoked                                                                                 | Resolved                                                                             |
| Dismissed by a person, or a secret resolved for any other reason, such as a false positive, won't fix or used in tests | Muted                                                                                |
| Dismissed automatically by a Dependabot rule                                                                           | Not reported by this engine, and not muted: another engine's report of it stays open |

Several alerts can share one check: an advisory in two manifests, a rule that matches in two files, or two secrets of one type. The check stays open while any of them is open, and is muted if any of the rest was dismissed.

A vulnerability a person dismissed on GitHub is shown as muted even if another engine still reports it, because recon shows one row for both.

If a finding was closed more than a year before the next scan, it is not closed this way.

## When a type does not run

If GitHub says a feature is turned off for the repository, or that no code scanning results were ever uploaded, that type did not run. It is logged and counted as an error in the run's statistics, not as a clean result, and its earlier findings are left as they were. GitHub sometimes gives the same "not found" answer when the token lacks access, and the log shows its wording.

The run fails when:

- The token is refused. The message names the permission it needs.
- A list stops part way.
- A rate limit lasts more than two minutes, or does not lift after three waits.
- No type ran on a repository.

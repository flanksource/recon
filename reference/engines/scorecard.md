> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# scorecard

Runs [OpenSSF Scorecard](https://scorecard.dev/): whether changes are reviewed, workflows hold more permission than they need, dependencies are pinned and releases are signed.

|                   |                                                                                                                   |
| ----------------- | ----------------------------------------------------------------------------------------------------------------- |
| Kind              | Scan                                                                                                              |
| Targets           | Provider contexts whose provider is `git-repository`, on the default branch or at a `commit`                      |
| Install           | `reconctl engine install scorecard` (checksummed GitHub release), or a `scorecard` already on `PATH`              |
| Version           | `>=5.0.0`                                                                                                         |
| Built-in profiles | `all-checks` (default), `published-score`                                                                         |
| Reports passes    | Yes                                                                                                               |
| Risk              | Always safe. The repository and its settings are read through the GitHub API, or from OpenSSF's published results |
| Upstream          | [scorecard.dev](https://scorecard.dev/)                                                                           |

## Credentials

Scoring a repository yourself (`source: local`) reads GitHub's API, so a token is required: set `GITHUB_AUTH_TOKEN` in the environment recon runs in. Without one the scan is refused rather than run into the anonymous rate limit.

A target that names a `branch` or `tag` is refused, because Scorecard cannot score one.

## Published results

OpenSSF scores many public GitHub repositories itself and publishes the results. `source: published`, or the `published-score` profile, reads that result instead of running Scorecard. It needs no token, and Scorecard does not have to be installed.

```bash
reconctl scan --engine scorecard --profile published-score --id acme-api
```

- A published result can be days old. Its date and commit are in the run log and on each finding.
- It usually leaves out some checks. The run log names them, and they count as checks that did not run.
- A target that names a full 40-character `commit` gets the result for that commit. One that names a `branch`, a `tag` or a shortened commit is refused, because a result cannot be matched to it.
- A repository OpenSSF has not assessed is an error that says so. Names are matched with their exact capitals.

The two sources never stand in for each other: a local run that fails is a failed run. They do share one history per repository, so a check that passes in an older published result resolves a finding from an earlier local run.

## Options

| Key      | What it does                                                                                |
| -------- | ------------------------------------------------------------------------------------------- |
| `source` | `local` (the default) runs Scorecard. `published` reads the result OpenSSF already computed |
| `checks` | Run only these checks. Empty runs all of them except `Webhooks`                             |

`Webhooks` checks that the repository's webhooks have a secret. It is experimental in Scorecard, so it runs only when it is named, and it needs a token that may read the repository's webhooks. Published results do not include it.

## What it records

Each check scores out of ten. Ten is a pass, which resolves an earlier finding; anything lower is a finding, at the severity Scorecard's documentation gives that check. A check Scorecard could not evaluate is neither.

Each finding's evidence says which source, date and commit the score is from, and lists the details Scorecard gave, such as the file and line of an unpinned action. Warnings come first. At most 100 details or 32 KB are kept, and `omitted` counts the rest.

When a run covers several repositories and a check ran on only some of them, the run does not report a pass rate, and an open finding it does not mention stays open.

The scores themselves, passes included, are in the run's `scorecard-<target>.json` artifact.

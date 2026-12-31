> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# scorecard

Runs [OpenSSF Scorecard](https://scorecard.dev/): whether changes are reviewed, workflows hold more permission than they need, dependencies are pinned and releases are signed.

|                 |                                                                                                      |
| --------------- | ---------------------------------------------------------------------------------------------------- |
| Kind            | Scan                                                                                                 |
| Targets         | Provider contexts whose provider is `git-repository`, on the default branch or at a `commit`         |
| Install         | `reconctl engine install scorecard` (checksummed GitHub release), or a `scorecard` already on `PATH` |
| Version         | `>=5.0.0`                                                                                            |
| Default profile | `all-checks`                                                                                         |
| Reports passes  | Yes                                                                                                  |
| Risk            | Always safe. The repository and its settings are read through the GitHub API                         |
| Upstream        | [scorecard.dev](https://scorecard.dev/)                                                              |

## Credentials

Most checks read GitHub's API, so a token is required: set `GITHUB_AUTH_TOKEN` in the environment recon runs in. Without one the scan is refused rather than run into the anonymous rate limit.

A target that names a `branch` or `tag` is refused, because Scorecard cannot score one.

## Options

| Key      | What it does                                                                          |
| -------- | ------------------------------------------------------------------------------------- |
| `checks` | Run only these checks. Empty runs all of them, which is what an aggregate score needs |

## What it records

Each check scores out of ten. Ten is a pass, which resolves an earlier finding; anything lower is a finding, at the severity Scorecard's documentation gives that check. A check Scorecard could not evaluate is neither.

The scores themselves, passes included, are in the run's `scorecard-<target>.json` artifact.

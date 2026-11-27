---
title: Syncing to Mission Control
description: Push resources and current finding states to Mission Control as stable insights attached to the right config item.
---

# Syncing to Mission Control

Resources and current finding states can be synced to Mission Control, where each resource and check pair becomes one stable **insight** (`config_analysis`) attached to the config item it is about.

```bash
faro auth login --server https://mission-control.example.com
reconctl finding sync --status open --dry-run
reconctl finding sync --status open
reconctl resource sync --provider gcp --account example-project --dry-run
```

## Credentials

The credential is faro's — there is no server or token flag, and `--context` picks between configured servers. The endpoint requires the `agent-push` permission, which Mission Control grants to the `admin` and `agent` roles only. `faro whoami` shows what the current context holds.

## Resolving config items

Each state is resolved against the catalog rather than given a config item of recon's own. The ladder, in order:

1. The resource's typed `externalIds`
2. Its parent account's typed identity
3. The target's cluster
4. The target itself

A state that only matches one of the scope rungs is **rolled up** — recorded against the cluster or account containing it. A state that matches nothing is reported, not synced. One that matches several items is offered as a choice rather than guessed: an insight attached to the wrong resource is worse than one that is missing and accounted for.

`--dry-run` reports the same coverage a real sync would achieve.

## Status filters

Finding sync defaults to `open` and `manual` states. `--status resolved` and `--status muted` include lifecycle updates, so fixed and accepted findings close their insights. `--unresolved=error` refuses to push anything unless every selected state resolves.

## Identities more than one config item carries

A rung that matches several config items is not a miss — the identity is right, and the catalog holds several things wearing it, which is what a second scrape of the same estate produces. Nothing is attached by rule in that case: the preflight reports the identity, every config item that carried it, and the root item containing them.

```text
reconctl finding sync --status open --dry-run
# workload-prod-eu-02 — 412 states (web-1, web-2, …)
#     eb6a8af6-…  workload-prod-eu-02  GCP::Project
#     03525cee-…  workload-prod-eu-02  Kubernetes::Cluster
#     9f0c1d22-…  acme-root            GCP::Organization  [contains the matches]  [root]
#     choose with --config workload-prod-eu-02=<config-id>
```

```bash
reconctl finding sync --status open --config workload-prod-eu-02=<config-id>
```

A sync that pushes writes the choice onto every resource it decided (`resources.config_id`), so the question is asked once. Later syncs attach those resources straight to the chosen item without walking the ladder. A re-scan never clears the choice — only another choice, or `--repin`, which ignores what is remembered and resolves everything from the catalog again. A chosen config item that has since been deleted upstream is reported as unresolved rather than pushed against a dangling id.

## Following a sync

A sync spends its time in the catalog, one lookup per distinct identity, so it runs as a task. `reconctl` draws a progress bar and running tally, and the browser follows the same run through `/api/v1/tasks`. A run that left states unresolved or undecided finishes as a warning rather than clean.

Syncing twice does not duplicate: an insight's identity is derived from the config item, the resource's provider, scope and uid, the engine and the check id, so later runs update the same row and its `first_observed` survives.

The Resources and Findings tabs expose a preview-first **Sync insights** action, where each undecided identity is a choice and the projected count updates as choices are made. The API exposes `POST /api/v1/resource/sync` and `POST /api/v1/finding/sync`.

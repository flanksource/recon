> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Resources and finding states

A **resource** is one thing a scan examined — a bucket, a firewall rule, a container image, an endpoint — recorded whatever the verdict.

Recording passes is the point. A Prowler report of 190 check results may describe 94 distinct resources, and only the 40 or so that failed would otherwise leave any trace. Without resources, "is this bucket clean?" has no answer: a clean resource and one nobody ever examined look the same.

```bash
reconctl resource list --provider gcp
reconctl resource list --account example-project --service storage
reconctl resource list --type '!*/Bucket'          # everything except buckets
reconctl resource list --status unchecked          # nothing has reported a verdict
reconctl resource get gcp/example-project/router-1
reconctl finding list --resource <id>              # the evidence behind one resource
```

## Identity

A resource is identified by `(provider, account, uid)`.

- The **account** is part of the key because a uid is not unique without it — `default` is a VPC in every project.
- The **type** is not part of the key, because Prowler types an account's own pseudo-resources with whichever service each check belongs to, which would split one project into several rows.

Resources are never deleted. When a run that covered the same account, checks and resource types no longer sees one, it is marked `absent` and the UI shows **last seen**. Whether it was decommissioned or an API call failed is a judgement recon does not make.

## Open and resolved

Because passing checks are recorded, recon can say which findings a later run **fixed**. `finding_states` holds one row per (resource, engine, check) with its current status:

| Status     | Meaning                                                                                                |
| ---------- | ------------------------------------------------------------------------------------------------------ |
| `open`     | The check failed the last time it ran                                                                  |
| `resolved` | `passed` (it ran again and passed), `resource-absent`, or `not-reported`                               |
| `muted`    | A rule accepts it, naming the rule — an accepted problem is visibly accepted rather than looking clean |
| `manual`   | The verdict is a human's to make                                                                       |

```bash
reconctl finding-state list --status open
```

### When silence counts

Only `passed` is a fact. `resource-absent` and `not-reported` are inferences from a covering run's silence, and a run may only draw them when it **finished** and its engine **reports passes**:

- **Prowler, InSpec and Scorecard** report passes, so their findings resolve.
- **nuclei, Trivy and OSV-Scanner** do not — a template that matched nothing did not pass — so their findings stay open with an ageing **last seen** rather than quietly resolving.

A cancelled or failed run resolves nothing from silence, but the passes it did record still count: cutting a run short truncates what it said; it does not falsify it.

### One vulnerability, several engines

Finding states keep engines apart, so a CVE that trivy and osv-scanner both report is two states. `vulnerability` merges them:

```bash
reconctl vulnerability list --target acme-api
```

States on one resource are the same vulnerability when they share any id: a CVE, GHSA or OSV id, directly or through another engine that knows both. The merged row has the worst severity, the earliest first seen, every engine and package, and an id that does not change when another engine starts reporting it.

It is **open** while the latest finished run of any engine that found it still reports it. trivy and osv-scanner report no passes, so their own states never resolve; here a later run of the same profile that no longer reports the advisory counts as an answer. A mute on any of the states mutes the vulnerability.

## Mission Control identity

Each resource carries the identity Mission Control's catalog would hold the same thing under — `configType` (for example `GCP::Bucket`) and `externalIds` — generated from config-db's conventions by `hack/gen-configdb-identity`, which has a `--check` drift mode. recon only ever resolves against these; it never creates config items. Where a provider has no mapping the fields are empty and resolution falls back to the scope ladder described in [Mission Control](/recon/guide/mission-control.md).

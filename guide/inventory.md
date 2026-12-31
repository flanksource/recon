> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Inventory and targets

The inventory is the single source of truth for what recon discovers and scans. Each entry is a **target** with an immutable identity and one of two kinds:

- **`host`** (the default) — something on the network with an address and ports, identified by its hostname or IP. Discovery, probes and endpoint-driven scans work on these.
- **`provider-context`** — one explicitly configured scope for a provider scanner, such as a cloud account, project, organisation or repository, identified by its `id`. See [Compliance benchmarks](/recon/guide/compliance.md#cloud-scopes-as-targets).

Kind says what a target is; [class](#target-classes) says how exposed it is. A provider context can be production or a sandbox exactly as a host can.

## Curated and observed fields

A target document carries two kinds of field:

- **Curated** — owned by operators: `class`, `app`, `cluster`, `source`, `profiles`, `ports`, `tags`, `notes`, and `reason` (for deactivated targets).
- **Machine-owned** — written by discovery and scanning: `observed`, `network`, `http`, `tech`, `tls`, and `scan`. These are read-only in the UI and must not be edited by hand.

Discovery refreshes the observed sections and creates new identities as `unclassified` with the `safe` profile, so they are visible immediately without overwriting curated fields on targets that already exist. Clean scans update `last_scan` and `last_findings` on the same document.

:::warning
`reconctl target update` replaces the whole curated projection. Read the target first with `reconctl target get <host>` and carry forward every curated field you are not changing.
:::

## Target classes

| Class          | Meaning                                                              | In default scan |
| -------------- | -------------------------------------------------------------------- | :-------------: |
| `public`       | Marketing and documentation sites; some proxy to third-party origins |       yes       |
| `prod`         | Production applications and control-plane endpoints                  |   no (opt-in)   |
| `non-prod`     | Beta, demo and sandbox environments                                  |       yes       |
| `internal`     | Private endpoints reachable only over a private network              |        no       |
| `unclassified` | Newly discovered identity awaiting review                            |    safe only    |
| `deactivated`  | Retired but kept for subdomain-takeover coverage                     |  takeover only  |

## Tags and selectors

Every target carries free-form `tags` used for filtering and bulk selection. Discovery and scan accept a label selector over the inventory:

```bash
reconctl target list --class unclassified
reconctl target list --kind provider-context
reconctl scan --selector 'env=prod,tier in (frontend,api)' --profile safe
```

Explicit `--host`, `--domain` and `--cidr` inputs can be combined with each other, but not with `--selector` or other inventory filters.

## Managing targets

```bash
reconctl target create host=api.example.com class=prod app=api profiles=safe ports=443 tags=api,prod
reconctl target get api.example.com
reconctl target update api.example.com class=prod app=api cluster=prod source=path/to/config \
    profiles=safe ports=443 tags=api,prod notes='Production API'
reconctl target import <path>
```

List fields take comma-separated values. A `deactivated` target needs a `reason`; every other class must omit it.

## Classifying new targets

When discovery surfaces `unclassified` hosts:

1. Inspect the host with `reconctl target get <host>` and the discovery run with `reconctl discover get <run-id>` to see which engines observed it.
2. Find its owner in the authoritative infrastructure configuration and record that path as `source`.
3. Classify beta and demo hosts as `non-prod`, production apps and control planes as `prod`, private endpoints as `internal`, and marketing, documentation or third-party origins as `public` — the last with only the `safe` profile.
4. Retire a host as `deactivated` only after confirming retirement in configuration, not because one discovery run missed it. Check current reachability with `reconctl ping <host>`.

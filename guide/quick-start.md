> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Quick start

This walkthrough takes you from an empty inventory to a scanned target with its findings triaged. Every step can be done in the admin UI or with `reconctl`; pick a tab once and the rest of the page follows your choice.

The screens below are redrawn from the admin app with sample data, so you can click through them here. Hostnames use `example.com`.

## Before you start

You need a running recon and the engines it will call. If you are building recon from source, follow [Development setup](/recon/guide/contributing.md) first.

**UI**

Start the server and open it in a browser:

```bash
reconctl serve
```

The UI is at `http://localhost:8280`. It talks to the same API the CLI uses, so anything you do in one shows up in the other.

**CLI**

Check which engines are installed and fetch the nuclei templates:

```bash
reconctl engine list --installed
reconctl engine templates update
```

With no `--db-url` or `RECON_DB_URL`, `reconctl` starts an embedded Postgres, so there is nothing else to set up.

:::warning
Only scan hosts you own or are authorised to test. Stay on the `safe` profile until you have read [Safety notes](/recon/guide/safety.md).
:::

## 1. Add a target

A target is one host or cloud scope. Its **class** says how exposed it is and decides which scans include it by default.

**UI**


Click **Add target**, enter `app.example.com`, choose class `non-prod` and profile `safe`, and save.

**CLI**

```bash
reconctl target create host=app.example.com class=non-prod profiles=safe tags=app
reconctl target get app.example.com
```

List fields such as `tags` and `profiles` take comma-separated values.

See [Inventory and targets](/recon/guide/inventory.md) for classes, tags and the fields discovery owns.

## 2. Discover what it exposes

Discovery resolves DNS, finds open ports and probes HTTP, and writes what it saw onto the target. It also finds hosts you did not know about: they arrive as `unclassified`.

**UI**

On the **Inventory** tab, click **Discover targets** and choose the host or domain. When it finishes, filter by **unclassified** to review anything new.

**CLI**

```bash
reconctl discover --host app.example.com
reconctl discover --domain example.com          # whole domain, finds new hosts
reconctl target list --class unclassified
```

## 3. Run a safe scan

The `safe` nuclei profile checks TLS, headers, cookies, redirects and exposed services without fuzzing or brute force.

**UI**

Select the target on the **Inventory** tab and click **Scan**, then choose engine `nuclei` and profile `safe`. Progress streams into the page, and the run opens on the **Scans** tab when it finishes.


Click a run on the left to see its findings.

**CLI**

```bash
reconctl scan --host app.example.com --profile safe
reconctl scan list --since 24h
reconctl finding list --scan <run-id>
```

`scan` runs discovery first and stops if discovery fails. Add `--json` to any command for machine-readable output.

See [Scanning](/recon/guide/scanning.md) for engines, artifacts and reports.

## 4. See what is still open

Findings are history: what one run reported. **Finding states** are the present: for each resource and check, whether the problem is still open, was fixed, or was accepted.

**UI**

**CLI**

```bash
reconctl finding-state list                       # open by default
reconctl finding-state list --status resolved
reconctl resource list --status failing
```

nuclei never reports passes, so its findings stay open with an ageing **last seen** rather than resolving. Prowler and InSpec do report passes. See [Resources and finding states](/recon/guide/resources.md).

## 5. Accept a finding with a mute rule

Some findings are understood and accepted. A mute rule drops them from future runs and marks their state `muted`, so they stop showing as open without looking clean.

**UI**


Click **What would this hide?** in the redrawn form above to see the preview step.

**CLI**

```bash
reconctl mute create name=accepted-open-redirect templates=open-redirect engines=nuclei \
    targets=app.example.com comment='Redirect target is allow-listed server-side'
reconctl mute preview accepted-open-redirect
```

To mute from an existing finding instead, use `reconctl finding mute <finding-id>`.

Preview every rule before relying on it: a muted finding is dropped, not marked, so the preview is the only way to see what a rule removes. See [Muting findings](/recon/guide/muting.md).

## Next steps

- [Compliance benchmarks](/recon/guide/compliance.md) — add a cloud project and run Prowler or CIS benchmarks against it.
- [Syncing to Mission Control](/recon/guide/mission-control.md) — push current finding states as insights.
- [CLI reference](/recon/reference/cli.md) — every command and filter.

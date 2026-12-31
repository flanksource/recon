> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Admin app

`reconctl serve` serves a React admin UI and the REST API on the same port (default `8280`).

```bash
reconctl serve
reconctl serve --host 0.0.0.0 --port 8040
reconctl serve --dev          # proxy a Vite dev server for UI development
```

`--dev` serves the interface from a Vite dev server on a free port instead of the embedded build, so source changes appear without rebuilding. The Procfile's `dev` entry runs exactly that.

## Tabs

### Inventory

Filter and bulk-edit targets by kind and class, or open `/inventory/:host` for a preview-first detail page. Edit mode is driven by the target JSON Schema; host identity and machine-owned observation fields remain read-only.

**Discover targets** runs NS and MX resolution, subfinder, Naabu and httpx. Newly observed identities are added as `unclassified` with the `safe` profile.

### Scans

Browse every run with a per-run severity breakdown and drill into its findings, grouped by result type with the affected domains on each group header. Expand a finding for remediation, references, a reproduce `curl` command and the raw request.

The **Execution** tab adds what the run put on the wire — requests, responses, bytes, and breakdowns by status code, protocol, error kind and detected WAF — alongside a link to every file in the run's artifact directory.

### Resources

Every resource any scan has examined, with its current finding states. Includes the preview-first **Sync insights** action described in [Mission Control](/recon/guide/mission-control.md).

### Profiles

Edit the Nuclei, Naabu and httpx profiles through a JSON Schema form backed by the upstream CLI options. Saves are type-checked.

### Mutes

The findings that have been accepted, and what each rule covers. The form refuses a rule that would match everything, and **What would this hide?** reports what a rule would have removed from runs that already finished. See [Muting findings](/recon/guide/muting.md).

## Developing the UI

The UI lives in `app/` and is a separate pnpm package:

```bash
task app:install
task app:dev       # Vite at localhost:5280
task app:test
task app:lint
task app:build     # embedded into reconctl by make build
```

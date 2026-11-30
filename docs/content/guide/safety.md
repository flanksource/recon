---
title: Safety notes
description: What is safe to scan, what is not, and what must never be committed.
---

# Safety notes

:::danger
Only scan infrastructure you own or are explicitly authorised to test. The `full` profile sends malicious payloads.
:::

- **Use `safe` against production.** It excludes fuzzing, DAST, brute force and denial-of-service templates and is rate-limited. `reconctl scan` refuses an intrusive configuration against production, public or unclassified targets unless it is given `--confirm`, and `task scan:full` refuses `prod`, `public` or `all` without `CONFIRM=yes`.
- **Never fuzz third-party origins.** Sites that proxy to a third-party host carry `profiles: [safe]` only.
- **Scan internal targets from outside.** `internal` endpoints should be reachable only over the private network. Scanning them is only meaningful from outside it — to confirm they stay private. A hit on a check such as `k8s-api-anonymous` from a machine already inside the network is expected, not a finding.
- **Never commit `results/`.** Scan output describes live infrastructure. It is gitignored for that reason.
- **Never hand-edit `.gen/`.** Rendered target lists are derived from the inventory; regenerate them with `task targets:render`.
- **Confirm the database before writing.** `reconctl` uses `RECON_DB_URL`, `--db-url`, or the embedded server. Check which one a session selects before changing production inventory.
- **Make scan traffic attributable.** The Taskfile's nuclei configurations send a recognisable `User-Agent` and `X-Flanksource-Scan` header. For `reconctl` scans, set `header` on the nuclei profile so scans can be told apart from real attacks in access logs; see [Profiles](./profiles#attributable-traffic).

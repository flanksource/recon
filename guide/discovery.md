> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Discovery

Discovery keeps the inventory current. It resolves names, finds open ports and probes HTTP services, then writes what it saw into the machine-owned sections of each target. Identities it has not seen before are created as `unclassified` with the `safe` profile.

## Running discovery

```bash
reconctl discover                                          # every configured zone
reconctl discover --domain example.com --profile default
reconctl discover --host api.example.com --cidr 192.0.2.0/24
reconctl discover --selector 'env=prod,tier in (frontend,api)'
reconctl discover list
reconctl discover get <run-id>
```

- With no input, discovery enumerates the configured zones (`reconctl zone list`).
- `--host`, `--domain` and `--cidr` can be combined, but not with `--selector` or other inventory filters.
- Cloud-scope targets (`kind: provider-context`) have no address or ports, so discovery and liveness probes skip them.

## Engines

| Engine      | What it does                                                                   |
| ----------- | ------------------------------------------------------------------------------ |
| `subfinder` | Passive subdomain enumeration from public sources, without touching the target |
| `dnsx`      | DNS resolution and record enumeration                                          |
| `naabu`     | Port scanning — which ports a host actually has open                           |
| `httpx`     | HTTP probing — status, title, server, technologies and TLS for each endpoint   |
| `tlsx`      | TLS certificate and configuration probing                                      |
| `katana`    | Web crawling — endpoints not linked from the root                              |

```bash
reconctl engine list --kind discovery
```

If an engine is not installed, discovery runs with reduced coverage; check `engine list` before relying on a result.

## Liveness

```bash
reconctl ping api.example.com
```

`ping` checks current HTTP reachability of a target without running a scan. Use it before deactivating a host that disappeared from a discovery run.

## Drift

Absence from one discovery run is not proof a host is retired. Confirm retirement in the authoritative infrastructure configuration, then set `class=deactivated` with a `reason`. Deactivated targets stay in the inventory for subdomain-takeover coverage — a dangling CNAME is exactly the risk a retired host leaves behind.

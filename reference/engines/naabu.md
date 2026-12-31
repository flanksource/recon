> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# naabu

Fast SYN/CONNECT port scanner. naabu turns hostnames into the endpoints — `host:port` pairs — that everything downstream probes and scans.

|                 |                                                                                    |
| --------------- | ---------------------------------------------------------------------------------- |
| Kind            | Discovery                                                                          |
| Accepts         | Hostnames                                                                          |
| Emits           | Endpoints                                                                          |
| Install         | `reconctl engine install naabu` (verified against naabu's published checksum file) |
| Version         | `>=2.6.1`                                                                          |
| Default profile | `default`                                                                          |
| Upstream        | [projectdiscovery/naabu](https://github.com/projectdiscovery/naabu)                |

## Default profile

Bounded port discovery: the top 100 ports at 250 packets per second, one retry, a 5-second timeout, and CDN addresses limited to ports 80 and 443. Deliberately conservative — this runs against live third-party infrastructure, and a broad scan of a shared CDN edge is both useless and rude.

```json
{ "top-ports": "100", "rate": 250, "exclude-cdn": true, "retries": 1, "timeout": "5s" }
```

## Options

| Section            | Keys                                                                                                                                                                                               |
| ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Ports & targets    | `port` (Ports), `top-ports` (Top ports), `exclude-ports` (Excluded ports), `ports-file` (Port files), `port-threshold` (Port threshold), `exclude-cdn` (Limit CDN scans), `display-cdn` (Show CDN) |
| Network & services | `scan-all-ips` (Scan every IP), `ip-version` (IP versions), `scan-type` (Scan type), `r` (Resolvers), `service-discovery` (Service discovery), `service-version` (Service versions)                |
| Performance        | `c` (Workers), `rate` (Packets per second), `retries`, `timeout`, `warm-up-time` (Warm-up time), `verify` (Verify ports)                                                                           |

The catalogue is generated from naabu's own flags; `reconctl engine get naabu` prints each with its description.

## What it contributes

The open ports for each host, which appear in the Inventory's open-ports column and feed httpx and tlsx.

```bash
reconctl discover --host app.example.com --engine naabu
reconctl discover --host app.example.com --override '{"naabu":{"top-ports":"1000"}}'
reconctl discover --cidr 192.0.2.0/24 --engine naabu
```

Widen `top-ports` with `--override` for one run rather than editing the profile: a full port sweep of an estate is a different operation from keeping the inventory current.

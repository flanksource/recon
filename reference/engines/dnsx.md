> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# dnsx

DNS resolution and record enumeration. dnsx tells recon where each hostname points, including the CNAMEs that turn into subdomain takeovers when the service behind them is deprovisioned.

|                 |                                                                   |
| --------------- | ----------------------------------------------------------------- |
| Kind            | Discovery                                                         |
| Accepts         | Hostnames                                                         |
| Emits           | Observations on the target                                        |
| Install         | `reconctl engine install dnsx`                                    |
| Version         | `>=1.3.0`                                                         |
| Default profile | `default`                                                         |
| Upstream        | [projectdiscovery/dnsx](https://github.com/projectdiscovery/dnsx) |

## Default profile

Resolution plus the records that point at other infrastructure. CNAME is not optional here: a CNAME to a deprovisioned third-party service is a subdomain takeover waiting to happen.

```json
{ "a": true, "aaaa": true, "cname": true, "threads": 50, "retry": 2 }
```

## Options

| Section     | Key          | Meaning                                 |
| ----------- | ------------ | --------------------------------------- |
| Records     | `a`          | Query IPv4 addresses                    |
|             | `aaaa`       | Query IPv6 addresses                    |
|             | `cname`      | Query canonical names                   |
|             | `ns`         | Query name servers                      |
|             | `mx`         | Query mail exchangers                   |
|             | `txt`        | Query text records                      |
|             | `soa`        | Query the start of authority            |
|             | `ptr`        | Query reverse records                   |
| Resolvers   | `resolver`   | Resolvers to query, in order            |
|             | `trace`      | Trace the delegation path from the root |
| Performance | `retry`      | Retries per query                       |
|             | `threads`    | Concurrent queries                      |
|             | `rate-limit` | Queries per second                      |

## What it contributes

The A, AAAA and CNAME answers for each host, written to the target's machine-owned network state. Keep CNAME on: it is the record a subdomain-takeover check needs once the service behind a retired host is gone.

```bash
reconctl discover --host app.example.com --engine dnsx
reconctl discover --host app.example.com --engine dnsx --override '{"dnsx":{"txt":true}}'
```

> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# subfinder

Passive subdomain enumeration. subfinder queries public sources — certificate transparency, passive DNS, search engines — rather than touching the targets, and is where new identities in the inventory come from.

|                 |                                                                             |
| --------------- | --------------------------------------------------------------------------- |
| Kind            | Discovery                                                                   |
| Accepts         | DNS zones (`reconctl zone list`, or `--domain`)                             |
| Emits           | Hostnames, which the rest of the sweep resolves and probes                  |
| Install         | `reconctl engine install subfinder`                                         |
| Version         | `>=2.15.0`                                                                  |
| Default profile | `default`                                                                   |
| Upstream        | [projectdiscovery/subfinder](https://github.com/projectdiscovery/subfinder) |

## Default profile

Bounded passive enumeration: a 10-second timeout per source and a 1-minute cap on the whole run. Without `max-time` a slow source can stall a discovery run indefinitely.

```json
{ "timeout": 10, "max-time": 1 }
```

## Options

| Section     | Key               | Meaning                                                    |
| ----------- | ----------------- | ---------------------------------------------------------- |
| Sources     | `sources`         | Restrict enumeration to the named sources                  |
|             | `exclude-sources` | Sources to skip                                            |
|             | `all`             | Query every source, including the slow ones                |
|             | `recursive`       | Use only sources that can enumerate subdomains recursively |
| Performance | `timeout`         | Seconds to wait before giving up on a source               |
|             | `max-time`        | Minutes before enumeration is cut short                    |
|             | `rate-limit`      | Maximum HTTP requests per second across all sources        |

## What it contributes

Each hostname subfinder reports is recorded with `source: subfinder`. A name not yet in the inventory is created as `unclassified` with the `safe` profile, ready for review.

```bash
reconctl zone create zone=example.com
reconctl discover --domain example.com --engine subfinder
reconctl target list --class unclassified
```

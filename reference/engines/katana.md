> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# katana

Web crawler. katana finds endpoints that are not linked from the root, so scans see more of an application than its front page.

|                 |                                                                                     |
| --------------- | ----------------------------------------------------------------------------------- |
| Kind            | Discovery                                                                           |
| Accepts         | Live origins — targets that already answered over HTTP, supplied from the inventory |
| Emits           | Endpoints                                                                           |
| Install         | `reconctl engine install katana`                                                    |
| Version         | `>=1.7.0`                                                                           |
| Default profile | `default`                                                                           |
| Upstream        | [projectdiscovery/katana](https://github.com/projectdiscovery/katana)               |

katana's input comes from the inventory rather than an earlier engine: it crawls origins that have already answered over HTTP, so it needs no predecessor in the chain.

## Default profile

Shallow, bounded crawl. Depth and duration are both capped: this fetches real pages from live services, and an unbounded crawl of a large site is indistinguishable from a load test.

```json
{
  "depth": 2, "field-scope": "rdn", "concurrency": 10, "rate-limit": 20,
  "timeout": 10, "crawl-duration": 60, "max-pages": 200
}
```

`field-scope: rdn` keeps the crawl on the target's registered domain.

## Options

| Section     | Key                | Meaning                                               |
| ----------- | ------------------ | ----------------------------------------------------- |
| Scope       | `depth`            | How many links deep to follow                         |
|             | `field-scope`      | What counts as in scope                               |
|             | `crawl-scope`      | Regular expressions a URL must match to be crawled    |
|             | `crawl-out-scope`  | Regular expressions that exclude a URL                |
|             | `no-scope`         | Crawl outside the target domain. Rarely what you want |
|             | `js-crawl`         | Parse JavaScript files for endpoints                  |
| Performance | `concurrency`      | Parallel fetches                                      |
|             | `parallelism`      | Hosts crawled at once                                 |
|             | `rate-limit`       | Requests per second                                   |
|             | `timeout`          | Seconds to wait for a response                        |
|             | `crawl-duration`   | Seconds before the crawl is cut short                 |
|             | `max-pages`        | Pages to fetch per host                               |
| Output      | `extension-filter` | File extensions to ignore                             |
|             | `match-regex`      | Only report URLs matching these expressions           |
|             | `filter-regex`     | Drop URLs matching these expressions                  |

Getting scope wrong is how a crawl ends up on somebody else's site, which is why `no-scope` is off and the default is the registered domain.

## What it contributes

Each URL found, with its method, status and title, becomes an endpoint for the rest of the sweep, so httpx probes it and endpoint-driven scans such as nuclei see it.

```bash
reconctl discover --selector 'tier=frontend' --engine katana
reconctl discover --host app.example.com --engine katana --override '{"katana":{"depth":3}}'
```

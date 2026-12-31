> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# nuclei

Template-driven vulnerability scanner. recon runs it against the endpoints discovery resolved from the selected hosts, so it answers _what an unauthenticated client can reach_.

|                 |                                                                                  |
| --------------- | -------------------------------------------------------------------------------- |
| Kind            | Scan                                                                             |
| Targets         | Endpoints (`host` targets, after discovery)                                      |
| Install         | Linked into `reconctl` — no binary to provision; the template corpus is separate |
| Default profile | `safe`                                                                           |
| Reports passes  | No — a template that matched nothing did not pass                                |
| Risk            | Safe, except when `dast` is enabled                                              |
| Upstream        | [projectdiscovery/nuclei](https://github.com/projectdiscovery/nuclei)            |

## Install the templates

nuclei is compiled into `reconctl`, so its version is whatever recon was built against. What can be missing or stale is the template corpus — and without it every scan matches nothing, which reads as a clean run rather than a broken install.

```bash
reconctl engine templates update
```

The corpus location is nuclei's own; set `NUCLEI_TEMPLATES_DIR` to read a pinned checkout instead.

## Selecting targets

nuclei scans the endpoints of `host` targets. A scan runs discovery first and stops if discovery fails.

```bash
reconctl scan --host app.example.com
reconctl scan --domain example.com --profile static
reconctl scan --selector 'env=prod' --profile safe
reconctl scan --class non-prod --profile app
```

## Profiles

| Profile  | What it runs                                                                                                                                                              |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `safe`   | Every non-intrusive template at severity low and above. Rate-limited to 50 requests per second, 25 hosts and 25 templates in parallel, one retry. Safe against production |
| `full`   | DAST fuzzing (`dast/` templates, `dast: true`) plus every severity and protocol. Sends attack payloads; intrusive                                                         |
| `static` | Static sites and anything behind a CDN: TLS, headers, cookies, CORS, redirects, subdomain takeover, exposed buckets                                                       |
| `dns`    | DNS only: SPF, DMARC, DNSSEC, zone transfers, dangling records. Sends no HTTP                                                                                             |
| `java`   | Spring and Spring Boot, Tomcat, JBoss, Jetty, Struts, Log4j, deserialisation, Actuator exposure                                                                           |
| `go`     | Go services and their usual infrastructure: Prometheus, Grafana, Consul, Vault, etcd, Traefik, MinIO                                                                      |
| `k8s`    | Exposed Kubernetes API servers and kubelets and what surrounds them                                                                                                       |
| `public` | What matters most on an internet-facing host, starting with known-exploited vulnerabilities                                                                               |
| `app`    | Web applications: admin panels, login pages, default credentials                                                                                                          |

The focused profiles inherit `safe`'s rate limits — narrowing the templates is not licence to hit a host harder. nuclei's own community profiles (`cves`, `kev`, `misconfigurations`, `subdomain-takeovers`, `wordpress`, `cloud`, `compliance`, and others) are imported from the templates release as well; `reconctl profile list --engine nuclei` lists them all.

Whatever a profile says, templates tagged `dos`, `fuzz`, `bruteforce` or `intrusive` never run.

## Options

Options are nuclei's own flags, grouped as the Profiles form shows them.

| Section             | Keys                                                                                                                                                                                                                                                                                     |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Templates           | `templates`, `workflows`, `new-templates`, `automatic-scan`, `code`, `file`, `enable-self-contained`, `enable-global-matchers`, `disable-unsigned-templates`, `no-strict-syntax`, `var`                                                                                                  |
| Filtering           | `tags`, `exclude-tags`, `include-tags`, `template-id`, `exclude-id`, `include-templates`, `exclude-templates`, `exclude-matchers`, `severity`, `exclude-severity`, `type`, `exclude-type`, `author`, `template-condition`                                                                |
| HTTP & network      | `follow-redirects`, `follow-host-redirects`, `max-redirects`, `disable-redirects`, `header`, `resolvers`, `system-resolvers`, `passive`, `force-http2`, `sni`, `client-cert`, `client-key`, `client-ca`, `tls-impersonate`, `restrict-local-network-access`, `interface`, `source-ip`, … |
| DAST & fuzzing      | `dast`, `fuzzing-type`, `fuzzing-mode`, `fuzz-param-frequency`, `fuzz-aggression`, `fuzz-scope`, `fuzz-out-scope`, `attack-type`                                                                                                                                                         |
| Performance         | `rate-limit`, `per-host-rate-limit`, `bulk-size`, `concurrency`, `payload-concurrency`, `timeout`, `retries`, `max-host-error`, `stop-at-first-match`, `scan-strategy`, `max-time`, …                                                                                                    |
| Headless browser    | `headless`, `page-timeout`, `system-chrome`, `cdp-endpoint`, …                                                                                                                                                                                                                           |
| Runtime & telemetry | `stats`, `http-stats`, `honeypot-detect`, `honeypot-threshold`, …                                                                                                                                                                                                                        |

`reconctl engine get nuclei` prints every option with its type and description. Enabling anything in **DAST & fuzzing** makes the configuration intrusive.

## What it records

- **Findings** — one per template match, as OCSF Detection Findings.
- **Resources** — the endpoint URL each finding names, of kind `endpoint`.
- **Traffic** — every run collects nuclei's HTTP statistics: requests, responses, bytes, and breakdowns by status code, protocol, error kind and detected WAF. The Scans tab shows them under **Execution**.
- **Reproduction** — the run records the `nuclei` command line equivalent to what ran, so a finding can be reproduced by hand.

Because nuclei does not report passes, its finding states never resolve from silence; they stay open with an ageing **last seen**.

## Muting

A mute rule that names exactly one row and scopes no targets or resources is pushed down into nuclei's own `exclude-id`, `exclude-tags` or `exclude-severity`, so the template never runs. Every other rule is applied to the results. See [Muting findings](/recon/guide/muting.md#how-a-rule-is-applied).

> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# httpx

HTTP prober. httpx reports the status, title, server, technologies and TLS of each endpoint, and is where most of a target's observed state comes from: the Inventory's HTTP status, response time, redirects and technology columns are its output.

|                 |                                                                     |
| --------------- | ------------------------------------------------------------------- |
| Kind            | Discovery                                                           |
| Accepts         | Endpoints                                                           |
| Emits           | Observations on the target                                          |
| Install         | `reconctl engine install httpx`                                     |
| Version         | `>=1.10.0`                                                          |
| Default profile | `default`                                                           |
| Upstream        | [projectdiscovery/httpx](https://github.com/projectdiscovery/httpx) |

## Default profile

Metadata collection only. Every option reads what a normal client would see; nothing probes for weaknesses — that is a scan engine's job.

```json
{
  "status-code": true, "title": true, "web-server": true, "tech-detect": true,
  "content-type": true, "location": true, "response-time": true, "tls-grab": true,
  "cname": true, "asn": true, "cdn": true,
  "follow-redirects": true, "max-redirects": 3,
  "timeout": 10, "retries": 1, "rate-limit": 50
}
```

## Options

| Section            | Keys                                                                                                                                                                                                                                                                                                                                                                                       |
| ------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Response probes    | `status-code`, `content-length`, `content-type`, `location`, `favicon`, `hash`, `jarm`, `response-time`, `include-response-header`, `line-count`, `word-count`, `title`, `body-preview`, `web-server`, `tech-detect`, `custom-fingerprint-file`, `cpe`, `wordpress`, `method`, `websocket`, `ip`, `cname`, `extract-fqdn`, `asn`, `cdn`, `probe`, `tls-grab`, `pipeline`, `http2`, `vhost` |
| Matchers & filters | `match-code`, `match-length`, `match-string`, `match-regex`, `match-response-time`, `match-condition`, `extract-regex`, `extract-preset`, `filter-code`, `filter-error-page`, `filter-duplicates`, `filter-string`, `filter-regex`, `filter-condition`, `strip`, …                                                                                                                         |
| Requests & network | `ports`, `path`, `probe-all-ips`, `tls-probe`, `csp-probe`, `resolvers`, `allow`, `deny`, `sni-name`, `random-agent`, `header`, `follow-redirects`, `max-redirects`, `follow-host-redirects`, `respect-hsts`, `tls-impersonate`, `exclude`, …                                                                                                                                              |
| Performance        | `threads`, `rate-limit`, `rate-limit-minute`, `max-host-error`, `retries`, `timeout`, `delay`, `response-size-to-save`, `response-size-to-read`, …                                                                                                                                                                                                                                         |

The catalogue is generated from httpx's own flags; `reconctl engine get httpx` prints each with its description.

## What it contributes

For each endpoint: URL, status, title, server, technologies, content type, redirect location, response time, TLS details, CNAME, ASN and CDN/WAF detection. A target whose last probe answered over HTTP counts as live, which is what `reconctl target list --live` selects. `reconctl ping` checks the same reachability for one host on demand, without a sweep.

```bash
reconctl discover --host app.example.com --engine naabu --engine httpx
reconctl ping app.example.com
```

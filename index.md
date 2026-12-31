> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

Outside-in scanning · inside-out compliance

# Know what an attacker sees and whether it is fixed.

recon keeps one inventory of internet-facing hosts and cloud accounts current with discovery, checks it with nuclei, Trivy, Prowler and CIS benchmarks, and tracks every finding until it is resolved or deliberately accepted.

[Quick start](/recon/guide/quick-start)[Read the guide](/recon/guide/)

reconctl

````
$reconctl target create host=app.example.com class=non-prod$reconctl scan --host app.example.com --profile safe# discovery → nuclei safe profile → findings$reconctl finding-state list --status open$reconctl mute preview accepted-open-redirect
````

nucleiscan

trivyscan

prowlerscan

inspecscan

subfinderdiscovery

dnsxdiscovery

naabudiscovery

httpxdiscovery

tlsxdiscovery

katanadiscovery

nucleiscan

trivyscan

prowlerscan

inspecscan

subfinderdiscovery

dnsxdiscovery

naabudiscovery

httpxdiscovery

tlsxdiscovery

katanadiscovery

nucleiscan

trivyscan

prowlerscan

inspecscan

subfinderdiscovery

dnsxdiscovery

naabudiscovery

httpxdiscovery

tlsxdiscovery

katanadiscovery

nucleiscan

trivyscan

prowlerscan

inspecscan

subfinderdiscovery

dnsxdiscovery

naabudiscovery

httpxdiscovery

tlsxdiscovery

katanadiscovery

How it works

## Discovery feeds the inventory, the inventory feeds the scanners

Hosts are resolved, port-scanned and probed before anything is scanned. Cloud scopes have no address, so they go straight to the provider-native engines. Every result lands as an OCSF finding and a current state per resource.

Two directions

## Check the surface and the account behind it

[Outside-in### What an unauthenticated attacker reaches

nuclei checks TLS, headers, cookies, redirects, exposed control planes and cloud metadata against every endpoint discovery found. Trivy covers images, repositories and directories.

](/recon/guide/scanning)[Inside-out### Whether the account behind it is configured correctly

Prowler runs provider-native checks and CINC Auditor runs CIS benchmarks against provider contexts, reading the cloud’s own APIs with credentials recon never handles.

](/recon/guide/compliance)

Built for triage

## From a scan result to a decision

[### One inventory, curated and observed

Every host and cloud scope is a classified, tagged target. Operators own the curated fields; discovery owns what it observed, so neither overwrites the other.

Learn more →](/recon/guide/inventory)[### Discovery that surfaces drift

New hosts arrive as unclassified with the safe profile — a review queue, not a surprise.

Learn more →](/recon/guide/discovery)[### Fixed, not just unseen

Passing checks are recorded per resource, so a later run can say which findings it resolved.

Learn more →](/recon/guide/resources)[### Mute rules with visible reach

Select by check, resource, tag, severity or target, narrow with CEL over the OCSF finding, and preview what a rule would hide before saving it.

Learn more →](/recon/guide/muting)[### Insights in Mission Control

Current finding states sync as stable insights on the config item they are about — never guessed when an identity is ambiguous.

Learn more →](/recon/guide/mission-control)[### CLI and API are one surface

Every reconctl command is also a REST operation with an OpenAPI description.

Learn more →](/recon/reference/http-api)

## Scan your first target in five steps

Add a host, discover it, run the safe profile, read what is still open and accept what you mean to — in the UI or on the CLI.

[Start the quick start](/recon/guide/quick-start)
> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# Reference

`reconctl` is generated from one set of entities, so the CLI and the HTTP API expose the same operations with the same names and filters.

- [CLI](/recon/reference/cli.md) — every command, its verbs and the global flags.
- [HTTP API](/recon/reference/http-api.md) — the REST surface `reconctl serve` publishes, and its OpenAPI description.
- [Engines](/recon/reference/engines.md) — an overview of every discovery and scan engine, with a page per engine covering targets, install, profiles, options, outputs and muting.

The authoritative help for any command is `reconctl <command> --help`; the authoritative API description is `GET /api/openapi.json` on a running server.

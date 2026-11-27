---
title: Reference
description: Command, API and engine reference for reconctl.
---

# Reference

`reconctl` is generated from one set of entities, so the CLI and the HTTP API expose the same operations with the same names and filters.

- [CLI](./cli) — every command, its verbs and the global flags.
- [HTTP API](./http-api) — the REST surface `reconctl serve` publishes, and its OpenAPI description.
- [Engines](./engines/) — an overview of every discovery and scan engine, with a page per engine covering targets, install, profiles, options, outputs and muting.

The authoritative help for any command is `reconctl <command> --help`; the authoritative API description is `GET /api/openapi.json` on a running server.

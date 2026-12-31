> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# HTTP API

`reconctl serve` exposes every entity command as REST under `/api/v1`, described by an OpenAPI document generated from the same entities as the CLI.

```bash
reconctl serve --port 8280
curl -s http://localhost:8280/api/openapi.json | jq '.paths | keys'
```

:::warning
Without sign-in settings, the API has no authentication. `serve` listens on `localhost` by default; bind it more widely only with [sign-in](/recon/reference/cli.md#sign-in) configured or behind something that authenticates. Process administration — `migrate`, `db`, `serve` and `ping` — is deliberately not exposed over HTTP.
:::

## Description and health

| Route                   | Returns                                      |
| ----------------------- | -------------------------------------------- |
| `GET /api/openapi.json` | OpenAPI description                          |
| `GET /api/openapi.yaml` | The same, as YAML                            |
| `GET /api/entities`     | The registered entities and their operations |
| `GET /health`           | Liveness                                     |

## Entities

Each entity follows the same shape. Request bodies use the CLI flag names.

| Operation                   | Route                          |
| --------------------------- | ------------------------------ |
| List                        | `GET /api/v1/<entity>`         |
| Get                         | `GET /api/v1/<entity>/{id}`    |
| Create                      | `POST /api/v1/<entity>`        |
| Update                      | `PUT /api/v1/<entity>/{id}`    |
| Delete                      | `DELETE /api/v1/<entity>/{id}` |
| Run (scan, discover, probe) | `POST /api/v1/<entity>`        |

The OpenAPI document is authoritative for which operations each entity supports and for the exact method of each action; see the [CLI reference](/recon/reference/cli.md#entity-commands) for the verb list.

### Running discovery and scans

`POST /api/v1/discover` and `POST /api/v1/scan` execute; `GET` on the same paths lists history.

```bash
curl -s -X POST http://localhost:8280/api/v1/discover \
  -H 'Content-Type: application/json' \
  -d '{"domain":["example.com"],"profile":"default"}'

curl -s -X POST http://localhost:8280/api/v1/scan \
  -H 'Content-Type: application/json' \
  -d '{"selector":"env=prod","profile":"safe"}'
```

### Syncing to Mission Control

| Route                        | Purpose                                    |
| ---------------------------- | ------------------------------------------ |
| `POST /api/v1/finding/sync`  | Sync current finding states                |
| `POST /api/v1/resource/sync` | Sync current states for selected resources |

Syncs run as tasks; follow them through `/api/v1/tasks`.

## Scan runs

| Route                             | Returns                                 |
| --------------------------------- | --------------------------------------- |
| `GET /api/scan/current`           | The scan currently running, if any      |
| `POST /api/scan/cancel`           | Cancel the current scan                 |
| `GET /api/scan/events`            | Server-sent progress events             |
| `GET /api/scan/{id}/files`        | The files in a run's artifact directory |
| `GET /api/scan/{id}/files/{name}` | One artifact file                       |
| `GET /api/scan/{id}/report`       | The run's report                        |
| `GET /api/scan/{id}/report.html`  | Report as HTML                          |
| `GET /api/scan/{id}/report.pdf`   | Report as PDF                           |

## Schemas and secrets

| Route                                    | Returns                                                                                        |
| ---------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `GET /api/schema/target`                 | The target JSON Schema the Inventory edit form uses                                            |
| `POST /api/template/preview`             | The templates an engine configuration would select — body `{"engine": "...", "config": {...}}` |
| `GET /api/v1/secrets`                    | Metadata of Kubernetes secrets in the server's namespace, for provider credentials             |
| `GET /api/v1/secrets/preview?name=`      | Metadata of one Kubernetes secret                                                              |
| `GET /api/v1/secrets/onepassword/vaults` | 1Password vaults                                                                               |
| `GET /api/v1/secrets/onepassword/items`  | Items in a vault                                                                               |
| `GET /api/v1/secrets/onepassword/fields` | Fields of an item                                                                              |

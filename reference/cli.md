> For AI agents: the complete documentation index is available at /recon/llms.txt, the full documentation bundle is available at /recon/llms-full.txt.

# CLI

```bash
reconctl <command> [verb] [arguments] [flags]
```

Most commands are generated from registered entities and share the same verbs. A handful — serving, probing, the database itself and engine provisioning — are hand-written and are not exposed over HTTP.

## Global flags

| Flag              | Default              | Meaning                                               |
| ----------------- | -------------------- | ----------------------------------------------------- |
| `--db-url`        | embedded server      | External Postgres DSN. Also read from `RECON_DB_URL`  |
| `--data-dir`      | user cache directory | Where the embedded Postgres cluster lives             |
| `--bin-dir`       | `.bin`               | Where engine binaries are provisioned                 |
| `--git-cache-dir` | user cache directory | Where the history of scanned git repositories is kept |
| `--root`          | `.`                  | Working root for engine inputs and artifacts          |
| `--json`          |                      | Machine-readable output                               |

Entity commands open the database and apply the schema automatically. `engine`, `ping`, `serve`, `migrate` and `db` do not open it for you.

## Argument conventions

- **Create and update** take `key=value` arguments: `reconctl target create host=api.example.com class=prod`.
- **List fields** take comma-separated values: `tags=api,prod`.
- **Arguments containing `==`** are read as query parameters; escape them as `\=\=`.
- **Negation** — filters documented with "prefix ! to exclude" accept `!value`, for example `--type '!*/Bucket'`.
- **Times** accept RFC 3339 or a duration such as `24h`.

## Entity commands

| Command         | Verbs                                        | Purpose                                                                          |
| --------------- | -------------------------------------------- | -------------------------------------------------------------------------------- |
| `zone`          | list, get, create, delete                    | DNS zones that discovery enumerates by default                                   |
| `target`        | list, get, create, update, delete, import    | The inventory of hosts and provider contexts                                     |
| `discover`      | _(run)_, list, get                           | Run discovery, or browse discovery history                                       |
| `probe`         | _(run)_, list, get                           | Probe inventory targets and refresh their liveness                               |
| `scan`          | _(run)_, list, get                           | Discover targets, then scan them; or browse scan history                         |
| `finding`       | list, get, sync, mute                        | Historical findings; sync current states to Mission Control; mute from a finding |
| `finding-state` | list                                         | Current status per resource and check — defaults to `open`                       |
| `finding-group` | list                                         | Current states grouped by check — defaults to `open`                             |
| `resource`      | list, get, config, unlink-config, sync, mute | Everything a scan examined                                                       |
| `mute`          | list, get, create, update, delete, preview   | Mute rules                                                                       |
| `profile`       | list, get, create, update, delete            | Engine profiles                                                                  |
| `engine`        | list, get, install, templates update         | Engine catalogue and provisioning                                                |
| `template`      | list, get                                    | Check catalogues read from installed engines                                     |
| `connection`    | list                                         | Connection references used by provider credentials                               |

_(run)_ means the command runs the operation when called without a verb: `reconctl scan --host api.example.com` starts a scan; `reconctl scan list` lists them.

### target

```bash
reconctl target list --class unclassified --tags '!retired'
reconctl target list --live --last-seen 168h
reconctl target get api.example.com
reconctl target create host=api.example.com class=prod profiles=safe ports=443 tags=api
reconctl target update api.example.com class=prod app=api profiles=safe ports=443 tags=api
reconctl target delete api.example.com
reconctl target import <path>
```

Filters: `--selector`, `--id`, `--kind`, `--provider`, `--class`, `--tags`, `--profiles`, `--hosts`, `--ports`, `--status`, `--last-seen`, `--live`, `--failure`.

`update` replaces the full curated projection; see [Inventory](/recon/guide/inventory.md#curated-and-observed-fields).

### discover

```bash
reconctl discover
reconctl discover --domain example.com --profile default
reconctl discover --host api.example.com --cidr 192.0.2.0/24
reconctl discover --selector 'env=prod'
reconctl discover list --since 24h
reconctl discover get <run-id>
```

`list` filters: `--chain` (`full`, `targeted`, `explicit`), `--since`, `--limit`.

### scan

```bash
reconctl scan --host api.example.com --profile safe
reconctl scan --selector 'env=prod' --profile safe
reconctl scan --engine prowler --id gcp-prod
reconctl scan --no-mutes
reconctl scan list --engine nuclei --phase failed --since 24h
reconctl scan get <run-id>
```

`list` filters: `--engine`, `--profile`, `--phase` (`idle`, `queued`, `running`, `done`, `failed`, `cancelled`), `--severity`, `--since`, `--limit`.

### finding, finding-state, finding-group

```bash
reconctl finding list --scan <run-id>
reconctl finding list --resource <id>
reconctl finding-state list --status open,manual --severity critical,high
reconctl finding-group list --engine prowler
reconctl finding sync --status open --dry-run
reconctl finding sync --status open --config <identity>=<config-id>
```

State filters: `--resource`, `--provider`, `--account`, `--kind`, `--type`, `--service`, `--region`, `--target`, `--engine`, `--tag`, `--label`, `--state`, `--check`, `--status`, `--severity`, `--search`, `--sort`, `--order`, `--limit`, `--offset`.

Finding filters: `--scan`, `--target`, `--severity`, `--host`, `--template`, `--tag`, `--resource`, `--search`, `--sort`, `--order`, `--limit` (default 500), `--offset`.

Sync flags, in addition to the state filters: `--dry-run`, `--unresolved` (`report` or `error`), `--config identity=config-id`, `--repin`, `--context` (default: the current faro context), `--agent` (default `recon`). See [Mission Control](/recon/guide/mission-control.md).

### resource

```bash
reconctl resource list --provider gcp --status failing
reconctl resource list --kind artifact --sort last-seen --order desc
reconctl resource get <provider>/<account>/<uid>
reconctl resource config <id>
reconctl resource unlink-config <id>
reconctl resource sync --provider gcp --account example-project --dry-run
reconctl resource mute <id>
```

Filters: `--id`, `--provider`, `--account`, `--kind` (`account`, `cloud-resource`, `artifact`, `endpoint`), `--type`, `--service`, `--region`, `--target`, `--engine`, `--tag`, `--label`, `--state` (`present`, `absent`), `--severity`, `--status` (`failing`, `clean`, `unchecked`), `--search`, `--since`, `--first-seen`, `--last-seen`, `--sort`, `--order`, `--limit`, `--offset`.

### mute

```bash
reconctl mute create name=<name> templates=<check> engines=nuclei comment='why'
reconctl mute list
reconctl mute preview <name>
reconctl mute update <name> severity=low
reconctl mute delete <name>
```

See [Muting findings](/recon/guide/muting.md).

### profile, engine, template

```bash
reconctl profile list --engine nuclei
reconctl profile get safe
reconctl engine list --kind discovery --installed
reconctl engine install [engine...] [--force]
reconctl engine templates update
reconctl template list --engine prowler
```

## Sign-in

`reconctl serve` signs people in with an OpenID Connect provider when all of these are set:

| Environment variable                   | Purpose                                                                                                                 |
| -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `OIDC_ISSUER`                          | The provider's issuer URL, such as `https://accounts.google.com`                                                        |
| `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | A confidential web client at the provider                                                                               |
| `OIDC_REDIRECT_URL`                    | This server's address with the path `/auth/callback`. The client has to allow it. It must be https, except on localhost |
| `OIDC_ALLOWED_DOMAINS`                 | Comma-separated email domains to let in. Required, because a public provider signs in everybody                         |

Everybody who is let in has the same access. See the [web app's README](https://github.com/flanksource/recon/tree/main/app#oidc-authentication) for the details, and for Clerk.

## Local-only commands

These administer the process and are kept off the HTTP surface.

| Command       | Purpose                                                                                                                               |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| `serve`       | Serve the REST API and admin UI. Flags: `--host` (`localhost`), `--port` (`8280`), `--scan-concurrency` (`1`), `--namespace`, `--dev` |
| `doctor`      | Check every discovery and scan engine's local installation, version, and required assets                                              |
| `ping <host>` | Check a host's current HTTP reachability without scanning it                                                                          |
| `migrate`     | Apply the declarative schema to the selected database                                                                                 |
| `db url`      | Print the DSN of the selected database                                                                                                |

Run `reconctl doctor` after provisioning the engines. It reports the status of each engine, including whether the Nuclei template corpus is readable, and exits nonzero if a check fails. It needs no database or target credentials. To check the container image, run `docker run --rm --network none recon doctor --bin-dir /opt/recon/bin`.

---
title: Development setup
description: Build reconctl and the admin UI from source, provision engines, and run the docs site locally.
---

# Development setup

This page is for working on recon itself. To use a running recon, start with the [Quick start](./quick-start).

## Prerequisites

- Go (see `go.mod` for the version)
- [Task](https://taskfile.dev) — the repository's commands are defined in `Taskfile.yaml`
- Node.js and pnpm for the admin UI and these docs
- `jq` and `rg`, used by the report and helper scripts

Check what is present and what is missing:

```bash
task tools:check
```

It fails with install commands for any required tool, and reports the optional discovery tools and the community nuclei templates separately.

## Build and install

```bash
task build      # builds .bin/reconctl
task install    # go install into GOBIN, or GOPATH/bin when GOBIN is unset
```

`make build` builds both `reconctl` and the admin UI.

## Install engines

Engine binaries are provisioned into `.bin/` (override with `--bin-dir`). nuclei is linked into `reconctl` itself, so it needs only its template corpus — without one every scan matches nothing, which reads as a clean run rather than a broken install.

```bash
reconctl engine list
reconctl engine install                   # every engine, or name them: httpx naabu subfinder dnsx
reconctl engine templates update          # nuclei template corpus
reconctl doctor                           # check all local engine installations
```

Engines already resolvable are skipped unless `--force` is given.

`inspec` installs system-wide and prompts for sudo; see [Compliance benchmarks](./compliance). Prowler is installed with `pipx` from a pinned commit; see [Prowler](./compliance#prowler).

## Run the server against source

```bash
reconctl serve              # embedded UI and API on http://localhost:8280
reconctl serve --dev        # proxy a Vite dev server so UI changes reload live
```

The Procfile's `dev` entry runs `serve --dev`. See [Admin app](./admin-app#developing-the-ui) for the UI's own test and lint tasks.

## Work on these docs

```bash
task docs:install
task docs:dev       # live-reloading Rspress dev server
task docs:build     # static site in docs/doc_build
```

Pages live in `docs/content`. The redrawn UI screens in the Quick start are React components in `docs/components/demos`, built from `@flanksource/clicky-ui` and mounted in a shadow root so the admin app's styles do not mix with the docs theme. Their sample data is in `docs/components/demos/fixtures.ts`; keep its field names aligned with the API types in `app/src`.

The Docs workflow builds the site for `/recon/`, updates the `gh-pages` branch, and deploys to GitHub Pages. Set the repository's Pages source to **GitHub Actions** before the first deployment.

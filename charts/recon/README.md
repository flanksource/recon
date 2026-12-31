| `envFrom` | Environment variables from whole Secrets or ConfigMaps |
# Recon

Run `reconctl serve` on Kubernetes: the REST API, the web interface and every scan engine. By default the release also deploys a [facet](https://github.com/flanksource/facet) server, which report export renders HTML and PDF documents through.

## Image

The repository `Dockerfile` builds reconctl with the UI, every engine, prowler, the nuclei templates, a warmed embedded Postgres and the facet CLI. Its entrypoint is `reconctl` and its default command is `serve`. It needs BuildKit (`docker buildx`).

```sh
docker build --secret id=github_token,env=GITHUB_TOKEN -t registry.example.com/recon:0.1.0 .
docker push registry.example.com/recon:0.1.0
```

To run it locally, publish port 8280 and keep `/data` on a volume:

```sh
docker run --rm -p 127.0.0.1:8280:8280 -v recon-data:/data registry.example.com/recon:0.1.0
```

Pass any other subcommand to run it instead, for example `docker run --rm registry.example.com/recon:0.1.0 engine list`. Set `FACET_URL` to a facet server to export reports, because the image has no Chromium of its own.

## Install

Every recon release publishes `ghcr.io/flanksource/recon` and a chart of the same version that installs it.

```sh
helm upgrade --install recon oci://ghcr.io/flanksource/charts/recon --namespace recon --create-namespace
kubectl --namespace recon port-forward svc/recon 8280:8280
```

To install from a checkout, run `helm dependency update ./charts/recon`, then use `./charts/recon` as the chart and set `image.repository` and `image.tag` to the image you pushed.

Open `http://localhost:8280`. For a private registry, set `imagePullSecrets` to the names of existing registry Secrets in the namespace.

## Sign-in

**Without OIDC or Clerk settings, recon has no sign-in: anyone who reaches the Service can start scans and read findings.** Either set `service.enabled=false`, which leaves `kubectl port-forward deploy/recon 8280` as the only way in, or set up one of the two.

For an OpenID Connect provider such as Google:

```sh
kubectl --namespace recon create secret generic recon-env \
  --from-literal=OIDC_ISSUER=https://accounts.google.com \
  --from-literal=OIDC_CLIENT_ID=... \
  --from-literal=OIDC_CLIENT_SECRET=... \
  --from-literal=OIDC_REDIRECT_URL=https://recon.example.com/auth/callback \
  --from-literal=OIDC_ALLOWED_DOMAINS=example.com
```

For Clerk:

```sh
kubectl --namespace recon create secret generic recon-env \
  --from-literal=CLERK_PUBLISHABLE_KEY=... \
  --from-literal=CLERK_SECRET_KEY=... \
  --from-literal=CLERK_ORG_ID=...
```

Pass it with `--set envFrom[0].secretRef.name=recon-env`. The same Secret can hold `GITHUB_AUTH_TOKEN`, which the `scorecard` and `github` engines need.

## Report rendering

reconctl forwards each report render to the facet server named by `FACET_URL`, and the chart sets that variable for you.

- **Bundled (default).** `facet.enabled: true` installs the `flanksource/facet` chart in the same release and points `FACET_URL` at its Service. Every other key under `facet` is passed to that chart, for example `--set facet.resources.limits.memory=2Gi` or `--set facet.facet.workers=4`.
- **External.** To use a facet server you already run, disable the bundled one and pass its URL:

  ```sh
  helm upgrade --install recon ./charts/recon \
    --set facet.enabled=false \
    --set facet.url=https://facet.example.com
  ```

Setting `facet.url` while `facet.enabled` is true fails the install, so it is always clear which server renders. With neither set, report export returns facet's own error.

## Database and storage

With no database configured, reconctl runs an embedded Postgres under `/data/postgres`. `/data` is a 10Gi ReadWriteOnce PVC, and it also holds scan artifacts. The Deployment runs one replica with the `Recreate` strategy, so two pods never share the cluster.

| Value | Purpose |
|---|---|
| `persistence.enabled` | `false` uses an `emptyDir`, which loses the inventory when the pod restarts |
| `persistence.existingClaim` | Mount an existing PVC instead of creating one |
| `persistence.storageClass`, `persistence.size` | Shape the PVC the chart creates |
| `database.existingSecret.name`, `.key` | Read `RECON_DB_URL` (an external Postgres DSN) from a Secret |
| `database.url` | Set `RECON_DB_URL` inline. Prefer the Secret, since the DSN carries credentials |

## Kubernetes access

The interface resolves secret references against the release namespace, which reconctl reads from `POD_NAMESPACE`. With `rbac.create: true`, the chart's ServiceAccount gets a Role allowing `get` and `list` on Secrets and ConfigMaps in that namespace only. Set `rbac.create: false` or `serviceAccount.create: false` to manage these yourself.

## Other values

| Value | Purpose |
|---|---|
| `service.enabled` | `false` creates no Service and listens on the pod's loopback only (default `true`) |
| `service.port` | Listen and Service port (default `8280`) |
| `extraArgs` | Extra `reconctl serve` flags, for example `["--scan-concurrency=2"]` |
| `env` | Extra container environment variables |
| `resources` | Container resource requests and limits |

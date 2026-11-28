# Recon reports

Serve completed Recon HTML and PDF reports over HTTP. The image includes a rendered sample compliance report. Mount a directory of published reports at `/srv/recon/reports` to browse it at `/reports/`.

## Docker

Build from the repository root and open `http://localhost:8280`.

```sh
docker build -t recon-reports:0.1.0 .
docker run --rm -p 127.0.0.1:8280:8080 recon-reports:0.1.0
```

To serve local exports, pass `--mount type=bind,source="$PWD/published-reports",target=/srv/recon/reports,readonly` before the image name. The container reads reports as UID and GID `101`.

To render report JSON into HTML, build the `report-renderer` target. The renderer uses `app/reports/ScanReport.tsx` and installs its dependencies during the image build. Place `report.json` in a `published-reports` directory writable by UID `1000` and run these commands from the repository root.

```sh
docker build --target report-renderer -t recon-report-renderer:0.1.0 .
docker run --rm --mount type=bind,source="$PWD/published-reports",target=/reports \
  recon-report-renderer:0.1.0 ScanReport.tsx -d /reports/report.json -o /reports/report.html
```

## Kubernetes

Make the `report-server` image available to the cluster. For real exports, populate an existing PVC with the files you intend to publish and make them readable by UID or GID `101`. The PVC must be in the release namespace. Omitting `reports.existingClaim` starts the server with the built-in example.

```sh
helm upgrade --install recon-reports ./charts/recon-reports \
  --set image.repository=registry.example.com/recon-reports \
  --set image.tag=0.1.0 \
  --set reports.existingClaim=published-reports
kubectl port-forward svc/recon-reports 8280:8080
```

Open `http://localhost:8280`. The chart creates a ClusterIP Service and applies an egress-denying NetworkPolicy. Use Kubernetes access controls to restrict who can reach published reports. For a private registry, set `imagePullSecrets` to the names of existing registry Secrets in the namespace.

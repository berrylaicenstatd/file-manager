# Deployment

Phase 1 runs on the intranet. Browsers should reach it only through HTTPS.

## Local HTTP

Development Compose publishes the UI on `http://localhost:8080`. The API is not published on the host; nginx in the frontend container proxies it. This HTTP entry is for a trusted workstation, not for the wider network.

## HTTPS (required for production)

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile https up --build
```

`docker-compose.prod.yml` sets `ENVIRONMENT=production` and `SESSION_COOKIE_SECURE=true`, and it removes the published HTTP port. The `https` profile starts Caddy. `deploy/Caddyfile` terminates TLS and redirects HTTP to HTTPS. `tls internal` issues a local certificate for `PUBLIC_HOST` (default `files.internal`). Point that name at the host, or replace the site address and `tls` block with the intranet certificate paths.

The API process exits on startup when `ENVIRONMENT=production` and `SESSION_COOKIE_SECURE` is not true. `docker compose up` alone stays in development and publishes `http://localhost:8080`. Do not point an intranet hostname at that port.

Do not publish port 8000 or the Postgres and Redis ports. The worker network is `internal: true`, so it has no route to the public internet. The extract container uses `network_mode: none`.

## Isolation

| Service | Network | Volumes | Privileges |
| --- | --- | --- | --- |
| api | internal + edge | library and scratch | non-root, capabilities dropped, KEK and database |
| worker | internal only | library and scratch | non-root, capabilities dropped, 2 GB, 1 CPU, KEK and database |
| extract | none | scratch and socket only | non-root, capabilities dropped, 2 GB, 1 CPU, no KEK |

The API applies database migrations before it reports healthy. The worker waits for that health check and for an Alembic version row, then retries if it still exits during startup. A fresh `docker compose up` should be able to extract without restarting the worker by hand.

The worker copies the archive being extracted into `/data/work/<job>/source.bin`. The extract container mounts that scratch volume and rejects any path outside `WORK_PATH`. It does not mount `/data/storage`.

Residual risk: the ARQ worker can still read the library, because re-ingest has to write the new objects there. Untrusted archive bytes are unpacked only in the extract container. Job scratch directories share one volume, so the sandbox can read another job's scratch files if the worker supplies that path. Job directories are random ids, and the worker only sends the current job's paths.

`prepare-volumes` is a one-shot root container that only changes ownership of the data volumes, then exits. The long-running processes stay on uid 10001.

Extraction limits default to a 2 GB upload, 10 GB extracted, 10,000 files, compression ratio 100, 600 seconds, and 1024 MB for the extractor. Override them with the `MAX_*` variables.

## Virus scanning

Leave `CLAMAV_HOST` unset to skip scanning. When it is set, upload and post-extract both use ClamAV's INSTREAM protocol and fail closed if clamd cannot be reached.

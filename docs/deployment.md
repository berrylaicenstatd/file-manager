# Deployment

Phase 1 runs on the intranet. Browsers should reach it only through HTTPS.

## Local HTTP

Development Compose publishes the UI on `http://localhost:8080`. The API is not published on the host; nginx in the frontend container proxies it. This HTTP entry is for a trusted workstation, not for the wider network.

## HTTPS

```bash
docker compose --profile https up --build
```

`deploy/Caddyfile` terminates TLS and redirects HTTP to HTTPS. `tls internal` issues a local certificate for `PUBLIC_HOST` (default `files.internal`). Point that name at the host, or replace the site address and `tls` block with the intranet certificate paths.

Set `SESSION_COOKIE_SECURE` when the browser uses HTTPS, so the session cookie is not sent over clear text.

Do not publish port 8000 or the Postgres and Redis ports. The worker network is `internal: true`, so it has no route to the public internet. The extract container uses `network_mode: none`.

## Isolation

| Service | Network | Privileges | Secrets |
| --- | --- | --- | --- |
| api | internal + edge | non-root, all capabilities dropped | KEK, database |
| worker | internal only | non-root, all capabilities dropped, 2 GB, 1 CPU | KEK, database |
| extract | none | non-root, all capabilities dropped, 2 GB, 1 CPU, read-only root | none |

`prepare-volumes` is a one-shot root container that only changes ownership of the data volumes, then exits. The long-running processes stay on uid 10001.

Extraction limits default to a 2 GB upload, 10 GB extracted, 10,000 files, compression ratio 100, 600 seconds, and 1024 MB for the extractor. Override them with the `MAX_*` variables.

## Virus scanning

Leave `CLAMAV_HOST` unset to skip scanning. When it is set, upload and post-extract both use ClamAV's INSTREAM protocol and fail closed if clamd cannot be reached.

# 檔案庫 / Intranet file archive

Phase 1 intranet application for signed-in users to upload files, browse them by type, and extract ZIP, 7z, and RAR archives. The interface is Traditional Chinese (Hong Kong) and English. It does not create archives, preview office files, or store objects in MinIO or a public cloud.

Type detection is done on the server with libmagic. A browser Content-Type never overrides a successful detection. A file extension is used only when detection fails or the result is `application/octet-stream` or another unknown type. When the extension and the bytes disagree, the detection result wins. Categories are 文件, 表格, 圖像, 壓縮檔, 影音, and 其他. 壓縮檔 contains only ZIP, 7z, and RAR. tar, gzip, and other containers are 其他.

## Stack

- React, TypeScript, and Vite
- Python 3, FastAPI, Alembic, and OpenAPI
- PostgreSQL
- Redis and ARQ
- Local filesystem behind `StorageBackend`
- libarchive, with official UnRAR or 7-Zip as the decompression fallback

## Run with Docker Compose

```bash
cp .env.example .env
```

Uncomment and set at least:

- `POSTGRES_PASSWORD` — any password you keep out of git
- `POSTGRES_USER` and `POSTGRES_DB` if you do not want the defaults `files` / `files`
- `KEK_CURRENT_VERSION=v1`
- `KEK_V1` — see below
- `BOOTSTRAP_ADMIN_USERNAME` and `BOOTSTRAP_ADMIN_PASSWORD` for the first local administrator
- `SESSION_COOKIE_SECURE` — leave unset for local HTTP. Production sets it to true in `docker-compose.prod.yml` and the app exits if `ENVIRONMENT=production` without it.

Local HTTP, for a workstation only:

```bash
docker compose up --build
```

Open `http://localhost:8080`.

Production must use the HTTPS profile and the production overlay. That command turns on Caddy, removes the plaintext port, sets `ENVIRONMENT=production`, and sets `SESSION_COOKIE_SECURE=true`. The API refuses to start in production when the secure-cookie flag is off, so a production deployment cannot keep serving with an insecure session cookie.

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml --profile https up --build
```

See `docs/deployment.md`.

## KEK

Archive passwords are envelope-encrypted. AES-256-GCM encrypts the password under a random DEK. The KEK wraps that DEK. Additional authenticated data binds `user_id` and `file_id`. The KEK is not stored in PostgreSQL and is not committed.

Generate one 32-byte key and put only the base64 line in `.env`:

```bash
python3 -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"
```

```
KEK_CURRENT_VERSION=v1
KEK_V1=<paste the base64 line>
```

To rotate, add `KEK_V2` with a new key, keep `KEK_V1` so old rows still decrypt, and change `KEK_CURRENT_VERSION` to `v2`. Alternatively point `KEK_FILE` at a `chmod 600` file outside the repository, with lines `v1=<base64>`. `KeyProvider` is the extension point for a departmental key service.

The extract container does not receive the KEK, the database URL, or Redis. It only accepts a job over a private Unix socket: a JSON header with paths and limits, then the password bytes. Those bytes are not written to a file or placed in a command argument.

The orchestrator copies the one archive into `/data/work` and asks the extract container to unpack it there. That container mounts only the scratch volume and the socket, not `/data/storage`. It rejects paths outside `WORK_PATH`. The ARQ worker still mounts the library because it has to read that one object and write the re-ingested files. A compromised worker can therefore read stored files; the unpack process cannot. Scratch directories for different jobs share the work volume.

## Verify that passwords stay out of logs and queues

```bash
cd backend
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
pytest tests/test_no_plaintext.py tests/test_passwords.py tests/test_permissions.py tests/test_paths.py tests/test_limits.py tests/test_classification.py -q
```

`tests/test_no_plaintext.py` drives a real encrypted extract with a distinct passphrase and asserts that the passphrase is absent from:

- API responses, including validation errors and the OpenAPI document
- application logs (a counter increments if a log record contained it, even though the handler redacts it before output)
- the queue payload, which is only `run_extract` plus the job id
- `extract_jobs`, `audit_events`, and the ciphertext stored in `archive_secrets`

Command builders are checked so `7z` and `unrar` never receive `-p` followed by the password. The socket header is checked the same way. Password behaviour covered beside that: a secret is stored only after a manual password succeeds, a saved-password success does not rewrite it, a failure does not rewrite it, and a share does not copy it.

On a running stack, after you extract with a password you chose:

```bash
docker compose logs api worker extract | grep -F 'the-password-you-typed'
```

That search should print nothing. Job rows have `password_source` and maybe a random `password_ref`, never the password. `GET /files/{id}` has `hasSavedPassword` only. Audit entries say `password.saved`, `password.used`, `password.updated`, or `password.deleted`.

More detail is in `docs/kek-and-secret-verification.md`.

## Local API without Compose

Install libmagic, libarchive, 7-Zip, and UnRAR, then PostgreSQL and Redis. Export the same variables as `.env`, run `alembic upgrade head` in `backend/`, then:

```bash
uvicorn app.main:app --reload
arq app.worker.WorkerSettings
```

For tests and a single-process demo, `EXTRACT_TRANSPORT=inline` runs extraction in the API process. Compose uses `socket` so extraction stays in the isolated container.

The UI development server is `npm install && npm run dev` in `frontend/` (port 5173). It proxies the API on port 8000.

## Behaviour notes

- Accounts are local (Argon2) when OIDC is not configured. Set `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, and `OIDC_REDIRECT_URI` to show the organisation login. Local login stays available.
- Sharing is an explicit grant to another signed-in user. There are no anonymous links. A shared archive does not share its saved password; the other person types their own, and a success is stored only on their row.
- Nested archives are stored as normal files. They are extracted only when someone asks.
- Paths that are absolute, contain `..`, or are symlinks or hard links fail the whole extract. Nothing from that attempt is kept.
- Upload and post-extract both call the virus-scan hook. With `CLAMAV_HOST` unset, scanning is skipped.

## Licenses

Decompression may invoke official UnRAR and 7-Zip. Their licenses, including the unRAR restriction, are in `docs/licenses/`. This repository does not include UnRAR source and does not implement RAR compression.

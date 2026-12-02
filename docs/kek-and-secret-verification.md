# KEK and plaintext checks

The archive password is envelope-encrypted. A random data key (DEK) encrypts the password with AES-256-GCM. The key-encryption key (KEK) wraps that DEK, also with AES-256-GCM. The password's additional authenticated data is `user_id` and `file_id`. `archive_secrets` stores ciphertext, nonces, the wrapped DEK, and the key version. It does not store the password or the KEK.

The KEK is read at runtime from `KEK_<VERSION>` or from `KEK_FILE` (lines of `version=base64`). It is not a column, not a migration, and not a file in git. `KeyProvider` is the seam for a later departmental key service. Keep old versions available after rotation so existing ciphertext still decrypts; new writes use `KEK_CURRENT_VERSION`.

## Generate a key

```bash
python3 -c "import os,base64; print(base64.b64encode(os.urandom(32)).decode())"
```

Put that single line in the environment as `KEK_V1` and set `KEK_CURRENT_VERSION=v1`. Restrict a `KEK_FILE` to the application account (`chmod 600`). Do not paste the value into a ticket, shell history that is retained, or the repository.

## What must not contain the password

Queues and job rows carry a file id and, for a typed password, a random token id. The token value in Redis is another envelope, not the password. Saved-password jobs do not even carry the token; the worker loads `archive_secrets` for the requesting user only. A colleague's job cannot see the owner's secret.

The worker passes the password to libarchive in memory, or to `7z` / `unrar` on stdin. The process arguments and environment do not contain it, and core dumps are disabled for those tools. Logs pass through a redaction handler. Audit rows record `password.saved`, `password.used`, `password.updated`, or `password.deleted` with user, file, and time.

A saved password is written only after a manually entered password extracts successfully. A successful use of the saved password does not rewrite it. A failure does not rewrite it. Sharing a file does not copy the secret.

## Verify

From `backend/`, with the development dependencies installed:

```bash
pytest tests/test_no_plaintext.py tests/test_passwords.py tests/test_permissions.py tests/test_paths.py tests/test_limits.py -q
```

`test_no_plaintext.py` uses a distinct passphrase and checks the HTTP responses, the OpenAPI document, captured logs, the ARQ-style queue payload, `extract_jobs`, `audit_events`, and `archive_secrets`. A log line that contains the passphrase increments a counter even though the handler replaces it before the record is emitted; the test requires that counter to stay unchanged. The command-builder test rejects any `-p<password>` argument. The socket-frame test checks that the JSON header does not contain the password bytes.

On a running Compose stack, after an extract, search the service logs for the password you typed. The search should find nothing:

```bash
docker compose logs api worker extract | grep -F 'the-password-you-typed'
```

Also inspect a queue payload or job row: `password_ref` is a random id, `password_source` is `none`, `saved`, or `manual`, and there is no password field. `GET /files/{id}` returns `hasSavedPassword` and never the password. `GET /admin/audit` does not return it either.

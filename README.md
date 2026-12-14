# VaultShare — Encrypted File Sharing with Expiring Links

Upload a file, get a download link that expires by time and/or download
count. Files are encrypted at rest with **AES-256-GCM**, download tokens
are stored only as SHA-256 hashes, and every failure mode (wrong token,
expired link, exhausted download limit, wrong key, tampered ciphertext)
fails closed with a clear HTTP status instead of leaking data.

**Stack:** Python 3.10+, Flask, SQLite (stdlib `sqlite3`), `cryptography`
(AES-GCM). No user accounts — the link itself is the credential.

## How it works

### Upload (`POST /upload`)
1. Flask enforces a **10 MiB** cap (`MAX_CONTENT_LENGTH`) before the file
   is read into memory; oversize uploads get `413`.
2. The server generates a random file id (`secrets.token_urlsafe(16)`)
   and a separate 256-bit download token (`secrets.token_urlsafe(32)`).
3. The plaintext is encrypted with AES-256-GCM using a **fresh random
   96-bit nonce per file** and the file id as Additional Authenticated
   Data (AAD). Only the ciphertext is written to `uploads/<id>.bin`.
4. SQLite stores metadata: original name, size, nonce, expiry,
   max-downloads, download count — and the **SHA-256 hash of the token**,
   never the token itself. The plaintext token is returned exactly once,
   inside the download URL.

### Download (`GET /download/<id>?token=...`)
Checks run in order, each with its own status code:

| Condition | Status |
|---|---|
| Unknown file id | `404` |
| Missing/wrong token (constant-time hash comparison) | `403` |
| Past expiry, or download limit reached | `410 Gone` |
| Ciphertext tampered with, or server key changed | `500`, no data returned |
| All good | `200`, decrypted file as attachment |

The download counter is incremented **only after a successful decrypt**,
so failed attempts cannot burn a one-time link.

### Other endpoints
- `GET /` — upload page · `GET /health` — liveness check
- `GET /api/files/<id>?token=...` — metadata (token required)
- `POST /api/files/<id>/revoke?token=...` — delete file + link immediately

## Architecture

```
browser ──multipart upload──▶ Flask app.py ──encrypt──▶ uploads/<id>.bin (ciphertext)
                                  │  ▲
                                  │  └── decrypt on authorised download
                                  ▼
                              SQLite (metadata + token hashes only)

app.py         routes, validation, authorisation order, error mapping
encryption.py  AES-256-GCM helpers: key gen/parse, encrypt, decrypt
storage.py     SQLite wrapper, token hashing, expiry bookkeeping
templates/     single upload page (vanilla JS fetch, no framework)
tests/         unittest suite (crypto unit tests + full HTTP round-trips)
```

Why these choices:
- **AES-GCM, not Fernet/CBC:** GCM is authenticated encryption — tampering
  or a wrong key raises `InvalidTag` instead of producing garbage
  plaintext. AAD binds each ciphertext to its file id, so swapping two
  blobs on disk is detected.
- **Token hashed at rest:** a database leak does not yield working links,
  the same reasoning as password hashing. (SHA-256 is fine here because
  the token is 256 bits of randomness, not a human password — no salt or
  slow KDF needed.)
- **Constant-time comparison** (`secrets.compare_digest`) so response
  timing does not reveal how much of a guessed token hash matched.
- **SQLite with one connection per call:** no pool, no shared-connection
  thread bugs; plenty for single-instance scale, and the storage layer is
  isolated if it ever needs swapping for Postgres.

## Key handling — the honest part

This is **server-side encryption at rest, not end-to-end encryption.**

- The AES key lives in the `ENCRYPTION_KEY` environment variable on the
  server. If it is unset, the app generates an ephemeral key and warns
  loudly: files then become unreadable after a restart.
- What it protects against: someone stealing the disk/`uploads/` folder
  or the database without the key gets only ciphertext and token hashes.
- What it does **not** protect against: a compromised server, or anyone
  who obtains both the key and the ciphertext. The server necessarily
  sees plaintext during upload and download.
- True end-to-end encryption would require encrypting **in the browser**
  with a key the server never receives (e.g. key in the URL fragment,
  which browsers do not send to servers — the approach Firefox Send
  used), plus handling key loss = data loss, and verifying the served
  JavaScript itself is not malicious. That is a different, harder design
  and this project does not claim it.
- Tokens travel in the URL query string, so they can land in browser
  history and server access logs. Mitigations in place: short expiry,
  optional download caps, instant revoke. A production version should
  also serve over HTTPS only and scrub tokens from logs.

## Setup & run

```bash
git clone https://github.com/ARTEMIST06/encrypted-file-sharing.git
cd encrypted-file-sharing
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Generate a key ONCE and keep it secret; losing it loses every file.
export ENCRYPTION_KEY=$(python -c "from encryption import generate_key, key_to_base64; print(key_to_base64(generate_key()))")

python app.py            # http://127.0.0.1:5000
```

Upload from the CLI:

```bash
curl -F file=@report.pdf -F expiry_hours=24 -F max_downloads=3 localhost:5000/upload
# {"id": "...", "download_url": "/download/...?token=...", "expires_at": "...", ...}
```

Expired blobs are rejected on download regardless; `cleanup_expired(app)`
in `app.py` reclaims the disk space and is meant to be called from cron.

## Tests

```bash
python -m unittest discover -s tests -v
```

Covers: encrypt/decrypt round-trip with unique nonces, wrong-key and
tampered-ciphertext rejection, wrong-AAD rejection, full HTTP
upload→download round-trip, ciphertext-on-disk-is-not-plaintext, token
stored hashed, wrong/missing token `403`, expired link `410` + cleanup,
max-downloads enforcement, wrong server key failing cleanly, oversize
`413`, bad input `400`, and revoke.

## Limitations

- Whole file is held in memory (hence the 10 MiB cap); streaming/chunked
  encryption would be needed for large files.
- No accounts, rate limiting, or virus scanning — add a reverse proxy
  with rate limits and HTTPS before exposing this publicly.
- Single-instance SQLite; horizontal scaling needs shared storage.
- Key rotation is not implemented: rotating `ENCRYPTION_KEY` orphans
  existing files (they fail with a clean `500`, never garbage output).

"""End-to-end and unit tests. Run: python -m unittest discover -s tests -v"""

import io
import sqlite3
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import cleanup_expired, create_app  # noqa: E402
from encryption import (  # noqa: E402
    InvalidTag,
    decrypt_bytes,
    encrypt_bytes,
    generate_key,
    key_from_base64,
    key_to_base64,
)
from storage import hash_token, utcnow  # noqa: E402


class EncryptionUnitTests(unittest.TestCase):
    def test_round_trip_and_unique_nonce(self):
        key = generate_key()
        nonce1, ct1 = encrypt_bytes(key, b"secret data", aad=b"file-1")
        nonce2, ct2 = encrypt_bytes(key, b"secret data", aad=b"file-1")
        self.assertNotEqual(nonce1, nonce2)
        self.assertNotEqual(ct1, ct2)
        self.assertEqual(decrypt_bytes(key, nonce1, ct1, aad=b"file-1"), b"secret data")

    def test_wrong_key_rejected(self):
        nonce, ct = encrypt_bytes(generate_key(), b"secret", aad=b"id")
        with self.assertRaises(InvalidTag):
            decrypt_bytes(generate_key(), nonce, ct, aad=b"id")

    def test_tampered_ciphertext_and_wrong_aad_rejected(self):
        key = generate_key()
        nonce, ct = encrypt_bytes(key, b"secret", aad=b"id-a")
        tampered = bytes([ct[0] ^ 1]) + ct[1:]
        with self.assertRaises(InvalidTag):
            decrypt_bytes(key, nonce, tampered, aad=b"id-a")
        with self.assertRaises(InvalidTag):
            decrypt_bytes(key, nonce, ct, aad=b"id-b")

    def test_key_base64_round_trip_and_validation(self):
        key = generate_key()
        self.assertEqual(key_from_base64(key_to_base64(key)), key)
        with self.assertRaises(ValueError):
            key_from_base64(key_to_base64(b"too short"))


class AppTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.key = generate_key()
        self.app = create_app(
            {
                "TESTING": True,
                "UPLOAD_DIR": str(root / "uploads"),
                "DATABASE": str(root / "test.db"),
                "ENCRYPTION_KEY": self.key,
                "MAX_CONTENT_LENGTH": 1024,  # small limit so the 413 test is fast
            }
        )
        self.client = self.app.test_client()
        self.db_path = str(root / "test.db")
        self.upload_dir = root / "uploads"

    def tearDown(self):
        self.tmp.cleanup()

    def upload(self, data=b"hello vault", name="hello.txt", **form):
        form.setdefault("expiry_hours", "24")
        return self.client.post(
            "/upload",
            data={"file": (io.BytesIO(data), name), **form},
            content_type="multipart/form-data",
        )

    def test_upload_download_round_trip(self):
        res = self.upload()
        self.assertEqual(res.status_code, 201)
        payload = res.get_json()
        self.assertEqual(payload["size_bytes"], len(b"hello vault"))
        got = self.client.get(payload["download_url"])
        self.assertEqual(got.status_code, 200)
        self.assertEqual(got.data, b"hello vault")
        self.assertIn("hello.txt", got.headers["Content-Disposition"])

    def test_ciphertext_on_disk_is_not_plaintext_and_token_hashed(self):
        payload = self.upload(data=b"TOP-SECRET-CONTENTS").get_json()
        blob = (self.upload_dir / f"{payload['id']}.bin").read_bytes()
        self.assertNotIn(b"TOP-SECRET-CONTENTS", blob)
        token = payload["download_url"].split("token=")[1]
        with sqlite3.connect(self.db_path) as conn:
            (stored,) = conn.execute(
                "SELECT token_hash FROM files WHERE id = ?", (payload["id"],)
            ).fetchone()
        self.assertNotEqual(stored, token)
        self.assertEqual(stored, hash_token(token))

    def test_wrong_and_missing_token_rejected(self):
        payload = self.upload().get_json()
        self.assertEqual(self.client.get(f"/download/{payload['id']}?token=wrong").status_code, 403)
        self.assertEqual(self.client.get(f"/download/{payload['id']}").status_code, 403)
        self.assertEqual(self.client.get("/download/does-not-exist?token=x").status_code, 404)

    def test_expired_link_rejected_and_cleanup_removes_it(self):
        payload = self.upload().get_json()
        past = (utcnow() - timedelta(hours=1)).isoformat()
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("UPDATE files SET expires_at = ? WHERE id = ?", (past, payload["id"]))
        self.assertEqual(self.client.get(payload["download_url"]).status_code, 410)
        self.assertEqual(cleanup_expired(self.app), 1)
        self.assertFalse((self.upload_dir / f"{payload['id']}.bin").exists())

    def test_max_downloads_enforced(self):
        payload = self.upload(max_downloads="1").get_json()
        self.assertEqual(self.client.get(payload["download_url"]).status_code, 200)
        self.assertEqual(self.client.get(payload["download_url"]).status_code, 410)

    def test_wrong_server_key_fails_cleanly(self):
        payload = self.upload().get_json()
        other = create_app(
            {
                "TESTING": True,
                "UPLOAD_DIR": str(self.upload_dir),
                "DATABASE": self.db_path,
                "ENCRYPTION_KEY": generate_key(),  # different key, same data
            }
        )
        res = other.test_client().get(payload["download_url"])
        self.assertEqual(res.status_code, 500)
        self.assertNotIn(b"hello vault", res.data)

    def test_oversize_and_bad_input_rejected(self):
        self.assertEqual(self.upload(data=b"x" * 2048).status_code, 413)
        self.assertEqual(self.upload(expiry_hours="9999").status_code, 400)
        self.assertEqual(self.upload(max_downloads="0").status_code, 400)
        self.assertEqual(self.client.post("/upload", data={}).status_code, 400)

    def test_revoke_kills_link(self):
        payload = self.upload().get_json()
        token = payload["download_url"].split("token=")[1]
        bad = self.client.post(f"/api/files/{payload['id']}/revoke?token=nope")
        self.assertEqual(bad.status_code, 403)
        ok = self.client.post(f"/api/files/{payload['id']}/revoke?token={token}")
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(self.client.get(payload["download_url"]).status_code, 404)

    def test_health_and_index(self):
        self.assertEqual(self.client.get("/health").get_json(), {"status": "ok"})
        self.assertEqual(self.client.get("/").status_code, 200)


if __name__ == "__main__":
    unittest.main()

"""AES-256-GCM encryption helpers.

Design notes (see README for the full discussion):
- Every file gets a fresh random 96-bit nonce, so encrypting the same
  plaintext twice never produces the same ciphertext.
- The file id is passed as Additional Authenticated Data (AAD). GCM
  authenticates the AAD without encrypting it, which binds a ciphertext
  blob to its database row: swapping two blobs on disk makes decryption
  fail instead of silently returning the wrong file.
- GCM is authenticated encryption: if even one bit of the ciphertext,
  nonce, or tag is altered, decryption raises ``InvalidTag`` rather than
  returning corrupted plaintext.
"""

from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_BYTES = 32  # AES-256
NONCE_BYTES = 12  # 96-bit nonce, the size GCM is designed for

__all__ = [
    "InvalidTag",
    "generate_key",
    "key_from_base64",
    "key_to_base64",
    "encrypt_bytes",
    "decrypt_bytes",
]


def generate_key() -> bytes:
    """Return a fresh random 256-bit key."""
    return AESGCM.generate_key(bit_length=256)


def key_to_base64(key: bytes) -> str:
    """Encode a key for storage in an environment variable."""
    return base64.urlsafe_b64encode(key).decode("ascii")


def key_from_base64(value: str) -> bytes:
    """Decode and validate a base64-encoded key from configuration.

    Raises ValueError with a human-readable message instead of letting a
    malformed key fail later, deep inside an upload request.
    """
    try:
        key = base64.urlsafe_b64decode(value.encode("ascii"))
    except Exception as exc:  # binascii.Error and friends
        raise ValueError("ENCRYPTION_KEY is not valid base64") from exc
    if len(key) != KEY_BYTES:
        raise ValueError(
            f"ENCRYPTION_KEY must decode to {KEY_BYTES} bytes, got {len(key)}"
        )
    return key


def encrypt_bytes(key: bytes, plaintext: bytes, aad: bytes) -> tuple[bytes, bytes]:
    """Encrypt ``plaintext``; return ``(nonce, ciphertext_with_tag)``."""
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def decrypt_bytes(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    """Decrypt and authenticate. Raises InvalidTag on any tampering
    or if ``key``/``aad`` do not match the ones used at encryption time."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)

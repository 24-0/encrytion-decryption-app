"""Encryption logic: password + file bytes -> .enc blob."""

import os
import struct

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto_core import (
    MAGIC, SALT_SIZE, NONCE_SIZE, PBKDF2_ITERATIONS, MAX_NAME_BYTES,
    CryptoError, derive_key,
)


def encrypt_bytes(data: bytes, password: str, original_name: str = "file") -> bytes:
    """Encrypt raw bytes and return the complete .enc file contents."""
    if not password:
        raise CryptoError("Password must not be empty.")

    name_bytes = original_name.encode("utf-8")[:MAX_NAME_BYTES]

    # Fresh random salt AND nonce for every single encryption.
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt, PBKDF2_ITERATIONS)

    header = (
        MAGIC
        + struct.pack(">I", PBKDF2_ITERATIONS)
        + salt
        + nonce
        + struct.pack(">H", len(name_bytes))
        + name_bytes
    )

    # The header is authenticated (AAD) so it cannot be altered unnoticed.
    ciphertext = AESGCM(key).encrypt(nonce, data, header)
    return header + ciphertext


def encrypt_file(in_path: str, out_path: str, password: str) -> int:
    """Encrypt in_path into out_path. Returns the plaintext size in bytes."""
    try:
        with open(in_path, "rb") as f:
            data = f.read()
    except OSError as exc:
        raise CryptoError("Could not read the selected file.") from exc

    blob = encrypt_bytes(data, password, os.path.basename(in_path))

    try:
        with open(out_path, "wb") as f:
            f.write(blob)
    except OSError as exc:
        raise CryptoError("Could not write the encrypted file.") from exc
    return len(data)

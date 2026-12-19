"""Decryption logic: .enc blob + password -> original bytes."""

import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto_core import (
    MAGIC, SALT_SIZE, NONCE_SIZE, MAX_ITERATIONS, CryptoError, derive_key,
)

_FIXED_HEADER = len(MAGIC) + 4 + SALT_SIZE + NONCE_SIZE + 2
_TAG_SIZE = 16


def decrypt_bytes(blob: bytes, password: str):
    """Return (plaintext, original_filename). Raises CryptoError on any failure.

    GCM verifies the authentication tag before returning anything, so a wrong
    password or modified file never yields partial/garbage plaintext.
    """
    if not password:
        raise CryptoError("Password must not be empty.")
    if len(blob) < _FIXED_HEADER + _TAG_SIZE or not blob.startswith(MAGIC):
        raise CryptoError("This is not a valid encrypted file from this tool.")

    pos = len(MAGIC)
    (iterations,) = struct.unpack(">I", blob[pos:pos + 4]); pos += 4
    salt = blob[pos:pos + SALT_SIZE]; pos += SALT_SIZE
    nonce = blob[pos:pos + NONCE_SIZE]; pos += NONCE_SIZE
    (name_len,) = struct.unpack(">H", blob[pos:pos + 2]); pos += 2

    if not 1 <= iterations <= MAX_ITERATIONS:
        raise CryptoError("Encrypted file header is corrupted.")
    if len(blob) < pos + name_len + _TAG_SIZE:
        raise CryptoError("Encrypted file is truncated or corrupted.")

    name = blob[pos:pos + name_len].decode("utf-8", errors="replace"); pos += name_len
    header = blob[:pos]
    ciphertext = blob[pos:]

    key = derive_key(password, salt, iterations)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise CryptoError(
            "Decryption failed: wrong password, or the file has been modified."
        ) from None
    return plaintext, name


def decrypt_file(in_path: str, out_dir: str, password: str):
    """Decrypt in_path into out_dir. Returns (output_path, size).

    The output file is only created after authentication succeeds.
    """
    try:
        with open(in_path, "rb") as f:
            blob = f.read()
    except OSError as exc:
        raise CryptoError("Could not read the selected file.") from exc

    plaintext, name = decrypt_bytes(blob, password)
    safe_name = os.path.basename(name.replace("\\", "/")) or "decrypted_file"
    out_path = os.path.join(out_dir, safe_name)

    # Never silently overwrite an existing file.
    base, ext = os.path.splitext(out_path)
    n = 1
    while os.path.exists(out_path):
        out_path = f"{base}_{n}{ext}"
        n += 1

    try:
        with open(out_path, "wb") as f:
            f.write(plaintext)
    except OSError as exc:
        raise CryptoError("Could not write the decrypted file.") from exc
    return out_path, len(plaintext)

"""Shared constants and the key-derivation function.

File format (.enc), all integers big-endian:

    magic        5 bytes   b"FENC1"
    iterations   4 bytes   PBKDF2 iteration count used for this file
    salt        16 bytes   random, unique per encryption
    nonce       12 bytes   random, unique per encryption (AES-GCM)
    name_len     2 bytes   length of original filename (UTF-8)
    name         N bytes   original filename
    ciphertext   rest      AES-256-GCM ciphertext + 16-byte auth tag

Everything before the ciphertext is passed to AES-GCM as "associated data",
so tampering with the header (salt, nonce, iterations, filename) is detected
just like tampering with the ciphertext.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"FENC1"
SALT_SIZE = 16
NONCE_SIZE = 12          # 96-bit nonce, the recommended size for GCM
KEY_SIZE = 32            # 32 bytes = 256-bit key -> AES-256
PBKDF2_ITERATIONS = 600_000   # OWASP recommendation for PBKDF2-HMAC-SHA256
MAX_ITERATIONS = 5_000_000    # refuse absurd values from a hostile file header
MAX_NAME_BYTES = 255
ALGORITHM_NAME = "AES-256-GCM"


class CryptoError(Exception):
    """Raised for any encryption/decryption failure with a user-safe message."""


def derive_key(password: str, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    """Turn a password into a 256-bit key using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))

import os

import pytest

from encryption import CryptoError, decrypt_bytes, decrypt_file, encrypt_bytes


@pytest.fixture(scope="module")
def blob():
    return encrypt_bytes(b"top secret contents", "right-password", "secret.txt")


def test_correct_password_restores_original(blob):
    plain, name = decrypt_bytes(blob, "right-password")
    assert plain == b"top secret contents" and name == "secret.txt"


def test_wrong_password_fails(blob):
    with pytest.raises(CryptoError, match="wrong password"):
        decrypt_bytes(blob, "wrong-password")


def test_empty_password_fails(blob):
    with pytest.raises(CryptoError):
        decrypt_bytes(blob, "")


@pytest.mark.parametrize("where", ["ciphertext", "tag", "salt", "nonce", "filename", "iterations"])
def test_any_modification_is_detected(blob, where):
    from encryption.crypto_core import MAGIC, SALT_SIZE
    idx = {
        "iterations": len(MAGIC),                 # inside iteration count (stays in valid range)
        "salt": len(MAGIC) + 4,
        "nonce": len(MAGIC) + 4 + SALT_SIZE,
        "filename": len(MAGIC) + 4 + SALT_SIZE + 12 + 2,
        "ciphertext": len(blob) - 20,
        "tag": len(blob) - 1,
    }[where]
    tampered = bytearray(blob)
    tampered[idx] ^= 0x01
    with pytest.raises(CryptoError):
        decrypt_bytes(bytes(tampered), "right-password")


def test_truncated_file_fails(blob):
    with pytest.raises(CryptoError):
        decrypt_bytes(blob[:-5], "right-password")
    with pytest.raises(CryptoError):
        decrypt_bytes(blob[:10], "right-password")


def test_non_encrypted_file_rejected():
    with pytest.raises(CryptoError, match="not a valid"):
        decrypt_bytes(b"just a normal text file, nothing to see" * 3, "pw")


def test_huge_iteration_count_in_header_rejected(blob):
    # A hostile file must not be able to make us hash for hours.
    from encryption.crypto_core import MAGIC
    evil = bytearray(blob)
    evil[len(MAGIC):len(MAGIC) + 4] = (4_000_000_000).to_bytes(4, "big")
    with pytest.raises(CryptoError):
        decrypt_bytes(bytes(evil), "right-password")


def test_no_output_file_created_on_failure(tmp_path, blob):
    enc = tmp_path / "x.enc"; enc.write_bytes(blob)
    out = tmp_path / "out"; out.mkdir()
    with pytest.raises(CryptoError):
        decrypt_file(str(enc), str(out), "wrong-password")
    assert os.listdir(out) == []


def test_path_traversal_in_stored_filename_is_neutralised(tmp_path):
    evil = encrypt_bytes(b"x", "pw-12345678", "../../etc/evil.txt")
    enc = tmp_path / "e.enc"; enc.write_bytes(evil)
    out = tmp_path / "out"; out.mkdir()
    path, _ = decrypt_file(str(enc), str(out), "pw-12345678")
    assert os.path.dirname(os.path.abspath(path)) == str(out)


def test_existing_file_not_overwritten(tmp_path, blob):
    enc = tmp_path / "x.enc"; enc.write_bytes(blob)
    out = tmp_path / "out"; out.mkdir()
    (out / "secret.txt").write_text("precious")
    path, _ = decrypt_file(str(enc), str(out), "right-password")
    assert (out / "secret.txt").read_text() == "precious"
    assert os.path.basename(path) != "secret.txt"

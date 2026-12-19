import os

import pytest

from encryption import CryptoError, decrypt_bytes, encrypt_bytes
from encryption.crypto_core import MAGIC, SALT_SIZE, NONCE_SIZE


def test_encrypt_txt_file_roundtrip(tmp_path):
    from encryption import encrypt_file, decrypt_file
    src = tmp_path / "student_record.txt"
    src.write_text("Student Name: Rahul\nRoll Number: 101\n")
    enc = tmp_path / "student_record.enc"
    encrypt_file(str(src), str(enc), "correct horse battery")
    assert enc.read_bytes().startswith(MAGIC)
    assert b"Rahul" not in enc.read_bytes()          # ciphertext is unreadable

    out_dir = tmp_path / "out"; out_dir.mkdir()
    out_path, size = decrypt_file(str(enc), str(out_dir), "correct horse battery")
    assert open(out_path, "rb").read() == src.read_bytes()
    assert size == src.stat().st_size


def test_binary_data_pdf_and_image_like_bytes():
    pdf_like = b"%PDF-1.7\n" + os.urandom(5000)
    png_like = b"\x89PNG\r\n\x1a\n" + os.urandom(5000)
    for data in (pdf_like, png_like):
        blob = encrypt_bytes(data, "pw-12345678", "x.bin")
        plain, name = decrypt_bytes(blob, "pw-12345678")
        assert plain == data and name == "x.bin"


def test_empty_file_is_handled():
    blob = encrypt_bytes(b"", "pw-12345678", "empty.txt")
    plain, name = decrypt_bytes(blob, "pw-12345678")
    assert plain == b"" and name == "empty.txt"


def test_empty_password_rejected():
    with pytest.raises(CryptoError):
        encrypt_bytes(b"data", "", "f.txt")


def test_same_file_twice_gives_different_output():
    a = encrypt_bytes(b"same data", "pw-12345678", "f.txt")
    b = encrypt_bytes(b"same data", "pw-12345678", "f.txt")
    assert a != b
    # Different salt and different nonce each time.
    s = len(MAGIC) + 4
    assert a[s:s + SALT_SIZE] != b[s:s + SALT_SIZE]
    n = s + SALT_SIZE
    assert a[n:n + NONCE_SIZE] != b[n:n + NONCE_SIZE]


def test_unicode_password_and_filename():
    blob = encrypt_bytes(b"hello", "pässwörd-密码-🔑", "résumé.pdf")
    plain, name = decrypt_bytes(blob, "pässwörd-密码-🔑")
    assert plain == b"hello" and name == "résumé.pdf"

"""End-to-end tests of the Flask routes."""

import io
import re

from database import FileOperation


def _token(client, path="/encrypt"):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', html).group(1)


def _encrypt(client, content=b"hello world", name="note.txt", pw="strong-password-1", confirm=None):
    return client.post("/encrypt", data={
        "csrf_token": _token(client),
        "file": (io.BytesIO(content), name),
        "password": pw,
        "confirm_password": pw if confirm is None else confirm,
    }, content_type="multipart/form-data")


def test_pages_load(client):
    for path in ("/", "/encrypt", "/decrypt", "/history"):
        assert client.get(path).status_code == 200


def test_full_encrypt_download_decrypt_cycle(client, app):
    original = b"confidential report \x00\x01\x02" * 50
    r = _encrypt(client, original, "report.pdf")
    assert r.status_code == 302 and "/result/" in r.headers["Location"]

    dl = client.get("/download/1")
    assert dl.status_code == 200
    encrypted = dl.data
    assert original not in encrypted
    assert "report.pdf.enc" in dl.headers["Content-Disposition"]

    r = client.post("/decrypt", data={
        "csrf_token": _token(client, "/decrypt"),
        "file": (io.BytesIO(encrypted), "report.pdf.enc"),
        "password": "strong-password-1",
    }, content_type="multipart/form-data")
    assert r.status_code == 302 and "/result/" in r.headers["Location"]
    assert client.get("/download/2").data == original

    with app.app_context():
        ops = FileOperation.query.order_by(FileOperation.id).all()
        assert [(o.operation_type, o.operation_status) for o in ops] == [
            ("Encrypt", "Success"), ("Decrypt", "Success")]


def test_wrong_password_shows_error_and_logs_failure(client, app):
    _encrypt(client, b"data", "a.txt")
    encrypted = client.get("/download/1").data
    r = client.post("/decrypt", data={
        "csrf_token": _token(client, "/decrypt"),
        "file": (io.BytesIO(encrypted), "a.txt.enc"),
        "password": "nope-nope-nope",
    }, content_type="multipart/form-data", follow_redirects=True)
    assert b"wrong password" in r.data
    with app.app_context():
        last = FileOperation.query.order_by(FileOperation.id.desc()).first()
        assert (last.operation_type, last.operation_status) == ("Decrypt", "Failed")
    assert client.get("/download/2").status_code == 404   # failed op has no download


def test_tampered_upload_rejected(client):
    _encrypt(client, b"data", "a.txt")
    blob = bytearray(client.get("/download/1").data)
    blob[-1] ^= 1
    r = client.post("/decrypt", data={
        "csrf_token": _token(client, "/decrypt"),
        "file": (io.BytesIO(bytes(blob)), "a.enc"),
        "password": "strong-password-1",
    }, content_type="multipart/form-data", follow_redirects=True)
    assert b"modified" in r.data


def test_validation_errors(client):
    # empty password
    r = _encrypt(client, pw="", confirm="")
    assert b"Password must not be empty" in client.get(r.headers["Location"]).data
    # mismatch
    r = _encrypt(client, pw="strong-password-1", confirm="different-password")
    assert b"do not match" in client.get(r.headers["Location"]).data
    # too short
    r = _encrypt(client, pw="short", confirm="short")
    assert b"at least" in client.get(r.headers["Location"]).data
    # no file
    r = client.post("/encrypt", data={
        "csrf_token": _token(client), "password": "strong-password-1",
        "confirm_password": "strong-password-1"})
    assert b"select a file" in client.get(r.headers["Location"]).data


def test_empty_file_can_be_encrypted(client):
    r = _encrypt(client, b"", "empty.txt")
    assert r.status_code == 302 and "/result/" in r.headers["Location"]


def test_oversized_file_handled_safely(client):
    r = client.post("/encrypt", data={
        "csrf_token": _token(client),
        "file": (io.BytesIO(b"A" * (2 * 1024 * 1024)), "big.bin"),
        "password": "strong-password-1", "confirm_password": "strong-password-1",
    }, content_type="multipart/form-data", follow_redirects=True)
    assert b"too large" in r.data


def test_csrf_required(client):
    r = client.post("/encrypt", data={"password": "x"})
    assert r.status_code == 400


def test_download_unknown_id_404(client):
    assert client.get("/download/999").status_code == 404


def test_password_never_stored(client, app):
    secret = "my-very-unique-password-XYZ"
    _encrypt(client, b"data", "a.txt", pw=secret)
    with open(app.config["SQLALCHEMY_DATABASE_URI"].replace("sqlite:///", ""), "rb") as f:
        assert secret.encode() not in f.read()

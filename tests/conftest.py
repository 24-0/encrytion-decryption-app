import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402


@pytest.fixture()
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "SQLALCHEMY_DATABASE_URI": "sqlite:///" + str(tmp_path / "test.db"),
        "UPLOAD_FOLDER": str(tmp_path / "up"),
        "ENCRYPTED_FOLDER": str(tmp_path / "enc"),
        "DECRYPTED_FOLDER": str(tmp_path / "dec"),
        "MAX_CONTENT_LENGTH": 1024 * 1024,  # 1 MB so the large-file test is quick
    })
    return app


@pytest.fixture()
def client(app):
    return app.test_client()

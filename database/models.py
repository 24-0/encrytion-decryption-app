"""SQLAlchemy models: users, file_operations, application_settings.

Only metadata is stored. Passwords, keys and file contents never touch the DB.
"""

from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def _now():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    email = db.Column(db.String(150))
    password_hash = db.Column(db.String(255))   # login hash only; unused in single-user mode
    created_at = db.Column(db.DateTime, default=_now)

    operations = db.relationship("FileOperation", backref="user", lazy=True)
    settings = db.relationship("ApplicationSetting", backref="user", lazy=True)


class FileOperation(db.Model):
    __tablename__ = "file_operations"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    original_filename = db.Column(db.String(255))
    encrypted_filename = db.Column(db.String(255))
    output_filename = db.Column(db.String(255))      # stored file offered for download
    operation_type = db.Column(db.String(20), nullable=False)    # Encrypt / Decrypt
    algorithm = db.Column(db.String(50), default="AES-256-GCM")
    file_size = db.Column(db.BigInteger, default=0)
    operation_status = db.Column(db.String(30), nullable=False)  # Success / Failed
    created_at = db.Column(db.DateTime, default=_now)


class ApplicationSetting(db.Model):
    __tablename__ = "application_settings"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    default_output_path = db.Column(db.Text)
    theme = db.Column(db.String(20), default="Light")
    created_at = db.Column(db.DateTime, default=_now)
    updated_at = db.Column(db.DateTime, default=_now, onupdate=_now)

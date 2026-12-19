"""Flask application: File Encryption and Decryption Tool."""

import os
import secrets
import uuid

from flask import (
    Flask, abort, flash, redirect, render_template, request, send_from_directory,
    session, url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from config import Config
from database import db, User, FileOperation, ApplicationSetting
from encryption import (
    ALGORITHM_NAME, CryptoError, decrypt_bytes, encrypt_bytes,
)


def create_app(config_overrides=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    if config_overrides:
        app.config.update(config_overrides)

    for folder in (
        app.config["UPLOAD_FOLDER"],
        app.config["ENCRYPTED_FOLDER"],
        app.config["DECRYPTED_FOLDER"],
        os.path.join(app.root_path, "instance"),
    ):
        os.makedirs(folder, exist_ok=True)

    db.init_app(app)
    with app.app_context():
        db.create_all()
        _ensure_default_user()

    register_security(app)
    register_routes(app)
    return app


def _ensure_default_user():
    """Single local user for the first version of the app."""
    user = User.query.filter_by(username="local").first()
    if not user:
        user = User(username="local")
        db.session.add(user)
        db.session.commit()
        db.session.add(ApplicationSetting(user_id=user.id))
        db.session.commit()
    return user


def current_user():
    return User.query.filter_by(username="local").first()


# --------------------------------------------------------------------------- security

def register_security(app):
    @app.before_request
    def csrf_protect():
        if "csrf" not in session:
            session["csrf"] = secrets.token_hex(16)
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            if not secrets.compare_digest(sent, session["csrf"]):
                abort(400, "Invalid or missing CSRF token.")

    @app.context_processor
    def inject_csrf():
        return {"csrf_token": session.get("csrf", "")}

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' https://cdn.jsdelivr.net; "
            "script-src 'self' https://cdn.jsdelivr.net; img-src 'self' data:"
        )
        return resp

    @app.errorhandler(RequestEntityTooLarge)
    def too_large(_e):
        limit = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
        flash(f"File is too large. Maximum allowed size is {limit} MB.", "danger")
        return redirect(request.referrer or url_for("index"))


# --------------------------------------------------------------------------- helpers

def _log(user, op_type, status, original, encrypted, output, size):
    db.session.add(FileOperation(
        user_id=user.id,
        original_filename=(original or "")[:255],
        encrypted_filename=(encrypted or "")[:255],
        output_filename=output,
        operation_type=op_type,
        algorithm=ALGORITHM_NAME,
        file_size=size,
        operation_status=status,
    ))
    db.session.commit()


def _validate_inputs(upload, password, confirm=None, min_len=1):
    """Return an error message, or None if everything is fine."""
    if upload is None or not upload.filename:
        return "Please select a file."
    if not secure_filename(upload.filename):
        return "Invalid file name."
    if not password:
        return "Password must not be empty."
    if confirm is not None:
        if len(password) < min_len:
            return f"Password must be at least {min_len} characters long."
        if password != confirm:
            return "Passwords do not match."
    return None


# --------------------------------------------------------------------------- routes

def register_routes(app):

    @app.get("/")
    def index():
        user = current_user()
        q = FileOperation.query.filter_by(user_id=user.id)
        stats = {
            "encrypted": q.filter_by(operation_type="Encrypt", operation_status="Success").count(),
            "decrypted": q.filter_by(operation_type="Decrypt", operation_status="Success").count(),
            "failed": q.filter_by(operation_status="Failed").count(),
        }
        recent = q.order_by(FileOperation.created_at.desc()).limit(5).all()
        return render_template("index.html", stats=stats, recent=recent)

    @app.route("/encrypt", methods=["GET", "POST"])
    def encrypt():
        if request.method == "GET":
            return render_template("encrypt.html", min_len=app.config["MIN_PASSWORD_LENGTH"])

        upload = request.files.get("file")
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")
        err = _validate_inputs(upload, password, confirm, app.config["MIN_PASSWORD_LENGTH"])
        if err:
            flash(err, "danger")
            return redirect(url_for("encrypt"))

        user = current_user()
        original = secure_filename(upload.filename)
        try:
            data = upload.read()
            blob = encrypt_bytes(data, password, original)
            stored = f"{uuid.uuid4().hex}.enc"
            with open(os.path.join(app.config["ENCRYPTED_FOLDER"], stored), "wb") as f:
                f.write(blob)
        except (CryptoError, OSError) as exc:
            _log(user, "Encrypt", "Failed", original, None, None, 0)
            flash(str(exc) if isinstance(exc, CryptoError) else "Encryption failed.", "danger")
            return redirect(url_for("encrypt"))

        _log(user, "Encrypt", "Success", original, original + ".enc", stored, len(data))
        op = FileOperation.query.order_by(FileOperation.id.desc()).first()
        flash(f"'{original}' encrypted successfully.", "success")
        return redirect(url_for("result", op_id=op.id))

    @app.route("/decrypt", methods=["GET", "POST"])
    def decrypt():
        if request.method == "GET":
            return render_template("decrypt.html")

        upload = request.files.get("file")
        password = request.form.get("password", "")
        err = _validate_inputs(upload, password)
        if err:
            flash(err, "danger")
            return redirect(url_for("decrypt"))

        user = current_user()
        uploaded_name = secure_filename(upload.filename)
        try:
            plaintext, original = decrypt_bytes(upload.read(), password)
            safe_original = secure_filename(os.path.basename(original.replace("\\", "/"))) or "decrypted_file"
            stored = f"{uuid.uuid4().hex}_{safe_original}"
            # Only written AFTER GCM authentication succeeded.
            with open(os.path.join(app.config["DECRYPTED_FOLDER"], stored), "wb") as f:
                f.write(plaintext)
        except (CryptoError, OSError) as exc:
            _log(user, "Decrypt", "Failed", None, uploaded_name, None, 0)
            flash(str(exc) if isinstance(exc, CryptoError) else "Decryption failed.", "danger")
            return redirect(url_for("decrypt"))

        _log(user, "Decrypt", "Success", safe_original, uploaded_name, stored, len(plaintext))
        op = FileOperation.query.order_by(FileOperation.id.desc()).first()
        flash(f"'{safe_original}' restored successfully.", "success")
        return redirect(url_for("result", op_id=op.id))

    @app.get("/result/<int:op_id>")
    def result(op_id):
        op = _own_operation_or_404(op_id)
        return render_template("result.html", op=op)

    @app.get("/history")
    def history():
        user = current_user()
        ops = (FileOperation.query.filter_by(user_id=user.id)
               .order_by(FileOperation.created_at.desc()).limit(200).all())
        return render_template("history.html", ops=ops)

    @app.get("/download/<int:op_id>")
    def download(op_id):
        op = _own_operation_or_404(op_id)
        if op.operation_status != "Success" or not op.output_filename:
            abort(404)
        folder = (app.config["ENCRYPTED_FOLDER"] if op.operation_type == "Encrypt"
                  else app.config["DECRYPTED_FOLDER"])
        download_name = op.encrypted_filename if op.operation_type == "Encrypt" else op.original_filename
        # send_from_directory refuses paths that escape the folder.
        return send_from_directory(folder, op.output_filename, as_attachment=True,
                                   download_name=download_name)

    def _own_operation_or_404(op_id):
        op = db.session.get(FileOperation, op_id)
        user = current_user()
        if op is None or op.user_id != user.id:
            abort(404)
        return op


app = create_app()

if __name__ == "__main__":
    # debug=False on purpose: the Werkzeug debugger allows code execution.
    app.run(host="127.0.0.1", port=5000, debug=False)

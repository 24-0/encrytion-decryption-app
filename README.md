# CipherVault: File Encryption and Decryption Tool

A Python/Flask web application that encrypts and decrypts files with **AES-256-GCM**, using a key derived from the user's password with **PBKDF2-HMAC-SHA256**. Operation history is stored in SQLite.

## Problem statement

Confidential files (certificates, financial records, business documents) are often stored or shared without protection. If a laptop or USB drive is lost, or a file is sent over an insecure channel, anyone can read it. This tool turns a file into unreadable ciphertext that only the correct password can restore, and detects any tampering.

## Features

- Encrypt any file with a password (AES-256-GCM, authenticated encryption)
- Decrypt with the correct password; wrong password or modified file is rejected
- No partial output: a decrypted file is only written after authentication succeeds
- Password strength meter and confirm-password check
- Dashboard with encrypted / decrypted / failed counts and recent activity
- Full activity history (metadata only) in SQLite, with download links
- Security hardening: CSRF protection, upload size limit, filename sanitising, security headers, path-traversal protection

## Technology stack

| Component | Technology |
|---|---|
| Language | Python 3 |
| Backend | Flask, Flask-SQLAlchemy |
| Crypto | `cryptography` library: AES-256-GCM, PBKDF2-HMAC-SHA256 |
| Database | SQLite |
| Frontend | HTML, CSS, Bootstrap 5, a little JavaScript |
| Tests | pytest |

## How the encryption works

**Encrypt**
1. Generate a random 16-byte **salt** and a random 12-byte **nonce** (new ones for every file).
2. Derive a 256-bit key: `PBKDF2-HMAC-SHA256(password, salt, 600,000 iterations)`.
3. Encrypt with AES-256-GCM. The file header is passed as *associated data*, so it is authenticated too.
4. Save `header || ciphertext || auth tag` as a `.enc` file.

**Decrypt**
1. Read salt, nonce and iteration count from the header.
2. Re-derive the key from the password.
3. AES-GCM checks the authentication tag **before** returning any data. If the password is wrong or any byte was changed, it fails and nothing is written.

**`.enc` file layout**

```
magic "FENC1" (5) | iterations (4) | salt (16) | nonce (12) | name length (2) | original filename | ciphertext + 16-byte tag
```

## Project structure

```
file-encryption-tool/
├── app.py                 Flask app, routes, CSRF, security headers
├── config.py              Settings (size limit, folders, DB)
├── encryption/
│   ├── crypto_core.py     Constants, file format, PBKDF2 key derivation
│   ├── encrypt.py         Encryption logic
│   └── decrypt.py         Decryption logic
├── database/models.py     users, file_operations, application_settings
├── templates/             base, index, encrypt, decrypt, result, history
├── static/                css/style.css, js/script.js
├── encrypted_files/       Encrypted outputs (git-ignored)
├── decrypted_files/       Decrypted outputs (git-ignored)
├── tests/                 31 automated tests
└── requirements.txt
```

## Installation

```bash
git clone <your-repo-url>
cd file-encryption-tool

python -m venv venv
# Windows:  venv\Scripts\activate
# Linux/macOS:  source venv/bin/activate

pip install -r requirements.txt
python app.py
```

Open <http://127.0.0.1:5000>.

Optional: set a stable session key with `SECRET_KEY=<random string>` in your environment.

## How to use

1. **Encrypt**: choose a file, enter and confirm a password, click *Encrypt*, then download the `.enc` file.
2. **Decrypt**: choose the `.enc` file, enter the password, click *Decrypt*, then download the restored file.
3. **History / Dashboard**: review past operations and statistics.

## Testing

```bash
python -m pytest -v
```

| Scenario from the test plan | Covered by |
|---|---|
| Encrypt TXT / PDF / image (binary) | `test_encrypt_txt_file_roundtrip`, `test_binary_data_pdf_and_image_like_bytes` |
| Decrypt with correct password restores original | `test_correct_password_restores_original` |
| Wrong password shows error | `test_wrong_password_fails`, `test_wrong_password_shows_error_and_logs_failure` |
| Modified ciphertext → authentication failure | `test_any_modification_is_detected` (ciphertext, tag, salt, nonce, filename, iterations) |
| Invalid / unsupported file | `test_non_encrypted_file_rejected`, `test_truncated_file_fails` |
| Empty file | `test_empty_file_is_handled`, `test_empty_file_can_be_encrypted` |
| Empty password | `test_empty_password_rejected`, `test_validation_errors` |
| Same file twice → different output | `test_same_file_twice_gives_different_output` |
| Very large file | `test_oversized_file_handled_safely` |
| No output created on failure | `test_no_output_file_created_on_failure` |
| Password never stored | `test_password_never_stored` |

## Security considerations

- Passwords and keys are never stored or logged; the database holds metadata only.
- Fresh random salt and nonce per encryption (nonce reuse under one key would break GCM).
- 600,000 PBKDF2 iterations (OWASP guidance for PBKDF2-HMAC-SHA256); the count is stored in the file so it can be raised later, and a cap rejects hostile headers.
- Header is authenticated, so tampering with any part of the file is detected.
- Stored filenames are sanitised and downloads are served only from fixed folders (no path traversal); existing files are never overwritten.
- CSRF tokens on every POST, `nosniff` / `X-Frame-Options` / CSP / `no-store` headers.
- Runs on `127.0.0.1` with `debug=False` (the Werkzeug debugger allows code execution).

**Known limitations**
- The whole file is read into memory, so uploads are capped at 25 MB.
- Single local user; there is no login. This tool is intended for local use, not for exposing to the internet.
- Output files remain on disk in `encrypted_files/` and `decrypted_files/` until deleted.
- There is no password recovery by design.

## Future enhancements

- Chunked authenticated encryption for large files
- Multi-user accounts with login (the `users` table is already in place)
- RSA key exchange and secure file sharing
- Password generator, automatic cleanup of old output files, Argon2id key derivation

## Screenshots

_Add screenshots of the Dashboard, Encrypt, Decrypt and History pages here before submitting._

## Author

Your Name

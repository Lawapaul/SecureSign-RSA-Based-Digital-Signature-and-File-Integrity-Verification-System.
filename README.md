# SecureSign: RSA-Based Digital Signature and File Integrity Verification System

SecureSign is a Flask-based mini project for document signing, signature verification, user-specific verification access control, and tamper detection using RSA and SHA-256.

## Features

- Add users dynamically and generate RSA key pairs for them
- Sign uploaded files using the signer's private key
- Restrict verification to a selected allowed verifier
- Detect tampering by verifying the signature against the current stored file
- Keep audit logs for sign, verify, and tamper actions

## Project Structure

```text
Crypto Project/
├── app.py
├── README.md
├── templates/
│   └── index.html
├── data/
│   ├── config/
│   │   └── users.json
│   ├── keys/
│   ├── logs/
│   │   ├── app.log
│   │   └── debug.log
│   ├── signatures/
│   └── uploads/
├── scripts/
│   └── performance_analysis.py
├── samples/
│   └── hash_benchmark/
├── tests/
│   └── test_app.py
└── cryptovenv/
```

## How It Works

1. A user uploads a file and chooses `Sign`, `Verify`, or `Tamper`.
2. The app calculates the SHA-256 hash of the stored file.
3. During signing, the signer's private key signs the file hash plus metadata.
4. During verification, the signer's public key validates the signature against the current stored file hash.
5. If the file contents were modified after signing, verification fails and tampering is detected.

## Run The App

```bash
./cryptovenv/bin/python app.py
```

Then open `http://127.0.0.1:8000`.

## Run Tests

```bash
./cryptovenv/bin/python -m unittest -v tests/test_app.py
```

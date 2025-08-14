# Secure File Encryptor – Step 1

A simple Python-based file encryption and decryption script using **AES-256-GCM** for confidentiality and integrity.  
This version focuses on **learning the basics** before adding advanced features like full CLI, metadata binding, and file format headers.

---

## Features (Step 1)
- AES-256-GCM encryption/decryption.
- Password-based key derivation with PBKDF2-HMAC-SHA256.
- Random salt (16 bytes) and nonce (12 bytes) for each encryption.
- Works with any file type (text, images, PDFs, etc.).
- Interactive mode (choose encrypt or decrypt).

---

## Requirements
- Python 3.7+
- [cryptography](https://pypi.org/project/cryptography/) library

Install dependency:
```bash
pip install cryptography

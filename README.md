# simple-blockchain-wallet
A simple Python command-line wallet manager that can generate, encrypt, show, list, export, and delete RSA wallets.
# Simple Wallet CLI (Python)

A tiny command-line wallet utility in pure Python. It can:
- **generate** RSA keypairs (optionally **encrypt** the private key with a passphrase)
- **show** the public key and derived wallet address
- **list** all wallets in the folder (shows if the private key is encrypted)
- **export** a wallet into a single ZIP for backup
- **delete** wallet files (with a safety confirmation)

> ⚠️ Never commit real keys. This repo’s `.gitignore` excludes `*_private.pem`, `*_public.pem`, `*_address.txt`, and `*_wallet.zip`.

## Features

- **Address derivation**: SHA-256 of the PEM public key bytes (simple demo address; not a blockchain address).
- **Encrypted private keys**: Uses `BestAvailableEncryption` (PBKDF2 + modern ciphers). Prompts securely (no echo).
- **Safety**:
  - `delete` requires typing the exact wallet name (or use `--force` for CI).
  - `list` shows `(enc)` or `plain` for the private key status and never prints private material.
- **Zero dependencies** beyond `cryptography`.

## Install

```bash
# Windows / macOS / Linux
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS/Linux:
# source .venv/bin/activate

pip install -r requirements.txt

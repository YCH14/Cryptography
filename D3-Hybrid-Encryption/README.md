# D3 – Multi-Recipient Hybrid Encryption

A file is encrypted **once** with AES-256-GCM; the file key (DEK) is then wrapped separately for each recipient with **ECIES** built from `cryptography` primitives: a fresh ephemeral X25519 key, ECDH with the recipient's X25519 public key, HKDF-SHA256 and AES-256-GCM. RSA is not used anywhere. The recipient list (including each ephemeral public key), key fingerprints, algorithms, `filename` and `metadata` are bound as AAD, so adding, removing or editing a recipient breaks decryption.

- Design and security rationale (Spanish): [`docs/hybrid_design_d3.md`](docs/hybrid_design_d3.md)
- Modules: [`vault/hybrid/keys.py`](vault/hybrid/keys.py), [`vault/hybrid/encryption.py`](vault/hybrid/encryption.py)
- Tests: [`tests/hybrid/`](tests/hybrid/)

This folder is self-contained: it includes the D2 modules (`vault/symmetric.py`, `vault/exceptions.py`) it builds on, plus `RecipientNotFoundError`.

```text
D3-Hybrid-Encryption/
├── vault/
│   ├── symmetric.py       # D2 module (unchanged)
│   ├── exceptions.py      # D2 errors + RecipientNotFoundError
│   └── hybrid/
│       ├── keys.py        # X25519 key pairs, strict PEM key files, SHA-256 fingerprints of the raw public key
│       └── encryption.py  # encrypt_file_hybrid / decrypt_file_hybrid (VLT3 container, ECIES)
├── tests/
│   ├── test_symmetric.py  # D2 suite
│   └── hybrid/            # test_keys.py, test_key_identification.py, test_hybrid.py, test_metadata.py, test_ecies.py
├── docs/hybrid_design_d3.md
├── requirements.txt
├── requirements-dev.txt
└── pytest.ini
```

## Setup and tests

Requires Python 3.11 or newer. Run these commands from this folder (`D3-Hybrid-Encryption/`):

```bash
# Linux / macOS
python3 -m venv .venv
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -v

# Windows (Git Bash)
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements-dev.txt
.venv/Scripts/python -m pytest -v
```

## Usage

```python
from pathlib import Path
from vault.exceptions import DecryptionFailedError, RecipientNotFoundError
from vault.hybrid.encryption import (
    decrypt_document_hybrid,
    decrypt_file_hybrid,
    encrypt_file_hybrid,
)
from vault.hybrid.keys import (
    generate_x25519_keypair,
    get_public_key_fingerprint,
    save_private_key_pem,
    save_public_key_pem,
    load_private_key_file,
    load_public_key_file,
)

# 1. Each person generates a key pair; the public key is shared, the private key never.
alice_priv, alice_pub = generate_x25519_keypair()
bob_priv, bob_pub = generate_x25519_keypair()
save_private_key_pem(alice_priv, Path("alice_priv.pem"), password=b"a-long-passphrase")
save_public_key_pem(alice_pub, Path("alice_pub.pem"))

# 2. Check the fingerprint of each public key through another channel before encrypting.
print(get_public_key_fingerprint(load_public_key_file(Path("alice_pub.pem"))))

# 3. Encrypt ONCE; the DEK is wrapped separately for each recipient.
Path("contract.pdf").write_bytes(b"%PDF- confidential content")
encrypt_file_hybrid(
    Path("contract.pdf"),
    recipients=[("alice", alice_pub), ("bob", bob_pub)],
    output_path=Path("contract.vlt3"),
    metadata={"department": "legal"},       # optional: authenticated, in the clear
    # include_filename=False,               # do not store the original file name
)

# 4. Each recipient decrypts independently with their own private key.
alice_priv = load_private_key_file(Path("alice_priv.pem"), password=b"a-long-passphrase")
decrypt_file_hybrid(Path("contract.vlt3"), "alice", alice_priv, Path("contract_alice.pdf"))
decrypt_file_hybrid(Path("contract.vlt3"), "bob", bob_priv, Path("contract_bob.pdf"))

# 5. To read filename and metadata too (they are returned only if the tag verifies):
doc = decrypt_document_hybrid(Path("contract.vlt3").read_bytes(), "alice", alice_priv)
print(doc.filename, doc.metadata)           # contract.pdf {'department': 'legal'}

# 6. Someone who is not a recipient, or uses the wrong key, gets nothing.
carol_priv, _ = generate_x25519_keypair()
try:
    decrypt_file_hybrid(Path("contract.vlt3"), "carol", carol_priv, Path("x.pdf"))
except RecipientNotFoundError:
    print("Carol is not in the recipient list")
except DecryptionFailedError:
    print("Container tampered with, or wrong key")   # nothing is written to disk
```

**How your entry is chosen.** The second argument can be your logical `id` (`"alice"`), the SHA-256 fingerprint of your public key (64 lowercase hex characters) or `None` to use the fingerprint of your private key. The fingerprint form is reserved, so an `id` can never be mistaken for a fingerprint, and there is no fallback between the two. Details in [docs/hybrid_design_d3.md §4.1](docs/hybrid_design_d3.md) (written in Spanish).

**What D3 does not do.** It does not authenticate who encrypted (the sender signature is added in D5), it does not revoke access already granted (key revocation is added in D6) and it does not hide the recipient list or the metadata (they are in the clear, but authenticated). See §4.5 of the design document.

## Demo

A scripted demo of the complete application with three users (Alice, Bob and Carol) is in [`../examples/`](../examples/). From the repository root: `python examples/demo.py`. The D3 scenarios (encrypting for several recipients, a non-recipient refused, a modified ciphertext or recipient list rejected) are covered by the tests in [`tests/hybrid/`](tests/hybrid/).

## Architecture

The architecture diagram, components, data flow and trust boundaries are in [`docs/architecture.md`](docs/architecture.md).

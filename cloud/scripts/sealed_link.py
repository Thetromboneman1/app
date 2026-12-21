#!/usr/bin/env python3
"""Keep the Sign IPA download link out of this public repo.

The runner holds an X25519 private key in the "Apollo Cloud" 1Password vault
(item "Sign IPA Key"). Its public key is safe to publish, so a cloud session
encrypts the link with it and commits only the ciphertext ("url_sealed" in
.github/cloud-requests/sign-ipa.json). Only a run with the vault can open it.

    python3 cloud/scripts/sealed_link.py pubkey           # runner: get or create the key, print the public half
    python3 cloud/scripts/sealed_link.py seal --pubkey K  # anywhere: reads the link on stdin, prints url_sealed
    python3 cloud/scripts/sealed_link.py open --sealed S --out F   # runner: decrypt into a file

Format: "v1." + base64url(ephemeral public key | 12-byte nonce | AES-256-GCM
ciphertext), key = HKDF-SHA256(X25519 shared secret, salt = ephemeral public
key | recipient public key, info = "apollo-sign-ipa v1").
"""
from __future__ import annotations

import argparse
import base64
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

sys.path.insert(0, str(Path(__file__).resolve().parent))
from asc_signing import SetupError, Vault, field_value  # noqa: E402

KEY_ITEM = "Sign IPA Key"
INFO = b"apollo-sign-ipa v1"
RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64d(text: str) -> bytes:
    text = text.strip()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _key(shared: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub + recipient_pub, info=INFO).derive(shared)


def seal(public_key: str, text: str) -> str:
    recipient = X25519PublicKey.from_public_bytes(b64d(public_key))
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(*RAW)
    key = _key(eph.exchange(recipient), eph_pub, recipient.public_bytes(*RAW))
    nonce = os.urandom(12)
    return "v1." + b64e(eph_pub + nonce + AESGCM(key).encrypt(nonce, text.encode(), INFO))


def open_sealed(private: X25519PrivateKey, sealed: str) -> str:
    if not sealed.startswith("v1."):
        raise SetupError("url_sealed isn't in the v1 format.")
    blob = b64d(sealed[3:])
    eph_pub, nonce, body = blob[:32], blob[32:44], blob[44:]
    key = _key(private.exchange(X25519PublicKey.from_public_bytes(eph_pub)), eph_pub,
               private.public_key().public_bytes(*RAW))
    try:
        return AESGCM(key).decrypt(nonce, body, INFO).decode()
    except Exception:
        raise SetupError("url_sealed doesn't open with the vault's Sign IPA Key. Seal the link again with the "
                         "public key from the latest Sign IPA run.") from None


def load_key(vault: Vault, create: bool) -> X25519PrivateKey:
    item = vault.get(KEY_ITEM)
    raw = field_value(item, "private_key") if item else None
    if raw:
        return X25519PrivateKey.from_private_bytes(bytes.fromhex(raw))
    if not create:
        raise SetupError(f"No '{KEY_ITEM}' in the vault yet. Run Sign IPA without a link first to create it.")
    private = X25519PrivateKey.generate()
    raw_private = private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption())
    vault.save(KEY_ITEM, {"private_key": raw_private.hex()}, item)
    print(f"Created '{KEY_ITEM}' in the vault.", flush=True)
    return private


def public_of(private: X25519PrivateKey) -> str:
    return b64e(private.public_key().public_bytes(*RAW))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("pubkey", "open"):
        p = sub.add_parser(name)
        p.add_argument("--vault", default=os.environ.get("APOLLO_CLOUD_VAULT", "Apollo Cloud"))
    sub.choices["open"].add_argument("--sealed", required=True)
    sub.choices["open"].add_argument("--out", required=True)
    sub.add_parser("seal").add_argument("--pubkey", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "seal":
            print(seal(args.pubkey, sys.stdin.read().strip()))
        elif args.command == "pubkey":
            print(public_of(load_key(Vault(args.vault), create=True)))
        else:
            text = open_sealed(load_key(Vault(args.vault), create=False), args.sealed)
            print(f"::add-mask::{text}", flush=True)
            out = Path(args.out)
            out.write_text(text)
            out.chmod(0o600)
    except SetupError as error:
        print(f"::error title=Sealed link::{error}", flush=True)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Signing files for an Ad Hoc build (for devices without Developer Mode).

    python3 cloud/scripts/adhoc_signing.py --ipa unsigned.ipa --out-dir signing-adhoc

Writes the same files as asc_signing.py prepare, but from the owner's Apple
Distribution certificate (a 1Password item holding the .p12, attached or as base64
text, and its password in a field) and an existing Ad Hoc profile. It only reads: it never
creates, renews or deletes a certificate or profile, because other builds use them.

Like asc_signing.py, it prints no secrets, device names or UDIDs. Nor does it print
the names of the vault item and the profile.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from asc_signing import (AscClient, Certificate, ProfileInfo, SetupError, Vault, bundle_covers,  # noqa: E402
                         ipa_bundle_info, is_wildcard, list_profiles, load_asc_key, log, now_utc, write_p12)
from sign_ipa_linux import SignError, profile_plist  # noqa: E402

CERT_ITEM = "Apple Distribution certificate"


def find_item(vault: Vault, prefix: str) -> dict:
    """The one item whose title starts with prefix."""
    titles = [t for t in vault.list_titles() if t.startswith(prefix)]
    item = vault.get(titles[0]) if len(titles) == 1 else None
    if item is None:
        raise SetupError(f"The vault has {len(titles)} items starting with '{prefix}'; it needs exactly one.")
    return item


def looks_like_p12(data: bytes) -> bool:
    """A .p12 is one DER sequence that starts with the integer 3."""
    return len(data) > 500 and data[0] == 0x30 and b"\x02\x01\x03" in data[2:10]


def read_p12(vault: Vault, item: dict) -> bytes:
    """The item's .p12: an attachment with any name, or base64 text in a field."""
    found = []
    for entry in item.get("files", []):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "file"
            # Vault.read_file decodes text, which would damage a .p12.
            vault._op("read", "--out-file", str(out), f"op://{item['vault']['id']}/{item['id']}/{entry['id']}")
            found.append(out.read_bytes())
    for entry in item.get("fields", []):
        found.append(re.sub(r"\s+", "", str(entry.get("value") or "")).encode())
    for data in found:
        if looks_like_p12(data):
            return data
        try:
            decoded = base64.b64decode(re.sub(rb"\s+", b"", data), validate=True)
        except ValueError:
            continue
        if looks_like_p12(decoded):
            return decoded
    labels = [str(f.get("label") or f.get("id") or "?") for f in item.get("fields", []) if f.get("value")]
    raise SetupError(f"The certificate item has no .p12. It has {len(item.get('files', []))} attachment(s) and these "
                     f"filled-in fields: {', '.join(labels) or 'none'}.")


def open_p12(data: bytes, item: dict) -> Certificate:
    """Open the .p12 with whichever field of the item holds its password."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12

    for entry in item.get("fields", []):
        value = str(entry.get("value") or "")
        for password in dict.fromkeys([value, value.strip()]):
            if not password:
                continue
            try:
                key, certificate, _ = pkcs12.load_key_and_certificates(data, password.encode())
            except ValueError:
                continue
            if key is None or certificate is None:
                raise SetupError("The .p12 doesn't hold both the certificate and its private key.")
            return Certificate("", certificate.public_bytes(serialization.Encoding.DER),
                               key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                 serialization.NoEncryption()),
                               certificate.not_valid_after_utc)
    raise SetupError("No field of the certificate item opens its .p12. Put the .p12's password in the item.")


def check_certificate(cert: Certificate) -> None:
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    subject = x509.load_der_x509_certificate(cert.der).subject
    name = str(subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)
    if not name.startswith(("Apple Distribution:", "iPhone Distribution:")):
        raise SetupError("The .p12 isn't an Apple Distribution certificate.")
    if not cert.expires or cert.expires <= now_utc():
        raise SetupError("The Distribution certificate has expired.")


def choose_profile(profiles: list[ProfileInfo], app_bundle: str, cert_der: bytes) -> tuple[ProfileInfo, dict]:
    """The active wildcard Ad Hoc profile made for this certificate that covers the most devices."""
    usable = []
    for profile in profiles:
        if not (profile.state == "ACTIVE" and profile.content and profile.expires and profile.expires > now_utc()
                and is_wildcard(profile.bundle_identifier) and bundle_covers(profile.bundle_identifier, app_bundle)):
            continue
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "profile"
            file.write_bytes(base64.b64decode(profile.content))
            plist = profile_plist(file)
        if cert_der not in [bytes(c) for c in plist.get("DeveloperCertificates", [])]:
            continue
        if plist["Entitlements"].get("get-task-allow"):
            continue
        usable.append((profile, plist))
    if not usable:
        raise SetupError("No active wildcard Ad Hoc profile on the account was made for this Distribution certificate.")
    return max(usable, key=lambda p: (len(p[1].get("ProvisionedDevices", [])), p[0].expires))


def covered_ipads(api: AscClient, plist: dict) -> tuple[int, int]:
    """(iPads in the profile, enabled iPads on the account)."""
    data, _ = api.get_all("/v1/devices?filter[status]=ENABLED&filter[platform]=IOS&limit=200")
    ipads = {d["attributes"].get("udid") for d in data if d["attributes"].get("deviceClass") == "IPAD"}
    return len(ipads & set(plist.get("ProvisionedDevices", []))), len(ipads)


def prepare(args: argparse.Namespace) -> None:
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    vault = Vault(args.vault)
    item = find_item(vault, args.item)
    cert = open_p12(read_p12(vault, item), item)
    check_certificate(cert)
    log(f"Certificate: using the Apple Distribution certificate (expires {cert.expires.date()}).")
    app = ipa_bundle_info(Path(args.ipa))
    api = AscClient(load_asc_key(vault))
    profile, plist = choose_profile(list_profiles(api, "IOS_APP_ADHOC"), app["bundle_id"], cert.der)
    have, total = covered_ipads(api, plist)
    log(f"Profile: using the Ad Hoc profile {profile.uuid[:8]}... (expires {profile.expires.date()}), "
        f"{len(plist.get('ProvisionedDevices', []))} device(s), {have} of the account's {total} iPad(s).")
    (out / "profile.mobileprovision").write_bytes(base64.b64decode(profile.content))
    password, identity, team = write_p12(cert, out / "signing.p12")
    pw_file = out / "signing.p12.password"
    pw_file.write_text(password)
    os.chmod(pw_file, 0o600)
    (out / "signing.json").write_text(json.dumps({"app": app, "team_id": team, "identity_sha1": identity}) + "\n")
    log("Ad Hoc signing files ready.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--vault", default=os.environ.get("APOLLO_CLOUD_VAULT", "Apollo Cloud"))
    parser.add_argument("--item", default=CERT_ITEM, help="start of the 1Password item's title")
    parser.add_argument("--ipa", required=True)
    parser.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)
    try:
        prepare(args)
    except (SetupError, SignError) as error:
        print(f"::error title=Ad Hoc signing setup::{error}", flush=True)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

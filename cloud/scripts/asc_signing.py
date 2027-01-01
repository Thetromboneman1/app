#!/usr/bin/env python3
"""Cloud signing for the fork's phone builds, with no Mac involved.

Everything Apple-side goes through the App Store Connect API, and every secret
lives in one 1Password vault that only the build's service account can read
and write:

  ASC API Key          (you create it once) Key ID in `username`, a field
                       labelled `Issuer ID`, and the AuthKey_*.p8 attached.
  Signing Certificate  (this script creates and renews it) the cloud-only
                       Apple Development certificate and its private key.

`prepare` makes sure a valid certificate exists (creating one the first time
and renewing it 30 days before it expires), makes sure an "Apollo Cloud"
development profile exists for the right app ID and devices, and writes the
files the signing step needs:

  signing.p12           certificate + private key (legacy 3DES so macOS
                        `security import` accepts it)
  signing.p12.password  random password for that .p12
  profile.mobileprovision
  identity.txt          SHA-1 of the certificate, for `codesign -s`
  signing.json          summary (no secrets) for the job summary

The profile copies the app ID and devices of an existing development profile
on your account (the one your Mac-signed builds use), so the cloud build has
the same identity and installs over the existing Apollo, keeping its data.

Nothing here prints secrets, device names or UDIDs: Actions logs on a public
fork are public.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import plistlib
import re
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

ASC_BASE = "https://api.appstoreconnect.apple.com"
CERT_ITEM = "Signing Certificate"
KEY_ITEM = "ASC API Key"
PROFILE_NAME = "Apollo Cloud"
CERT_RENEW_DAYS = 30
PROFILE_RENEW_DAYS = 14
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
UUID_ANYWHERE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
KEY_ID_ANYWHERE = re.compile(r"\b[A-Z0-9]{10}\b")
KEY_ID_RE = re.compile(r"^[A-Z0-9]{10}$")


class SetupError(RuntimeError):
    """A problem the user has to fix (missing item, wrong permission, ...)."""


def log(message: str) -> None:
    print(message, flush=True)


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def parse_apple_date(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    value = value.replace("Z", "+00:00")
    # Apple sends e.g. 2027-12-20T18:04:48.000+00:00 or ...+0000.
    value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", value)
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


# ---------------------------------------------------------------- 1Password


class Vault:
    """Thin wrapper over the `op` CLI, authenticated by OP_SERVICE_ACCOUNT_TOKEN."""

    def __init__(self, name: str, runner: Callable[..., subprocess.CompletedProcess] = subprocess.run):
        self.name = name
        self._run = runner

    def _op(self, *args: str, check: bool = True, stdin: str | None = None) -> subprocess.CompletedProcess:
        # `op` treats any non-terminal stdin as a piped item template, and on
        # CI runners stdin is a pipe. So every call gets an explicit stdin:
        # the JSON template for creates, /dev/null for everything else.
        if stdin is None:
            result = self._run(["op", *args], capture_output=True, text=True, stdin=subprocess.DEVNULL)
        else:
            result = self._run(["op", *args], capture_output=True, text=True, input=stdin)
        if check and result.returncode != 0:
            detail = (result.stderr or "").strip().splitlines()[-1:] or ["no detail"]
            raise SetupError(f"1Password `op {args[0]} {args[1] if len(args) > 1 else ''}` failed: {detail[0]}")
        return result

    def _items(self) -> list[dict]:
        return json.loads(self._op("item", "list", "--vault", self.name, "--format", "json").stdout or "[]")

    def get(self, title: str) -> dict | None:
        result = self._op("item", "get", title, "--vault", self.name, "--format", "json", check=False)
        if result.returncode != 0:
            err = (result.stderr or "").lower()
            if "isn't an item" in err or "not found" in err or "no item" in err:
                return None
            if "more than one item" in err:
                # A save that created the new copy but couldn't delete the old
                # one leaves two; the newest is the current one.
                same = sorted((i for i in self._items() if i.get("title") == title),
                              key=lambda i: str(i.get("updated_at", "")))
                if same:
                    return json.loads(self._op("item", "get", same[-1]["id"], "--vault", self.name,
                                               "--format", "json").stdout)
            if "vault" in err and ("not found" in err or "isn't a vault" in err or "access" in err):
                raise SetupError(
                    f"The build can't open the 1Password vault '{self.name}'. Check the vault name and that the "
                    "service account behind OP_CLOUD_SIGNING_TOKEN was given that vault.")
            raise SetupError(f"1Password lookup of '{title}' failed: {(result.stderr or '').strip()[:200]}")
        return json.loads(result.stdout)

    def list_titles(self) -> list[str]:
        return [str(entry.get("title", "")) for entry in self._items()]

    def read_file(self, item: dict, file_entry: dict) -> str:
        ref = f"op://{item['vault']['id']}/{item['id']}/{file_entry['id']}"
        return self._op("read", ref).stdout

    def create(self, title: str, fields: dict[str, str], concealed: bool = True) -> dict:
        template = {
            "title": title,
            "category": "SECURE_NOTE",
            "fields": [{"id": label, "label": label, "type": "CONCEALED" if concealed else "STRING", "value": value}
                       for label, value in fields.items()],
        }
        out = self._op("item", "create", "--vault", self.name, "--format", "json", stdin=json.dumps(template)).stdout
        return json.loads(out) if out.strip() else {}

    def delete(self, item_id: str) -> None:
        self._op("item", "delete", item_id, "--vault", self.name)

    def save(self, title: str, fields: dict[str, str], existing: dict | None) -> None:
        """Replace an item: create the new copy first, then delete the old one,
        so a failure part-way never loses what was stored (e.g. a private key)."""
        merged: dict[str, str] = {}
        if existing:
            for entry in existing.get("fields", []):
                label = entry.get("label") or entry.get("id")
                if entry.get("value") and label and entry.get("purpose") is None and label != "notesPlain":
                    merged[label] = str(entry["value"])
        merged.update(fields)
        self.create(title, merged)
        if existing:
            self.delete(existing["id"])


def field_value(item: dict, *labels: str) -> str | None:
    wanted = {label.lower() for label in labels}
    for entry in item.get("fields", []):
        label = (entry.get("label") or entry.get("id") or "").strip().lower()
        if label in wanted and entry.get("value"):
            return str(entry["value"]).strip()
    return None


@dataclass
class AscKey:
    key_id: str
    issuer_id: str
    private_key_pem: str


def load_asc_key(vault: Vault) -> AscKey:
    item = vault.get(KEY_ITEM)
    if item is None:
        raise SetupError(f"Add an item named '{KEY_ITEM}' to the '{vault.name}' 1Password vault (setup step 8).")
    values = [str(f.get("value") or "").strip() for f in item.get("fields", [])]
    key_id = field_value(item, "key id", "keyid", "username")
    if not key_id or not KEY_ID_RE.match(key_id):
        key_id = next((v for v in values if KEY_ID_RE.match(v)), None)
    if not key_id:
        # e.g. typed into the notes, or the .p8 file name AuthKey_<KEYID>.p8
        names = [str(f.get("name", "")) for f in item.get("files", [])]
        for text in values + names:
            match = re.search(r"AuthKey_([A-Z0-9]{10})\.p8", text) or (
                KEY_ID_ANYWHERE.search(text) if "BEGIN" not in text else None)
            if match:
                key_id = match.group(1) if match.re.groups else match.group(0)
                break
    issuer = field_value(item, "issuer id", "issuer", "issuerid")
    if not issuer or not UUID_RE.match(issuer):
        issuer = next((m.group(0) for v in values for m in [UUID_ANYWHERE.search(v)] if m), None)
    pem = next((v for v in values if "BEGIN PRIVATE KEY" in v), None)
    if not pem:
        p8 = next((f for f in item.get("files", []) if str(f.get("name", "")).lower().endswith(".p8")), None)
        if p8:
            pem = vault.read_file(item, p8)
    missing = [name for name, value in (("Key ID (username)", key_id), ("Issuer ID", issuer), ("AuthKey .p8 attachment", pem)) if not value]
    if missing:
        labels = [str(f.get("label") or f.get("id") or "?") for f in item.get("fields", []) if f.get("value")]
        files = [str(f.get("name", "")) for f in item.get("files", [])]
        raise SetupError(f"'{KEY_ITEM}' in 1Password is missing: {', '.join(missing)}. Filled-in fields it has: "
                         f"{', '.join(labels) or 'none'}; attachments: {', '.join(files) or 'none'}.")
    return AscKey(key_id=key_id, issuer_id=issuer, private_key_pem=pem)


# ---------------------------------------------------------------- App Store Connect


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make_jwt(key: AscKey, issued_at: int | None = None) -> str:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    issued_at = int(time.time()) if issued_at is None else issued_at
    header = {"alg": "ES256", "kid": key.key_id, "typ": "JWT"}
    payload = {"iss": key.issuer_id, "iat": issued_at, "exp": issued_at + 15 * 60, "aud": "appstoreconnect-v1"}
    signing_input = f"{b64url(json.dumps(header, separators=(',', ':')).encode())}." \
                    f"{b64url(json.dumps(payload, separators=(',', ':')).encode())}"
    private_key = serialization.load_pem_private_key(key.private_key_pem.encode(), password=None)
    der = private_key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return signing_input + "." + b64url(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


class AscClient:
    def __init__(self, key: AscKey, opener: Callable[..., Any] = urllib.request.urlopen):
        self.key = key
        self._open = opener
        self._token = ""
        self._token_at = 0.0

    def _auth(self) -> str:
        if not self._token or time.time() - self._token_at > 600:
            self._token = make_jwt(self.key)
            self._token_at = time.time()
        return self._token

    def request(self, method: str, path: str, body: dict | None = None) -> dict:
        url = path if path.startswith("http") else ASC_BASE + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self._auth()}",
            "Content-Type": "application/json",
        })
        try:
            with self._open(req, timeout=60) as response:
                raw = response.read()
        except urllib.error.HTTPError as error:
            detail = error.read().decode(errors="replace")
            try:
                errs = json.loads(detail).get("errors", [])
                detail = "; ".join(f"{e.get('code')}: {e.get('detail') or e.get('title')}" for e in errs) or detail
            except ValueError:
                pass
            if error.code == 401:
                raise SetupError("App Store Connect refused the API key (401). Check the Key ID and Issuer ID in "
                                 f"'{KEY_ITEM}' and that the key wasn't revoked.") from None
            if error.code == 403 and "AGREEMENT" in detail.upper():
                raise SetupError("Apple wants an updated agreement accepted first: sign in at "
                                 "developer.apple.com/account and accept it, then rerun.") from None
            if error.code == 404 and method in ("GET", "DELETE"):
                return {}
            raise SetupError(f"App Store Connect {method} {path.split('?')[0]} failed ({error.code}): {detail[:400]}") from None
        return json.loads(raw) if raw else {}

    def get_all(self, path: str) -> tuple[list[dict], list[dict]]:
        data: list[dict] = []
        included: list[dict] = []
        url: str | None = path
        while url:
            page = self.request("GET", url)
            data.extend(page.get("data", []))
            included.extend(page.get("included", []))
            url = (page.get("links") or {}).get("next")
        return data, included


# ---------------------------------------------------------------- certificate


@dataclass
class Certificate:
    asc_id: str
    der: bytes
    private_key_pem: bytes
    expires: dt.datetime | None


def new_key_and_csr() -> tuple[bytes, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Apollo Cloud Signing")]))
           .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return key_pem, csr.public_bytes(serialization.Encoding.PEM).decode()


def ensure_certificate(api: AscClient, vault: Vault, force_new: bool = False) -> Certificate:
    item = vault.get(CERT_ITEM)
    if item and not force_new:
        cert_id = field_value(item, "certificate_id")
        key_b64 = field_value(item, "private_key_b64")
        der_b64 = field_value(item, "certificate_b64")
        if cert_id and key_b64 and der_b64:
            remote = api.request("GET", f"/v1/certificates/{cert_id}").get("data")
            expires = parse_apple_date(((remote or {}).get("attributes") or {}).get("expirationDate"))
            if remote and expires and expires - now_utc() > dt.timedelta(days=CERT_RENEW_DAYS):
                log(f"Certificate: reusing the cloud certificate (expires {expires.date()}).")
                return Certificate(cert_id, base64.b64decode(der_b64), base64.b64decode(key_b64), expires)
            log("Certificate: the stored one is revoked, missing or expires within "
                f"{CERT_RENEW_DAYS} days; making a new one.")
    log("Certificate: creating a new Apple Development certificate for cloud builds.")
    key_pem, csr_pem = new_key_and_csr()
    created = api.request("POST", "/v1/certificates", {"data": {
        "type": "certificates",
        "attributes": {"certificateType": "DEVELOPMENT", "csrContent": csr_pem},
    }})["data"]
    attrs = created["attributes"]
    cert = Certificate(created["id"], base64.b64decode(attrs["certificateContent"]), key_pem,
                       parse_apple_date(attrs.get("expirationDate")))
    # Save before anything else can fail, so a later failure never strands a
    # certificate whose private key exists nowhere.
    vault.save(CERT_ITEM, {
        "certificate_id": cert.asc_id,
        "certificate_b64": base64.b64encode(cert.der).decode(),
        "private_key_b64": base64.b64encode(cert.private_key_pem).decode(),
        "expires": cert.expires.isoformat() if cert.expires else "",
    }, item)
    log(f"Certificate: created and saved to 1Password (expires {cert.expires.date() if cert.expires else 'unknown'}).")
    return cert


def write_p12(cert: Certificate, out: Path) -> tuple[str, str, str]:
    """Write signing.p12; return (password, SHA-1 identity, team id)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID

    certificate = x509.load_der_x509_certificate(cert.der)
    key = serialization.load_pem_private_key(cert.private_key_pem, password=None)
    password = secrets.token_urlsafe(24)
    encryption = (serialization.PrivateFormat.PKCS12.encryption_builder()
                  .kdf_rounds(2048)
                  .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
                  .hmac_hash(hashes.SHA1())
                  .build(password.encode()))
    out.write_bytes(pkcs12.serialize_key_and_certificates(b"Apollo Cloud Signing", key, certificate, None, encryption))
    os.chmod(out, 0o600)
    identity = certificate.fingerprint(hashes.SHA1()).hex().upper()
    team = ""
    for attr in certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME):
        team = str(attr.value)
    return password, identity, team


# ---------------------------------------------------------------- profile


@dataclass
class ProfileInfo:
    asc_id: str
    name: str
    uuid: str
    state: str
    expires: dt.datetime | None
    bundle_id: str | None
    bundle_identifier: str | None
    device_ids: list[str] = field(default_factory=list)
    certificate_ids: list[str] = field(default_factory=list)
    content: str | None = None


def bundle_covers(pattern: str | None, bundle: str) -> bool:
    if not pattern:
        return False
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        return bundle.startswith(pattern[:-1])
    return pattern == bundle


def is_wildcard(pattern: str | None) -> bool:
    return bool(pattern) and (pattern == "*" or pattern.endswith(".*"))


def list_profiles(api: AscClient, profile_type: str = "IOS_APP_DEVELOPMENT") -> list[ProfileInfo]:
    data, included = api.get_all(
        f"/v1/profiles?filter[profileType]={profile_type}&include=bundleId,devices,certificates"
        "&limit=200&limit[devices]=50&limit[certificates]=50")
    bundles = {i["id"]: i["attributes"].get("identifier") for i in included if i.get("type") == "bundleIds"}
    profiles = []
    for p in data:
        rel = p.get("relationships", {})
        bid = ((rel.get("bundleId") or {}).get("data") or {}).get("id")
        attrs = p.get("attributes", {})
        profiles.append(ProfileInfo(
            asc_id=p["id"], name=attrs.get("name", ""), uuid=attrs.get("uuid", ""),
            state=attrs.get("profileState", ""), expires=parse_apple_date(attrs.get("expirationDate")),
            bundle_id=bid, bundle_identifier=bundles.get(bid),
            device_ids=[d["id"] for d in ((rel.get("devices") or {}).get("data") or [])],
            certificate_ids=[c["id"] for c in ((rel.get("certificates") or {}).get("data") or [])],
            content=attrs.get("profileContent")))
    return profiles


def choose_mirror(profiles: list[ProfileInfo], app_bundle: str, mirror_prefix: str) -> ProfileInfo | None:
    candidates = [p for p in profiles if p.name != PROFILE_NAME and p.state == "ACTIVE"]
    if mirror_prefix:
        exact = [p for p in candidates if p.uuid.lower().startswith(mirror_prefix.lower())]
        if exact:
            return exact[0]
        log(f"Profile: no active profile with UUID starting {mirror_prefix}; looking for another one for this app.")
    covering = [p for p in candidates if bundle_covers(p.bundle_identifier, app_bundle)]
    # Prefer the profile that covers the most devices, then the newest.
    covering.sort(key=lambda p: (len(p.device_ids), p.expires or dt.datetime.min.replace(tzinfo=dt.timezone.utc)),
                  reverse=True)
    return covering[0] if covering else None


def find_or_create_wildcard(api: AscClient) -> tuple[str, str]:
    data, _ = api.get_all("/v1/bundleIds?filter[identifier]=*&limit=200")
    for b in data:
        if b["attributes"].get("identifier") == "*":
            return b["id"], "*"
    log("Profile: registering a wildcard app ID (*) for cloud builds.")
    created = api.request("POST", "/v1/bundleIds", {"data": {
        "type": "bundleIds",
        "attributes": {"identifier": "*", "name": "Apollo Cloud Wildcard", "platform": "IOS"},
    }})["data"]
    return created["id"], "*"


def all_iphones(api: AscClient) -> list[str]:
    data, _ = api.get_all("/v1/devices?filter[status]=ENABLED&filter[platform]=IOS&limit=200")
    return [d["id"] for d in data if d["attributes"].get("deviceClass") in ("IPHONE", "IPAD")]


@dataclass
class ProfileTarget:
    profiles: list[ProfileInfo]
    bundle_id: str
    identifier: str
    devices: list[str]


def resolve_target(api: AscClient, app_bundle: str, mirror_prefix: str) -> ProfileTarget:
    """Decide the app ID and devices before anything is created on Apple's side."""
    profiles = list_profiles(api)
    log(f"Profile: {len(profiles)} development profile(s) on the account.")
    mirror = choose_mirror(profiles, app_bundle, mirror_prefix)
    if mirror:
        log(f"Profile: copying app ID '{mirror.bundle_identifier}' and {len(mirror.device_ids)} device(s) "
            f"from profile '{mirror.name}' ({mirror.uuid[:8]}...).")
        if not is_wildcard(mirror.bundle_identifier):
            raise SetupError(
                f"Your existing profile '{mirror.name}' uses the explicit app ID '{mirror.bundle_identifier}'. "
                "Cloud signing currently copies wildcard profiles only (one profile covers the app and its "
                "extensions). Ask a cloud session to extend scripts/cloud/asc_signing.py for explicit app IDs.")
        bundle_id, identifier, devices = mirror.bundle_id, mirror.bundle_identifier, mirror.device_ids
    else:
        log("Profile: no existing profile covers this app; using a wildcard app ID and every enabled iPhone/iPad.")
        bundle_id, identifier = find_or_create_wildcard(api)
        devices = all_iphones(api)
    if not devices:
        raise SetupError("No devices are registered on your Apple account. Register your iPhone's UDID at "
                         "developer.apple.com/account/resources/devices.")
    if not bundle_covers(identifier, app_bundle):
        raise SetupError(f"App ID '{identifier}' doesn't cover the app's bundle ID '{app_bundle}'.")
    return ProfileTarget(profiles, bundle_id, identifier, devices)


def ensure_profile(api: AscClient, cert: Certificate, target: ProfileTarget) -> ProfileInfo:
    profiles, bundle_id, identifier, devices = target.profiles, target.bundle_id, target.identifier, target.devices
    cutoff = now_utc() + dt.timedelta(days=PROFILE_RENEW_DAYS)
    for existing in [p for p in profiles if p.name == PROFILE_NAME]:
        fresh = (existing.state == "ACTIVE" and existing.expires and existing.expires > cutoff
                 and cert.asc_id in existing.certificate_ids and existing.bundle_id == bundle_id
                 and set(devices) <= set(existing.device_ids) and existing.content)
        if fresh:
            log(f"Profile: reusing '{PROFILE_NAME}' (expires {existing.expires.date()}).")
            return existing
        log(f"Profile: replacing stale '{PROFILE_NAME}' profile.")
        api.request("DELETE", f"/v1/profiles/{existing.asc_id}")

    created = api.request("POST", "/v1/profiles", {"data": {
        "type": "profiles",
        "attributes": {"name": PROFILE_NAME, "profileType": "IOS_APP_DEVELOPMENT"},
        "relationships": {
            "bundleId": {"data": {"type": "bundleIds", "id": bundle_id}},
            "certificates": {"data": [{"type": "certificates", "id": cert.asc_id}]},
            "devices": {"data": [{"type": "devices", "id": d} for d in devices]},
        },
    }})["data"]
    attrs = created["attributes"]
    log(f"Profile: created '{PROFILE_NAME}' for {len(devices)} device(s).")
    return ProfileInfo(created["id"], attrs.get("name", PROFILE_NAME), attrs.get("uuid", ""),
                       attrs.get("profileState", ""), parse_apple_date(attrs.get("expirationDate")),
                       bundle_id, identifier, list(devices), [cert.asc_id], attrs.get("profileContent"))


# ---------------------------------------------------------------- IPA


def ipa_bundle_info(ipa: Path) -> dict:
    with zipfile.ZipFile(ipa) as archive:
        names = [n for n in archive.namelist()
                 if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", n)]
        if not names:
            raise SetupError(f"{ipa} has no Payload/*.app/Info.plist")
        info = plistlib.loads(archive.read(names[0]))
    return {
        "bundle_id": info.get("CFBundleIdentifier", ""),
        "version": str(info.get("CFBundleShortVersionString", "")),
        "build": str(info.get("CFBundleVersion", "")),
        "title": str(info.get("CFBundleDisplayName") or info.get("CFBundleName") or "Apollo"),
    }


# ---------------------------------------------------------------- main


def prepare(args: argparse.Namespace) -> int:
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    vault = Vault(args.vault)
    api = AscClient(load_asc_key(vault))
    app = ipa_bundle_info(Path(args.ipa))
    log(f"App: {app['title']} {app['version']} ({app['build']}), bundle ID {app['bundle_id']}.")
    target = resolve_target(api, app["bundle_id"], args.mirror_profile)
    cert = ensure_certificate(api, vault, force_new=args.new_certificate)
    profile = ensure_profile(api, cert, target)
    if not profile.content:
        raise SetupError("App Store Connect returned the profile without its content.")
    (out / "profile.mobileprovision").write_bytes(base64.b64decode(profile.content))
    password, identity, team = write_p12(cert, out / "signing.p12")
    pw_file = out / "signing.p12.password"
    pw_file.write_text(password)
    os.chmod(pw_file, 0o600)
    (out / "identity.txt").write_text(identity + "\n")
    summary = {
        "app": app, "team_id": team, "identity_sha1": identity,
        "certificate_expires": cert.expires.isoformat() if cert.expires else None,
        "profile_uuid": profile.uuid, "profile_expires": profile.expires.isoformat() if profile.expires else None,
        "profile_app_id": profile.bundle_identifier, "profile_devices": len(profile.device_ids),
    }
    (out / "signing.json").write_text(json.dumps(summary, indent=2) + "\n")
    log("Signing files ready.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("prepare", help="ensure certificate + profile and write signing files")
    p.add_argument("--vault", default=os.environ.get("APOLLO_CLOUD_VAULT", "Apollo Cloud"))
    p.add_argument("--ipa", required=True, help="the unsigned IPA (its bundle ID picks the profile)")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--mirror-profile", default=os.environ.get("APOLLO_MIRROR_PROFILE", "952abaf9"),
                   help="UUID prefix of the existing profile whose app ID and devices to copy")
    p.add_argument("--new-certificate", action="store_true", help="make a new certificate even if one is valid")
    args = parser.parse_args(argv)
    try:
        return prepare(args)
    except SetupError as error:
        print(f"::error title=Cloud signing setup::{error}", flush=True)
        return 2


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Deploy this repo's install worker and publish a signed IPA to it.

    python3 cloud/scripts/ota_publish.py publish --ipa X-signed.ipa --build-id 12-abc1234 --note "..."

Copied from Thetromboneman1/Apollo-Reborn's scripts/cloud/apollo_ota.py. The
default worker here is neofreebird-ota (its own page, KV namespace, upload token
and 1Password state item "Apollo OTA (neofreebird-ota)"); it never touches the
Apollo fork's apollo-ota page. --worker picks another worker ending in -ota.

After uploading, the publish downloads the build back through the install
link, the way an iPhone does (manifest, then the whole IPA), and fails unless
every byte matches the signed IPA.

Reads from the "Apollo Cloud" 1Password vault (same as asc_signing.py): the
Cloudflare API token (Workers Scripts, Workers KV Storage and Access: Apps and
Policies, all Edit) and the state item this script creates. Every publish
(re)deploys cloud/ota/worker.js. The install page (/install) sits behind
Cloudflare Access with the same sign-in rule as the user's facebook-ota page;
the download links it hands out are signed and expire after 2 hours.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from asc_signing import SetupError, Vault, field_value, ipa_bundle_info, log  # noqa: E402

CF_API = "https://api.cloudflare.com/client/v4"
WORKER = "neofreebird-ota"
SLUG = "x"
# Every slot the deployed worker serves. A publish to another slug adds it for
# that deploy only, so list long-lived slots here.
APP_SLOTS = ("x",)
TOKEN_ITEM = "Cloudflare API Token"
STATE_ITEM = "Apollo OTA"
CHUNK = 20 * 1024 * 1024
ROOT = Path(__file__).resolve().parents[2]
WORKER_JS = ROOT / "cloud/ota/worker.js"


class Cloudflare:
    def __init__(self, token: str, opener: Callable[..., Any] = urllib.request.urlopen):
        self.token = token
        self._open = opener

    def kv_value(self, account: str, namespace: str, key: str) -> str | None:
        """A KV value as text, or None when the key doesn't exist."""
        req = urllib.request.Request(f"{CF_API}/accounts/{account}/storage/kv/namespaces/{namespace}/values/{key}",
                                     headers={"Authorization": f"Bearer {self.token}"})
        try:
            with self._open(req, timeout=60) as response:
                return response.read().decode()
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return None
            raise SetupError(f"Cloudflare KV read of '{key}' failed ({error.code}).") from None

    def put_kv_value(self, account: str, namespace: str, key: str, value: str) -> None:
        self.call("PUT", f"/accounts/{account}/storage/kv/namespaces/{namespace}/values/{key}",
                  raw=value.encode(), content_type="text/plain")

    def call(self, method: str, path: str, body: Any = None, raw: bytes | None = None,
             content_type: str = "application/json", allow_404: bool = False) -> Any:
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(CF_API + path, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": content_type})
        try:
            with self._open(req, timeout=120) as response:
                payload = json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as error:
            if allow_404 and error.code == 404:
                return None
            try:
                errs = json.loads(error.read()).get("errors", [])
                detail = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in errs)
            except ValueError:
                detail = ""
            if error.code in (401, 403):
                raise SetupError(
                    f"Cloudflare refused {method} {path.split('?')[0]} ({error.code} {detail}). Check that "
                    f"'{TOKEN_ITEM}' has Workers Scripts: Edit, Workers KV Storage: Edit and "
                    "Access: Apps and Policies: Edit on your account.") from None
            raise SetupError(f"Cloudflare {method} {path.split('?')[0]} failed ({error.code}): {detail}") from None
        return payload.get("result")


def find_token_item(vault: Vault) -> dict:
    """`Cloudflare API Token`, else the one vault item with "cloudflare" in its title."""
    item = vault.get(TOKEN_ITEM)
    if item is not None:
        return item
    titles = [t for t in vault.list_titles() if "cloudflare" in t.lower()]
    if len(titles) == 1:
        log(f"OTA: using the Cloudflare token in '{titles[0]}'.")
        return vault.get(titles[0])
    if not titles:
        raise SetupError(f"No Cloudflare token in the '{vault.name}' 1Password vault: add an API Credential "
                         f"titled '{TOKEN_ITEM}' (setup step 22).")
    raise SetupError(f"Several items in '{vault.name}' mention Cloudflare ({', '.join(titles)}); rename the one "
                     f"to use '{TOKEN_ITEM}'.")


def load_token(vault: Vault) -> str:
    item = find_token_item(vault)
    token = field_value(item, "credential", "token", "password", "api token", "api key")
    if not token:
        concealed = [f.get("value") for f in item.get("fields", []) if f.get("type") == "CONCEALED" and f.get("value")]
        token = str(concealed[0]).strip() if len(concealed) == 1 else None
    if not token:
        raise SetupError(f"'{item.get('title', TOKEN_ITEM)}' has no credential/password field with the token in it.")
    return token


def pick_account(cf: Cloudflare) -> str:
    forced = os.environ.get("CF_ACCOUNT_ID")
    if forced:
        return forced
    accounts = cf.call("GET", "/accounts?per_page=50") or []
    if not accounts:
        raise SetupError("The Cloudflare token can't see any account.")
    if len(accounts) == 1:
        return accounts[0]["id"]
    for account in accounts:  # prefer the account that already hosts the other OTA workers
        scripts = cf.call("GET", f"/accounts/{account['id']}/workers/scripts") or []
        if any(s.get("id", "").endswith("-ota") for s in scripts):
            return account["id"]
    return accounts[0]["id"]


def state_item(worker: str = WORKER) -> str:
    # Always suffixed: the bare "Apollo OTA" item belongs to the Apollo fork's page.
    return f"{STATE_ITEM} ({worker})"


def ensure_state(cf: Cloudflare, account: str, vault: Vault, worker: str = WORKER) -> dict:
    item = vault.get(state_item(worker))
    state = {
        "upload_token": field_value(item, "upload_token") if item else None,
        "kv_namespace_id": field_value(item, "kv_namespace_id") if item else None,
    }
    changed = False
    if not state["upload_token"]:
        state["upload_token"] = secrets.token_hex(32)
        changed = True
    if state["kv_namespace_id"]:
        found = cf.call("GET", f"/accounts/{account}/storage/kv/namespaces/{state['kv_namespace_id']}", allow_404=True)
        if not found:
            state["kv_namespace_id"] = None
    if not state["kv_namespace_id"]:
        spaces = cf.call("GET", f"/accounts/{account}/storage/kv/namespaces?per_page=100") or []
        match = next((s for s in spaces if s.get("title") == worker), None)
        if not match:
            log(f"OTA: creating the {worker} KV namespace.")
            match = cf.call("POST", f"/accounts/{account}/storage/kv/namespaces", {"title": worker})
        state["kv_namespace_id"] = match["id"]
        changed = True
    if changed:
        vault.save(state_item(worker), state, item)
    return state


def worker_host(cf: Cloudflare, account: str, worker: str = WORKER) -> str:
    sub = (cf.call("GET", f"/accounts/{account}/workers/subdomain") or {}).get("subdomain")
    if not sub:
        raise SetupError("Your Cloudflare account has no workers.dev subdomain yet. Open Workers & Pages in the "
                         "Cloudflare dashboard once to pick one, then rerun.")
    return f"{worker}.{sub}.workers.dev"


def _sign_in_policies(cf: Cloudflare, account: str, app: dict) -> list[dict]:
    """The app's allow/deny rules in order, or [] when none of them asks anyone to sign in.

    A "bypass" rule lets everyone through without signing in, so Cloudflare
    sends the worker no Access token and /install answers Forbidden. The
    Facebook worker has one on its /dl downloads; it must never be copied.
    """
    policies = cf.call("GET", f"/accounts/{account}/access/apps/{app['id']}/policies") or []
    kept = [p for p in sorted(policies, key=lambda p: p.get("precedence", 0))
            if p.get("decision") in ("allow", "deny")]
    return kept if any(p.get("decision") == "allow" for p in kept) else []


def _copy_policies(policies: list[dict]) -> list[dict]:
    copied = []
    for index, policy in enumerate(policies, start=1):
        if policy.get("reusable"):
            copied.append({"id": policy["id"], "precedence": index})
        else:
            copied.append({key: policy[key] for key in ("name", "decision", "include", "exclude", "require")
                           if key in policy} | {"precedence": index})
    return copied


def ensure_access(cf: Cloudflare, account: str, host: str, worker: str = WORKER) -> tuple[str, str]:
    org = cf.call("GET", f"/accounts/{account}/access/organizations") or {}
    auth_domain = org.get("auth_domain")
    if not auth_domain:
        raise SetupError("Cloudflare Zero Trust (Access) isn't set up on this account.")
    team = "https://" + auth_domain
    domain = f"{host}/install"
    apps = cf.call("GET", f"/accounts/{account}/access/apps?per_page=100") or []
    mine = next((a for a in apps if a.get("domain") == domain), None)
    if mine and _sign_in_policies(cf, account, mine):
        return team, mine["aud"]

    # Copy the sign-in rules of another install page: Facebook's first, then any
    # other *-ota worker, page apps (no /dl download path) before the rest.
    def rank(app: dict) -> tuple[int, int]:
        app_domain = str(app.get("domain", ""))
        return (0 if "facebook-ota" in app_domain else 1, 1 if "/dl" in app_domain else 0)
    candidates = sorted((a for a in apps if "-ota." in str(a.get("domain", "")) and a is not mine), key=rank)
    template, policies = None, []
    for candidate in candidates:
        policies = _sign_in_policies(cf, account, candidate)
        if policies:
            template = candidate
            break
    if not template:
        raise SetupError("No existing *-ota Access app with a sign-in (Allow) rule to copy. Create an Access app for "
                         f"{domain} in Zero Trust with an Allow rule for your email, then rerun.")
    copied = _copy_policies(policies)
    body = {"name": f"{worker} install", "domain": domain, "type": "self_hosted",
            "session_duration": "720h", "app_launcher_visible": False, "policies": copied}
    if mine:
        log(f"OTA: {domain} let people through without signing in; copying {len(copied)} sign-in rule(s) "
            f"from {template.get('domain')}.")
        updated = cf.call("PUT", f"/accounts/{account}/access/apps/{mine['id']}", body) or {}
        return team, updated.get("aud") or mine["aud"]
    log(f"OTA: protecting {domain} with Access, copying {len(copied)} rule(s) from {template.get('domain')}.")
    created = cf.call("POST", f"/accounts/{account}/access/apps", body)
    return team, created["aud"]


def app_slots(slug: str, worker: str = WORKER) -> str:
    return ",".join(dict.fromkeys([*APP_SLOTS, slug])) if worker == WORKER else slug


def deploy(cf: Cloudflare, account: str, state: dict, team: str, aud: str, slug: str = SLUG,
           worker: str = WORKER, page: dict[str, str] | None = None) -> None:
    boundary = "----apollo" + uuid.uuid4().hex
    metadata = {
        "main_module": "worker.js",
        "compatibility_date": "2026-12-01",
        "bindings": [
            {"type": "kv_namespace", "name": "KV", "namespace_id": state["kv_namespace_id"]},
            {"type": "plain_text", "name": "APPS", "text": app_slots(slug, worker)},
            {"type": "plain_text", "name": "TEAM", "text": team},
            {"type": "plain_text", "name": "AUD", "text": aud},
            {"type": "secret_text", "name": "TOKEN_SHA",
             "text": hashlib.sha256(state["upload_token"].encode()).hexdigest()},
            *({"type": "plain_text", "name": name, "text": text} for name, text in (page or {}).items() if text),
        ],
    }
    parts = [
        (f'--{boundary}\r\nContent-Disposition: form-data; name="metadata"\r\n'
         f"Content-Type: application/json\r\n\r\n{json.dumps(metadata)}\r\n").encode(),
        (f'--{boundary}\r\nContent-Disposition: form-data; name="worker.js"; filename="worker.js"\r\n'
         "Content-Type: application/javascript+module\r\n\r\n").encode() + WORKER_JS.read_bytes() + b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    cf.call("PUT", f"/accounts/{account}/workers/scripts/{worker}", raw=b"".join(parts),
            content_type=f"multipart/form-data; boundary={boundary}")
    cf.call("POST", f"/accounts/{account}/workers/scripts/{worker}/subdomain",
            {"enabled": True, "previews_enabled": False})
    log(f"OTA: worker {worker} deployed.")


def put(url: str, token: str, data: bytes, opener: Callable[..., Any] = urllib.request.urlopen) -> None:
    for attempt in range(1, 6):
        req = urllib.request.Request(url, data=data, method="PUT", headers={
            "x-upload-token": token, "content-type": "application/octet-stream",
            "user-agent": "apollo-ota-publisher"})
        try:
            with opener(req, timeout=300) as response:
                if response.status == 200:
                    return
        except urllib.error.HTTPError as error:
            if error.code == 404 and attempt < 5:  # a fresh deploy can take a few seconds to go live
                pass
            elif error.code < 500 and error.code != 429:
                raise SetupError(f"Upload to {url.split('/u/')[0]} failed ({error.code}): "
                                 f"{error.read()[:200].decode(errors='replace')}") from None
        except urllib.error.URLError:
            pass
        time.sleep(min(30, 3 * attempt))
    raise SetupError(f"Upload to {url.split('/u/')[0]} kept failing.")


def upload(host: str, token: str, ipa: Path, note: str, build_id: str,
           slug: str = SLUG, title: str = "X") -> dict:
    info = ipa_bundle_info(ipa)
    size = ipa.stat().st_size
    chunks = math.ceil(size / CHUNK)
    base = f"https://{host}/u/{slug}"
    with ipa.open("rb") as handle:
        for index in range(chunks):
            put(f"{base}/chunk/{build_id}/{index}", token, handle.read(CHUNK))
            log(f"OTA: uploaded chunk {index + 1}/{chunks}.")
    meta = {"bundleId": info["bundle_id"], "version": info["version"], "bundleVersion": info["build"], "build": build_id,
            "buildId": build_id, "title": title, "size": size, "chunks": chunks, "note": note}
    put(f"{base}/meta", token, json.dumps(meta).encode())
    log(f"OTA: published {title} {info['version']} ({build_id}), {size / 1048576:.1f} MB.")
    return meta


def mint_link_token(sign_key: str, ttl: int = 1800, now: float | None = None) -> str:
    """The token the install page puts in its links (worker.js `sig`): <expiry>-HMAC(key, "dl.<expiry>")."""
    exp = str(int(now if now is not None else time.time()) + ttl)
    return exp + "-" + hmac.new(sign_key.encode(), ("dl." + exp).encode(), hashlib.sha256).hexdigest()


def _get(url: str, opener: Callable[..., Any]) -> Any:
    # A user agent like the one iOS uses for over-the-air installs.
    req = urllib.request.Request(url, headers={"user-agent": "com.apple.appstored/1.0 iOS/26.0 apollo-ota-check"})
    return opener(req, timeout=600)


def verify_install(cf: Cloudflare, account: str, state: dict, host: str, slug: str, ipa: Path,
                   opener: Callable[..., Any] = urllib.request.urlopen) -> None:
    """Download the build the way an iPhone does and check every byte against the signed IPA."""
    key = cf.kv_value(account, state["kv_namespace_id"], "signkey")
    if not key:
        key = secrets.token_hex(32)
        cf.put_kv_value(account, state["kv_namespace_id"], "signkey", key)
    base = f"https://{host}/d/{mint_link_token(key)}/{slug}"
    info = ipa_bundle_info(ipa)
    for attempt in range(1, 6):  # a fresh deploy or KV write can take a few seconds to show
        try:
            with _get(base + "/manifest.plist", opener) as response:
                manifest = response.read().decode()
            break
        except urllib.error.HTTPError as error:
            if attempt == 5:
                raise SetupError(f"Install check: the manifest answered {error.code}.") from None
            time.sleep(5 * attempt)
    want_url = f"<string>{base}/app.ipa</string>"
    if want_url not in manifest or f"<string>{info['bundle_id']}</string>" not in manifest:
        raise SetupError("Install check: the manifest doesn't point at this build's IPA and bundle ID.")
    if f"<key>bundle-version</key><string>{info['build']}</string>" not in manifest:
        raise SetupError("Install check: the manifest doesn't have this build's build number.")
    expected = hashlib.sha256()
    with ipa.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            expected.update(block)
    got, size, started = hashlib.sha256(), 0, time.time()
    try:
        with _get(base + "/app.ipa", opener) as response:
            length = response.headers.get("content-length")
            for block in iter(lambda: response.read(1 << 20), b""):
                got.update(block)
                size += len(block)
    except (urllib.error.URLError, OSError) as error:
        raise SetupError(f"Install check: the IPA download broke off after {size / 1048576:.1f} MB ({error}).") from None
    seconds = max(time.time() - started, 0.001)
    want = ipa.stat().st_size
    if str(want) != str(length) or size != want or got.hexdigest() != expected.hexdigest():
        raise SetupError(f"Install check: downloaded {size} of {want} bytes (content-length {length}); "
                         "the IPA from the install link doesn't match the signed IPA.")
    log(f"OTA: install check passed: manifest OK, the whole IPA downloads ({size / 1048576:.1f} MB in "
        f"{seconds:.0f}s) and matches the signed IPA byte for byte.")


def publish(args: argparse.Namespace) -> int:
    vault = Vault(args.vault)
    cf = Cloudflare(load_token(vault))
    account = pick_account(cf)
    state = ensure_state(cf, account, vault, args.worker)
    host = worker_host(cf, account, args.worker)
    team, aud = ensure_access(cf, account, host, args.worker)
    deploy(cf, account, state, team, aud, args.slug, args.worker,
           {"PAGE_TITLE": args.title if args.worker != WORKER else "", "PAGE_TIP": args.page_tip,
            "DOWNLOAD_NAME": args.download_name})
    upload(host, state["upload_token"], Path(args.ipa), args.note, args.build_id, args.slug, args.title)
    verify_install(cf, account, state, host, args.slug, Path(args.ipa), cf._open)
    url = f"https://{host}/install"
    if args.url_file:
        Path(args.url_file).write_text(url + "\n")
    log(f"Install page: {url}")
    return 0


def slug_arg(value: str) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", value):
        raise argparse.ArgumentTypeError("use 1-32 lowercase letters, digits or dashes")
    return value


def worker_arg(value: str) -> str:
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,40}-ota", value):
        raise argparse.ArgumentTypeError("use lowercase letters, digits or dashes, ending in -ota")
    if value in ("x-ota", "facebook-ota", "rxtiktok-ota", "apollo-ota"):
        raise argparse.ArgumentTypeError(f"{value} is another install page's worker")
    return value


def file_arg(value: str) -> str:
    if value and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.ipa", value):
        raise argparse.ArgumentTypeError("use letters, digits, dots and dashes, ending in .ipa")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("publish")
    p.add_argument("--vault", default=os.environ.get("APOLLO_CLOUD_VAULT", "Apollo Cloud"))
    p.add_argument("--ipa", required=True)
    p.add_argument("--build-id", required=True, help="e.g. <run number>-<short sha>")
    p.add_argument("--note", default="")
    p.add_argument("--url-file")
    p.add_argument("--slug", default=SLUG, type=slug_arg, help="install page slot (default: x)")
    p.add_argument("--title", default="X", help="name shown on the install page")
    p.add_argument("--worker", default=WORKER, type=worker_arg,
                   help="install worker to publish to (default: neofreebird-ota); a name ending in -ota")
    p.add_argument("--page-tip", default="", help="replaces the page's advice to delete the installed copy first")
    p.add_argument("--download-name", default="", type=file_arg,
                   help="also offer the IPA as a file with this name, e.g. to upload it to an MDM console")
    args = parser.parse_args(argv)
    try:
        return publish(args)
    except SetupError as error:
        print(f"::error title=Install page::{error}", flush=True)
        return 2


if __name__ == "__main__":
    sys.exit(main())

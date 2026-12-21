#!/usr/bin/env python3
"""One-off: remove the old X install page that the Apollo fork published.

    python3 cloud/scripts/ota_cleanup.py

Before this fork existed, the Apollo fork published X to its own worker,
x-install-ota, and to an "x" slot on its apollo-ota page. X now publishes from
here to neofreebird-ota, so this removes, and only removes:

  - the x-install-ota worker, the Access app guarding its /install page and its
    KV namespace;
  - the "Apollo OTA (x-install-ota)" item in the Apollo Cloud 1Password vault;
  - the "x" slot's build in the apollo-ota KV (meta:x, chunk:x:*, retire:x:*).
    apollo-ota itself, its Apollo build and its sign key stay.

The names are fixed in this file. Nothing else on the account is touched, and
the user's own x-ota, facebook-ota and rxtiktok-ota pages are never looked at
beyond the account's worker list. Running it again finds nothing left and
succeeds.
"""
from __future__ import annotations

import os
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from asc_signing import SetupError, Vault, log  # noqa: E402
from ota_publish import Cloudflare, load_token, pick_account  # noqa: E402

OLD_WORKER = "x-install-ota"
OLD_STATE_ITEM = "Apollo OTA (x-install-ota)"
APOLLO_KV_TITLE = "apollo-ota"
OLD_SLOT_PREFIXES = ("meta:x", "chunk:x:", "retire:x:")


def kv_namespaces(cf: Cloudflare, account: str) -> dict[str, str]:
    spaces = cf.call("GET", f"/accounts/{account}/storage/kv/namespaces?per_page=100") or []
    return {space["title"]: space["id"] for space in spaces}


def kv_keys(cf: Cloudflare, account: str, namespace: str, prefix: str) -> list[str]:
    keys = cf.call("GET", f"/accounts/{account}/storage/kv/namespaces/{namespace}/keys"
                          f"?limit=1000&prefix={urllib.parse.quote(prefix, safe='')}") or []
    names = [key["name"] for key in keys]
    # meta:x is an exact key; don't sweep up a slot like meta:xyz.
    return [name for name in names if prefix != "meta:x" or name == "meta:x"]


def cleanup(cf: Cloudflare, account: str, vault: Vault) -> None:
    sub = (cf.call("GET", f"/accounts/{account}/workers/subdomain") or {}).get("subdomain")
    host = f"{OLD_WORKER}.{sub}.workers.dev" if sub else None

    apps = cf.call("GET", f"/accounts/{account}/access/apps?per_page=100") or []
    for app in apps:
        if host and str(app.get("domain", "")).split("/")[0] == host:
            cf.call("DELETE", f"/accounts/{account}/access/apps/{app['id']}")
            log(f"Cleanup: deleted the Access app for {app.get('domain')}.")

    scripts = cf.call("GET", f"/accounts/{account}/workers/scripts") or []
    if any(script.get("id") == OLD_WORKER for script in scripts):
        cf.call("DELETE", f"/accounts/{account}/workers/scripts/{OLD_WORKER}?force=true")
        log(f"Cleanup: deleted the {OLD_WORKER} worker.")
    else:
        log(f"Cleanup: no {OLD_WORKER} worker (already gone).")

    spaces = kv_namespaces(cf, account)
    if OLD_WORKER in spaces:
        cf.call("DELETE", f"/accounts/{account}/storage/kv/namespaces/{spaces[OLD_WORKER]}")
        log(f"Cleanup: deleted the {OLD_WORKER} KV namespace.")

    if APOLLO_KV_TITLE in spaces:
        removed = 0
        for prefix in OLD_SLOT_PREFIXES:
            for name in kv_keys(cf, account, spaces[APOLLO_KV_TITLE], prefix):
                cf.call("DELETE", f"/accounts/{account}/storage/kv/namespaces/{spaces[APOLLO_KV_TITLE]}"
                                  f"/values/{urllib.parse.quote(name, safe='')}", allow_404=True)
                removed += 1
        log(f"Cleanup: removed {removed} key(s) of the old x slot from the apollo-ota KV.")

    item = vault.get(OLD_STATE_ITEM)
    if item:
        vault.delete(item["id"])
        log(f"Cleanup: deleted the 1Password item '{OLD_STATE_ITEM}'.")


def main() -> int:
    try:
        vault = Vault(os.environ.get("APOLLO_CLOUD_VAULT", "Apollo Cloud"))
        cf = Cloudflare(load_token(vault))
        cleanup(cf, pick_account(cf), vault)
    except SetupError as error:
        print(f"::error title=Cleanup::{error}", flush=True)
        return 2
    log("Cleanup: done.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

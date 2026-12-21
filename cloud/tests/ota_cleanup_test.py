#!/usr/bin/env python3
"""Tests for cloud/scripts/ota_cleanup.py with Cloudflare and 1Password faked."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "cloud/scripts"))
import ota_cleanup  # noqa: E402


class FakeCF:
    def __init__(self, apollo_keys: list[str]):
        self.calls: list[tuple[str, str]] = []
        self.apollo_keys = apollo_keys

    def call(self, method, path, body=None, raw=None, content_type="application/json", allow_404=False):
        self.calls.append((method, path))
        if path.endswith("/workers/subdomain"):
            return {"subdomain": "dmbgl"}
        if "/access/apps?" in path:
            return [{"id": "a1", "domain": "x-install-ota.dmbgl.workers.dev/install"},
                    {"id": "a2", "domain": "x-ota.dmbgl.workers.dev/install"},
                    {"id": "a3", "domain": "facebook-ota.dmbgl.workers.dev/dl"}]
        if path.endswith("/workers/scripts"):
            return [{"id": name} for name in ("x-install-ota", "x-ota", "apollo-ota", "neofreebird-ota")]
        if "/storage/kv/namespaces?" in path:
            return [{"id": "k-old", "title": "x-install-ota"}, {"id": "k-apollo", "title": "apollo-ota"},
                    {"id": "k-x", "title": "x-ota"}]
        if "/keys?" in path:
            prefix = path.split("prefix=")[1].replace("%3A", ":")
            return [{"name": key} for key in self.apollo_keys if key.startswith(prefix)]
        return {}


class FakeVault:
    def __init__(self):
        self.deleted: list[str] = []

    def get(self, title):
        return {"id": "item-1"} if title == "Apollo OTA (x-install-ota)" else None

    def delete(self, item_id):
        self.deleted.append(item_id)


class CleanupTests(unittest.TestCase):
    def test_removes_only_the_old_x_page_and_slot(self):
        cf = FakeCF(["meta:apollo", "meta:x", "meta:xyz", "chunk:x:7-abc:0", "chunk:x:7-abc:1",
                     "chunk:apollo:9-def:0", "retire:x:6-old", "signkey"])
        vault = FakeVault()
        ota_cleanup.cleanup(cf, "acct", vault)
        deletes = [path for method, path in cf.calls if method == "DELETE"]
        self.assertIn("/accounts/acct/access/apps/a1", deletes)
        self.assertIn("/accounts/acct/workers/scripts/x-install-ota?force=true", deletes)
        self.assertIn("/accounts/acct/storage/kv/namespaces/k-old", deletes)
        removed = sorted(p.rsplit("/", 1)[1].replace("%3A", ":") for p in deletes if "/k-apollo/values/" in p)
        self.assertEqual(["chunk:x:7-abc:0", "chunk:x:7-abc:1", "meta:x", "retire:x:6-old"], removed)
        self.assertEqual(7, len(deletes))
        for other in ("x-ota", "apollo-ota", "neofreebird-ota", "facebook-ota", "a2", "a3", "k-x"):
            self.assertFalse(any(path.endswith("/" + other) or f"/{other}?" in path for path in deletes), other)
        self.assertEqual(["item-1"], vault.deleted)


if __name__ == "__main__":
    unittest.main()

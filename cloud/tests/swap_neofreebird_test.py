#!/usr/bin/env python3
"""Tests for cloud/scripts/swap_neofreebird.py, with otool and install_name_tool faked."""
from __future__ import annotations

import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "cloud/scripts"))
import swap_neofreebird as swap  # noqa: E402


class FakeTools:
    """otool -L / -D and install_name_tool -change over a dict of links per file name."""

    def __init__(self, links: dict[str, list[str]]):
        self.links = links
        self.changes: list[tuple[str, str, str]] = []

    def __call__(self, cmd: list[str]) -> str:
        name = Path(cmd[-1]).name
        if cmd[:2] == ["otool", "-L"]:
            return f"{cmd[-1]}:\n" + "".join(f"\t{dep} (compatibility version 0.0.0)\n" for dep in self.links[name])
        if cmd[:2] == ["otool", "-D"]:
            return f"{cmd[-1]}:\n/Library/MobileSubstrate/DynamicLibraries/{name}\n"
        if cmd[:2] == ["install_name_tool", "-change"]:
            old, new = cmd[2], cmd[3]
            self.links[name] = [new if dep == old else dep for dep in self.links[name]]
            self.changes.append((name, old, new))
            return ""
        raise AssertionError(cmd)


class SwapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.ipa = self.root / "in.ipa"
        with zipfile.ZipFile(self.ipa, "w") as archive:
            archive.writestr("Payload/Twitter.app/Twitter", "main")
            for name in swap.DYLIBS:
                archive.writestr(f"Payload/Twitter.app/Frameworks/{name}", "old " + name)
            archive.writestr("Payload/Twitter.app/Frameworks/CydiaSubstrate.framework/CydiaSubstrate", "substrate")
            archive.writestr("Payload/Twitter.app/BHTwitter.bundle/old.txt", "old")
        self.obj = self.root / "obj"
        self.obj.mkdir()
        for name in swap.DYLIBS:
            (self.obj / name).write_text("new " + name)
        self.bundle = self.root / "BHTwitter.bundle"
        self.bundle.mkdir()
        (self.bundle / "new.txt").write_text("new")
        self.out = self.root / "out.ipa"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def links(self) -> dict[str, list[str]]:
        base = ["/usr/lib/libobjc.A.dylib", "/System/Library/Frameworks/UIKit.framework/UIKit"]
        return {name: list(base) for name in swap.DYLIBS}

    def test_replaces_the_build_and_points_substrate_at_the_app(self) -> None:
        links = self.links()
        links["BHTwitter.dylib"].append("/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate")
        tools = FakeTools(links)
        swap.swap(self.ipa, self.obj, self.bundle, self.out, tools)
        with zipfile.ZipFile(self.out) as archive:
            names = set(archive.namelist())
            for name in swap.DYLIBS:
                self.assertEqual(b"new " + name.encode(), archive.read(f"Payload/Twitter.app/Frameworks/{name}"))
            self.assertIn("Payload/Twitter.app/BHTwitter.bundle/new.txt", names)
            self.assertNotIn("Payload/Twitter.app/BHTwitter.bundle/old.txt", names)
            self.assertEqual(b"main", archive.read("Payload/Twitter.app/Twitter"))
            self.assertIn("Payload/Twitter.app/Frameworks/CydiaSubstrate.framework/CydiaSubstrate", names)
        self.assertEqual(
            [("BHTwitter.dylib", "/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
              "@rpath/CydiaSubstrate.framework/CydiaSubstrate")],
            tools.changes,
        )

    def test_an_ipa_without_neofreebird_is_refused(self) -> None:
        bare = self.root / "bare.ipa"
        with zipfile.ZipFile(bare, "w") as archive:
            archive.writestr("Payload/Twitter.app/Twitter", "main")
        with self.assertRaises(SystemExit) as raised:
            swap.swap(bare, self.obj, self.bundle, self.out, FakeTools(self.links()))
        self.assertIn("doesn't already have NeoFreeBird", str(raised.exception))
        self.assertFalse(self.out.exists())

    def test_a_library_missing_from_the_app_fails_the_swap(self) -> None:
        links = self.links()
        links["libbhFLEX.dylib"].append("@rpath/Nowhere.framework/Nowhere")
        with self.assertRaises(SystemExit) as raised:
            swap.swap(self.ipa, self.obj, self.bundle, self.out, FakeTools(links))
        self.assertIn("Nowhere.framework", str(raised.exception))
        self.assertFalse(self.out.exists())


if __name__ == "__main__":
    unittest.main()

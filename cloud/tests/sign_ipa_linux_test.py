#!/usr/bin/env python3
"""Tests for cloud/scripts/sign_ipa_linux.py that need neither rcodesign nor a certificate."""
from __future__ import annotations

import hashlib
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "cloud/scripts"))
import sign_ipa_linux as signer  # noqa: E402


def signed_macho(limit: int | None = None) -> bytes:
    """A two-page Mach-O file with a SHA-256 code directory and nothing else."""
    size = 0x1800
    header = struct.pack("<8I", signer.MH_MAGIC_64, 0x0100000C, 0, signer.MH_EXECUTE, 1, 16, 0, 0)
    code = (header + struct.pack("<4I", signer.LC_CODE_SIGNATURE, 16, size, 0x400)).ljust(size, b"\x07")
    limit = size if limit is None else limit
    names = b"com.example\0TEAM\0"
    hashes = [hashlib.sha256(code[at:min(at + 0x1000, limit)]).digest() for at in range(0, limit, 0x1000)]
    head = struct.pack(">9I4B8I", signer.CODE_DIRECTORY, 0, 0x20400, 0, 88 + len(names), 88, 0, len(hashes), limit,
                       32, signer.SHA256, 0, 12, 0, 0, 88 + 12, 0, 0, 0, 0, 0) + struct.pack(">QQ", 0, 1)
    directory = bytearray(head[:88] + names + b"".join(hashes))
    struct.pack_into(">Q", directory, 80, signer.EXEC_SEG_MAIN_BINARY)
    struct.pack_into(">I", directory, 4, len(directory))
    return code + struct.pack(">5I", signer.SUPERBLOB, 20 + len(directory), 1, 0, 20) + bytes(directory)


class SignatureTests(unittest.TestCase):
    def load(self, data: bytes) -> signer.Signature:
        with tempfile.NamedTemporaryFile() as file:
            file.write(data)
            file.flush()
            return signer.Signature(Path(file.name))

    def test_reads_and_accepts_an_intact_file(self) -> None:
        signature = self.load(signed_macho())
        signature.check_hashes()
        self.assertEqual((signature.primary.identifier, signature.primary.team), ("com.example", "TEAM"))
        self.assertEqual(signature.primary.exec_flags, signer.EXEC_SEG_MAIN_BINARY)

    def test_rejects_a_changed_page(self) -> None:
        data = bytearray(signed_macho())
        data[0x1700] ^= 1
        with self.assertRaisesRegex(signer.SignError, "page 1"):
            self.load(bytes(data)).check_hashes()

    def test_rejects_a_directory_that_skips_code(self) -> None:
        with self.assertRaisesRegex(signer.SignError, "whole file"):
            self.load(signed_macho(limit=0x1000))


class IpaTests(unittest.TestCase):
    def test_every_folder_has_an_entry_before_its_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, out = Path(tmp) / "ipa", Path(tmp) / "out.ipa"
            binary = root / "Payload/X.app/Frameworks/A.framework/A"
            binary.parent.mkdir(parents=True)
            binary.write_text("a")
            binary.chmod(0o755)
            signer.write_ipa(root, out)
            with zipfile.ZipFile(out) as archive:
                names = archive.namelist()
                mode = archive.getinfo("Payload/X.app/Frameworks/A.framework/A").external_attr >> 16
            self.assertEqual(names, ["Payload/", "Payload/X.app/", "Payload/X.app/Frameworks/",
                                     "Payload/X.app/Frameworks/A.framework/",
                                     "Payload/X.app/Frameworks/A.framework/A"])
            self.assertEqual(mode & 0o777, 0o755)


class BuildNumberTests(unittest.TestCase):
    def test_app_and_matching_extensions_get_the_new_number(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / "X.app"
            builds = {app: "29", app / "PlugIns/Share.appex": "29", app / "PlugIns/Other.appex": "1"}
            for bundle, build in builds.items():
                bundle.mkdir(parents=True)
                (bundle / "Info.plist").write_bytes(
                    plistlib.dumps({"CFBundleVersion": build, "Keep": True}, fmt=plistlib.FMT_BINARY))
            self.assertEqual(signer.set_build_number(app, "7"), "29.7")
            self.assertEqual([signer.info_plist(b) for b in builds],
                             [{"CFBundleVersion": v, "Keep": True} for v in ("29.7", "29.7", "1")])
            self.assertTrue((app / "Info.plist").read_bytes().startswith(b"bplist"))


class ProfileTests(unittest.TestCase):
    def test_wildcard_app_id_becomes_the_bundles_own(self) -> None:
        profile = {"Entitlements": {"application-identifier": "TEAM.*", "get-task-allow": True}}
        self.assertEqual(signer.entitlements_for(profile, "com.example.app"),
                         {"application-identifier": "TEAM.com.example.app", "get-task-allow": True})
        self.assertEqual(profile["Entitlements"]["application-identifier"], "TEAM.*")

    def test_rejects_a_bundle_the_profile_does_not_cover(self) -> None:
        profile = {"Entitlements": {"application-identifier": "TEAM.com.example.*"}}
        with self.assertRaises(signer.SignError):
            signer.entitlements_for(profile, "org.other")

    def test_reads_the_plist_inside_a_profile(self) -> None:
        with tempfile.NamedTemporaryFile() as file:
            file.write(b"\x30\x82" + plistlib.dumps({"Name": "x"}) + b"signature")
            file.flush()
            self.assertEqual(signer.profile_plist(Path(file.name)), {"Name": "x"})


if __name__ == "__main__":
    unittest.main()

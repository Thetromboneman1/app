#!/usr/bin/env python3
"""Sign an IPA on Linux with rcodesign, then check the result.

    python3 cloud/scripts/sign_ipa_linux.py --ipa unsigned.ipa --signing-dir signing \\
        --rcodesign rcodesign --out signed.ipa

Does what resign-ipa-codesign.sh does with Apple's codesign: signs every dylib and
framework without entitlements, and the app and each app extension with the
entitlements of the provisioning profile, its wildcard app ID replaced by the
bundle's own. --signing-dir is what asc_signing.py prepare writes.

Linux has no `codesign --verify`, so after signing, every Mach-O file is checked
here: page hashes, Info.plist, CodeResources and entitlement hashes, the
certificate's signature, the team ID, and that exactly the app and its extensions
are marked as main binaries with entitlements. iOS 26 kills extensions that have
entitlements without that mark, which is what zsign produces. The IPA is only
written when all of it passes.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

MH_MAGIC_64, FAT_MAGICS = 0xFEEDFACF, (0xCAFEBABE, 0xCAFEBABF)
MH_EXECUTE, LC_CODE_SIGNATURE = 2, 0x1D
SUPERBLOB, CODE_DIRECTORY = 0xFADE0CC0, 0xFADE0C02
SLOT_CODE_DIRECTORY, SLOT_ENTITLEMENTS, SLOT_ENTITLEMENTS_DER, SLOT_CMS = 0, 5, 7, 0x10000
SPECIAL_INFO, SPECIAL_RESOURCES = 1, 3
EXEC_SEG_MAIN_BINARY = 1
SLOT_ALTERNATE_DIRECTORIES = range(0x1000, 0x1005)
HASHES = {1: hashlib.sha1, 2: hashlib.sha256}
SHA256 = 2


class SignError(Exception):
    pass


def profile_plist(profile: Path) -> dict:
    """The plist inside a .mobileprovision (a CMS envelope around plain XML)."""
    data = profile.read_bytes()
    start, end = data.find(b"<?xml"), data.find(b"</plist>")
    if start < 0 or end < 0:
        raise SignError(f"{profile.name} isn't a provisioning profile.")
    return plistlib.loads(data[start:end + len(b"</plist>")])


def entitlements_for(profile: dict, bundle_id: str) -> dict:
    entitlements = dict(profile["Entitlements"])
    pattern = entitlements["application-identifier"]
    team, _, allowed = pattern.partition(".")
    if not (allowed == bundle_id or (allowed.endswith("*") and bundle_id.startswith(allowed[:-1]))):
        raise SignError(f"The profile's app ID {pattern} doesn't cover {bundle_id}.")
    entitlements["application-identifier"] = f"{team}.{bundle_id}"
    return entitlements


def info_plist(bundle: Path) -> dict:
    return plistlib.loads((bundle / "Info.plist").read_bytes())


def set_build_number(app: Path, suffix: str) -> str:
    """Add .<suffix> to the build number of the app and of the extensions that share it.

    X's own build number stays the same however often this fork rebuilds it, and iOS
    has to be able to tell a new build from the installed one.
    """
    old = info_plist(app)["CFBundleVersion"]
    new = f"{old}.{suffix}"
    for bundle in [app, *app.rglob("*.appex")]:
        file = bundle / "Info.plist"
        data = file.read_bytes()
        info = plistlib.loads(data)
        if info.get("CFBundleVersion") == old:
            info["CFBundleVersion"] = new
            fmt = plistlib.FMT_BINARY if data.startswith(b"bplist") else plistlib.FMT_XML
            file.write_bytes(plistlib.dumps(info, fmt=fmt))
    return new


def executable(bundle: Path) -> Path:
    return bundle / info_plist(bundle)["CFBundleExecutable"]


def is_macho(path: Path) -> bool:
    with path.open("rb") as handle:
        head = handle.read(4)
    if len(head) < 4:
        return False
    # Fat headers are big-endian; a Java class file shares the magic but isn't in an IPA.
    return struct.unpack("<I", head)[0] == MH_MAGIC_64 or struct.unpack(">I", head)[0] in FAT_MAGICS


class CodeDirectory:
    def __init__(self, blob: bytes):
        self.blob = blob
        if len(blob) < 88 or struct.unpack_from(">I", blob)[0] != CODE_DIRECTORY:
            raise SignError("no code directory")
        (_, _, version, _, self.hash_offset, ident, self.special_count, self.code_count,
         self.code_limit) = struct.unpack_from(">9I", blob)
        self.hash_size, self.hash_type, _, page = struct.unpack_from("4B", blob, 36)
        if self.hash_type not in HASHES:
            raise SignError(f"unexpected hash type {self.hash_type}")
        self.hash = lambda data: HASHES[self.hash_type](data).digest()
        self.page_size = 1 << page
        self.identifier = blob[ident:blob.index(b"\0", ident)].decode()
        team = struct.unpack_from(">I", blob, 48)[0] if version >= 0x20200 else 0
        self.team = blob[team:blob.index(b"\0", team)].decode() if team else ""
        self.exec_flags = struct.unpack_from(">Q", blob, 80)[0] if version >= 0x20400 else 0

    def special(self, slot: int) -> bytes:
        """The hash of a special slot, or b"" when it isn't used."""
        if slot > self.special_count:
            return b""
        at = self.hash_offset - slot * self.hash_size
        value = self.blob[at:at + self.hash_size]
        return value if any(value) else b""

    def check_special(self, slot: int, content: bytes | None, what: str) -> None:
        if self.special(slot) != (self.hash(content) if content is not None else b""):
            raise SignError(f"{what} doesn't match its hash")

    def check_pages(self, data: bytes) -> None:
        if self.code_count != -(-self.code_limit // self.page_size):
            raise SignError("the code directory doesn't cover the whole file")
        for page in range(self.code_count):
            start = page * self.page_size
            at = self.hash_offset + page * self.hash_size
            if self.blob[at:at + self.hash_size] != self.hash(data[start:min(start + self.page_size, self.code_limit)]):
                raise SignError(f"page {page} doesn't match its hash")


class Signature:
    """The embedded code signature of one thin arm64 Mach-O file."""

    def __init__(self, path: Path):
        self.data = path.read_bytes()
        magic, _, _, self.filetype, ncmds, _, _, _ = struct.unpack_from("<8I", self.data)
        if magic != MH_MAGIC_64:
            raise SignError("not a thin 64-bit Mach-O file")
        offset, start = 32, None
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<2I", self.data, offset)
            if cmd == LC_CODE_SIGNATURE:
                start = struct.unpack_from("<I", self.data, offset + 8)[0]
            offset += size
        if start is None:
            raise SignError("not signed")
        magic, _, count = struct.unpack_from(">3I", self.data, start)
        if magic != SUPERBLOB:
            raise SignError("no signature superblob")
        self.blobs: dict[int, bytes] = {}
        for index in range(count):
            slot, at = struct.unpack_from(">2I", self.data, start + 12 + 8 * index)
            length = struct.unpack_from(">I", self.data, start + at + 4)[0]
            self.blobs[slot] = self.data[start + at:start + at + length]
        # Files for iOS older than 11 get a SHA-1 directory first and a SHA-256
        # alternate, as with codesign. iOS uses the strongest one.
        slots = [SLOT_CODE_DIRECTORY, *(s for s in SLOT_ALTERNATE_DIRECTORIES if s in self.blobs)]
        self.directories = [CodeDirectory(self.blobs.get(slot, b"")) for slot in slots]
        self.primary = self.directories[0]
        if not any(d.hash_type == SHA256 for d in self.directories):
            raise SignError("no SHA-256 code directory")
        if any(d.code_limit != start for d in self.directories):
            raise SignError("the code directory doesn't cover the whole file")

    def cdhashes(self) -> set[bytes]:
        return {d.hash(d.blob)[:20] for d in self.directories}

    def all_directories(self, attribute: str) -> object:
        values = {getattr(d, attribute) for d in self.directories}
        if len(values) != 1:
            raise SignError(f"its code directories disagree on {attribute}")
        return values.pop()

    def check_hashes(self) -> None:
        for directory in self.directories:
            directory.check_pages(self.data)
            for slot in (SLOT_ENTITLEMENTS, SLOT_ENTITLEMENTS_DER):
                directory.check_special(slot, self.blobs.get(slot), "the entitlements blob")

    def entitlements(self) -> dict | None:
        blob = self.blobs.get(SLOT_ENTITLEMENTS)
        return plistlib.loads(blob[8:]) if blob else None

    def check_cms(self, certificate_sha1: str) -> None:
        """The CMS blob must be a valid signature of the code directory by our certificate."""
        cms = self.blobs.get(SLOT_CMS, b"")[8:]
        if not cms:
            raise SignError("no certificate signature")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cms").write_bytes(cms)
            (root / "cd").write_bytes(self.primary.blob)
            # -noverify skips only the chain (Apple's root isn't in Linux's store).
            done = subprocess.run(["openssl", "cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in",
                                   str(root / "cms"), "-content", str(root / "cd"), "-out", "/dev/null",
                                   "-signer", str(root / "signer.pem"), "-certsout", str(root / "certs.pem")],
                                  capture_output=True, text=True)
            if done.returncode:
                raise SignError(f"the certificate signature is invalid: {done.stderr.strip()[-200:]}")
            from cryptography import x509
            from cryptography.hazmat.primitives import hashes

            signer = x509.load_pem_x509_certificate((root / "signer.pem").read_bytes())
            certificates = x509.load_pem_x509_certificates((root / "certs.pem").read_bytes())
            if signer.fingerprint(hashes.SHA1()).hex().upper() != certificate_sha1:
                raise SignError("signed by another certificate")
            if signer.issuer not in [c.subject for c in certificates]:
                raise SignError("the certificate's issuer isn't in the signature")


def check_resources(bundle: Path) -> None:
    """Every file CodeResources seals must match, and every file in the bundle must be sealed."""
    sealed = plistlib.loads((bundle / "_CodeSignature/CodeResources").read_bytes())["files2"]
    nested = []
    for name, rule in sealed.items():
        path = bundle / name
        rule = rule if isinstance(rule, dict) else {"hash": rule}
        if "cdhash" in rule:
            binary = executable(path) if path.is_dir() else path
            if bytes(rule["cdhash"]) not in Signature(binary).cdhashes():
                raise SignError(f"{bundle.name}: nested {name} doesn't match its seal")
            nested.append(name + "/")
        elif "symlink" in rule:
            if str(path.readlink()) != rule["symlink"]:
                raise SignError(f"{bundle.name}: link {name} doesn't match its seal")
        elif "hash2" in rule:
            if hashlib.sha256(path.read_bytes()).digest() != bytes(rule["hash2"]):
                raise SignError(f"{bundle.name}: {name} doesn't match its seal")
    main = executable(bundle).name
    for path in bundle.rglob("*"):
        name = str(path.relative_to(bundle))
        if path.is_dir() or name in sealed or name in (main, "Info.plist", "PkgInfo") or \
                name.startswith("_CodeSignature/") or name.startswith(tuple(nested)) or \
                path.name in (".DS_Store", "locversion.plist"):
            continue
        raise SignError(f"{bundle.name}: {name} isn't sealed")


def verify(app: Path, mains: dict[Path, dict], team: str, certificate_sha1: str) -> int:
    """Check every Mach-O file and bundle in the app; return how many Mach-O files passed."""
    bundles = {executable(b): b for b in [app, *app.rglob("*.appex"), *app.rglob("*.framework")]
               if (b / "Info.plist").is_file()}
    count = 0
    for path in macho_files(app):
        try:
            signature = Signature(path)
            signature.check_hashes()
            signature.check_cms(certificate_sha1)
            if signature.all_directories("team") != team:
                raise SignError(f"team ID is {signature.primary.team!r}, not {team!r}")
            bundle = bundles.get(path)
            if bundle:
                if signature.all_directories("identifier") != info_plist(bundle)["CFBundleIdentifier"]:
                    raise SignError(f"identifier is {signature.primary.identifier}")
                for slot, file in ((SPECIAL_INFO, "Info.plist"), (SPECIAL_RESOURCES, "_CodeSignature/CodeResources")):
                    for directory in signature.directories:
                        directory.check_special(slot, (bundle / file).read_bytes(), file)
                check_resources(bundle)
            main_binary = bool(signature.all_directories("exec_flags") & EXEC_SEG_MAIN_BINARY)
            if path in mains:
                if signature.filetype != MH_EXECUTE or not main_binary:
                    raise SignError("not marked as a main binary")
                if signature.entitlements() != mains[path] or SLOT_ENTITLEMENTS_DER not in signature.blobs:
                    raise SignError("its entitlements aren't the profile's")
            elif main_binary or signature.entitlements():
                raise SignError("a library has entitlements or the main binary mark")
        except SignError as error:
            raise SignError(f"{path.relative_to(app)}: {error}") from None
        count += 1
    unsigned = [str(p.relative_to(app)) for p in mains if not is_macho(p)]
    if unsigned:
        raise SignError(f"not Mach-O files: {unsigned}")
    return count


def macho_files(app: Path) -> list[Path]:
    return sorted(p for p in app.rglob("*") if p.is_file() and not p.is_symlink() and is_macho(p))


def write_ipa(root: Path, out: Path) -> None:
    """Zip Payload the way Apple's tools do: every folder has its own entry, before its files.

    iOS unpacks an over-the-air install while it downloads, so it depends on both.
    """
    out.parent.mkdir(parents=True, exist_ok=True)
    out.unlink(missing_ok=True)
    subprocess.run(["zip", "-qry", str(out.resolve()), "Payload"], cwd=root, check=True)
    with zipfile.ZipFile(out) as archive:
        seen: set[str] = set()
        for name in archive.namelist():
            parent = name.rstrip("/").rpartition("/")[0]
            if parent and parent + "/" not in seen:
                raise SignError(f"{name} comes before its folder in the IPA")
            seen.add(name)


def sign(ipa: Path, signing: Path, rcodesign: str, out: Path, build_suffix: str | None = None) -> None:
    profile_file = signing / "profile.mobileprovision"
    profile = profile_plist(profile_file)
    if profile["ExpirationDate"] < dt.datetime.now(dt.timezone.utc).replace(tzinfo=None):
        raise SignError("The provisioning profile has expired.")
    summary = json.loads((signing / "signing.json").read_text())
    team, identity = summary["team_id"], summary["identity_sha1"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "ipa"
        # unzip, unlike zipfile, keeps file modes and symlinks.
        subprocess.run(["unzip", "-q", str(ipa), "-d", str(root)], check=True)
        apps = sorted((root / "Payload").glob("*.app"))
        if len(apps) != 1:
            raise SignError(f"expected one app in the IPA, found {len(apps)}")
        app = apps[0]
        if build_suffix:
            print(f"Build number: {set_build_number(app, build_suffix)}", flush=True)
        command = [rcodesign, "sign", "--p12-file", str(signing / "signing.p12"), "--p12-password-file",
                   str(signing / "signing.p12.password"), "--team-name", team, "--timestamp-url", "none",
                   # codesign seals resource bundles as plain files and never signs them.
                   "--exclude", "**/*.bundle"]
        mains: dict[Path, dict] = {}
        for index, bundle in enumerate([app, *sorted(app.rglob("*.appex"))]):
            shutil.copy2(profile_file, bundle / "embedded.mobileprovision")
            executable(bundle).chmod(0o755)
            entitlements = entitlements_for(profile, info_plist(bundle)["CFBundleIdentifier"])
            mains[executable(bundle)] = entitlements
            file = Path(tmp) / f"entitlements-{index}.plist"
            file.write_bytes(plistlib.dumps(entitlements))
            scope = "" if bundle == app else f"{bundle.relative_to(app)}:"
            command += ["--entitlements-xml-file", f"{scope}{file}"]
        done = subprocess.run([*command, str(app)], capture_output=True, text=True)
        if done.returncode:
            raise SignError(f"rcodesign failed: {(done.stderr or done.stdout).strip()[-1500:]}")
        # swap_neofreebird.py doesn't keep file modes.
        for path in macho_files(app):
            path.chmod(0o755)
        count = verify(app, mains, team, identity)
        for bundle_main, entitlements in mains.items():
            print(f"  signed {bundle_main.relative_to(app)} with the profile's entitlements", flush=True)
        write_ipa(root, out)
    print(f"Signed and checked {count} Mach-O files; wrote {out.name} ({out.stat().st_size / 1048576:.1f} MB).", flush=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ipa", required=True, type=Path)
    parser.add_argument("--signing-dir", required=True, type=Path)
    parser.add_argument("--rcodesign", default="rcodesign")
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--build-suffix", help="added to the app's build number, e.g. the workflow run number")
    args = parser.parse_args(argv)
    if args.build_suffix and not args.build_suffix.isdecimal():
        parser.error("--build-suffix must be a number")
    try:
        sign(args.ipa, args.signing_dir, args.rcodesign, args.out, args.build_suffix)
    except SignError as error:
        print(f"::error title=Sign IPA::{error}", flush=True)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())

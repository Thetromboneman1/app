#!/usr/bin/env python3
"""Swap a fresh NeoFreeBird build into an X IPA that already has NeoFreeBird.

    python3 cloud/scripts/swap_neofreebird.py --ipa X-NFB.ipa --obj .theos/obj/debug \\
        --bundle "layout/Library/Application Support/BHT/BHTwitter.bundle" --out X-new.ipa

The IPA's main program already loads @rpath/BHTwitter.dylib, libbhFLEX.dylib,
zxPluginsInject.dylib and CallessKit.dylib (cyan added those load commands when
NeoFreeBird was first injected) and already carries CydiaSubstrate.framework.
So nothing new is injected: each of those files in Payload/<app>/Frameworks/ and
BHTwitter.bundle next to the program is replaced by this repo's build, the same
files `build.sh --sideloaded` hands to cyan.

Like cyan, each new dylib's links into /Library/Frameworks/<X>.framework (where
Theos links CydiaSubstrate) are pointed at @rpath/<X>.framework, and the run
fails if any non-system library a new dylib needs is not in the app. Signing
comes after this (sign_ipa_linux.py re-signs every dylib), so the signatures
install_name_tool breaks don't matter. Needs otool and install_name_tool
(cloud/linux/setup-toolchain.sh provides LLVM's).
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from typing import Callable

DYLIBS = ("BHTwitter.dylib", "libbhFLEX.dylib", "zxPluginsInject.dylib", "CallessKit.dylib")
BUNDLE = "BHTwitter.bundle"
SYSTEM_PREFIXES = ("/usr/lib/", "/System/Library/")

Runner = Callable[[list[str]], str]


def run(cmd: list[str]) -> str:
    return subprocess.run(cmd, check=True, text=True, capture_output=True).stdout


def log(message: str) -> None:
    print(message, flush=True)


def dependencies(path: Path, runner: Runner) -> list[str]:
    """The libraries a Mach-O links, without its own install name."""
    lines = runner(["otool", "-L", str(path)]).splitlines()[1:]
    deps = [line.strip().split(" (compatibility")[0] for line in lines if line.strip()]
    own = runner(["otool", "-D", str(path)]).splitlines()[1:]
    own_id = own[0].strip() if own else None
    return [dep for dep in deps if dep != own_id]


def resolves(dep: str, frameworks: Path) -> bool:
    if dep.startswith(SYSTEM_PREFIXES):
        return True
    if dep.startswith("@rpath/"):
        return (frameworks / dep[len("@rpath/"):]).exists()
    return False


def fix_links(dylib: Path, frameworks: Path, runner: Runner) -> list[str]:
    """Point /Library/Frameworks/X.framework links at @rpath; return what still can't load."""
    for dep in dependencies(dylib, runner):
        match = re.fullmatch(r"/Library/Frameworks/(.+\.framework/.+)", dep)
        if match:
            runner(["install_name_tool", "-change", dep, f"@rpath/{match.group(1)}", str(dylib)])
            log(f"  {dylib.name}: {dep} -> @rpath/{match.group(1)}")
    return [dep for dep in dependencies(dylib, runner) if not resolves(dep, frameworks)]


def swap(ipa: Path, obj: Path, bundle: Path, out: Path, runner: Runner = run) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with zipfile.ZipFile(ipa) as archive:
            archive.extractall(root)
        apps = sorted((root / "Payload").glob("*.app"))
        if len(apps) != 1:
            raise SystemExit(f"expected one app in {ipa}, found {len(apps)}")
        app = apps[0]
        frameworks = app / "Frameworks"
        missing = [name for name in DYLIBS if not (frameworks / name).is_file()]
        if missing or not (app / BUNDLE).is_dir():
            raise SystemExit(
                "this IPA doesn't already have NeoFreeBird (missing "
                + ", ".join(missing + ([] if (app / BUNDLE).is_dir() else [BUNDLE]))
                + "); use an X IPA that NeoFreeBird was injected into"
            )
        for name in DYLIBS:
            built = obj / name
            if not built.is_file():
                raise SystemExit(f"the build has no {built}")
            shutil.copy2(built, frameworks / name)
            log(f"replaced Frameworks/{name}")
        shutil.rmtree(app / BUNDLE)
        shutil.copytree(bundle, app / BUNDLE, symlinks=True)
        log(f"replaced {BUNDLE}")
        unresolved = {name: fix_links(frameworks / name, frameworks, runner) for name in DYLIBS}
        unresolved = {name: deps for name, deps in unresolved.items() if deps}
        if unresolved:
            raise SystemExit(f"libraries the new build needs aren't in the app: {unresolved}")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.unlink(missing_ok=True)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
            for path in sorted(root.rglob("*")):
                if path.is_symlink():
                    info = zipfile.ZipInfo(str(path.relative_to(root)))
                    info.external_attr = 0o120777 << 16
                    archive.writestr(info, str(path.readlink()))
                elif path.is_file():
                    archive.write(path, path.relative_to(root))
    log(f"wrote {out}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--ipa", required=True, type=Path)
    parser.add_argument("--obj", required=True, type=Path, help="Theos output, e.g. .theos/obj/debug")
    parser.add_argument("--bundle", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    swap(args.ipa, args.obj, args.bundle, args.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())

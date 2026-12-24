#!/usr/bin/env python3
"""plutil -lint for .strings files, for machines without Apple's plutil.

    lint_strings.py [-lint] [-s] [--] <file>...

Accepts what Apple's parser does for these files: // and /* */ comments, and
"key" = "value"; pairs, where a word of plain ASCII characters needs no quotes.
Stricter in two ways: values must be strings, and a comment must be closed.
"""
from __future__ import annotations

import re
import sys

SPACE = re.compile(r"(?:\s+|//[^\n\r\u2028\u2029]*|/\*.*?\*/)*", re.S)
STRING = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|[A-Za-z0-9_$/:.-]+', re.S)


class LintError(Exception):
    pass


def decode(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16")
    return data.decode("utf-8-sig")


def lint(text: str) -> int:
    """Return the number of entries, or raise LintError."""
    at = count = 0

    def fail(what: str) -> None:
        raise LintError(f"{what} on line {text.count(chr(10), 0, at) + 1}")

    def skip() -> None:
        nonlocal at
        at = SPACE.match(text, at).end()
        if text.startswith("/*", at):
            fail("unclosed comment")

    def string(what: str) -> None:
        nonlocal at
        match = STRING.match(text, at)
        if not match:
            fail(f"expected a {what}")
        at = match.end()
        skip()

    skip()
    while at < len(text):
        string("key")
        if text.startswith("=", at):
            at += 1
            skip()
            string("value")
        if not text.startswith(";", at):
            fail("missing ';'")
        at += 1
        skip()
        count += 1
    return count


def main(argv: list[str]) -> int:
    status = 0
    for name in [a for a in argv if a not in ("-lint", "-s", "--")]:
        try:
            with open(name, "rb") as handle:
                lint(decode(handle.read()))
        except (LintError, UnicodeError, OSError) as error:
            print(f"{name}: {error}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

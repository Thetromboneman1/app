#!/usr/bin/env python3
"""Tests for cloud/linux/tests/lint_strings.py."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "cloud/linux/tests"))
from lint_strings import LintError, decode, lint  # noqa: E402

GOOD = ['', '"a" = "b";', 'a = b;', '"a";', '/* x */ "a" = "b"; // y\n"c"="d";', r'"a" = "\"q\" %@\n";',
        '"a" = "two\nlines";', '"a" = "/* not a comment";']
BAD = ['"a" = "b"', '"a" = "b"\n"c" = "d";', '"a" "b";', '"a" = "b";;', '"a" = "b"c";', '"a" = ;', '/* x\n"a" = "b";',
       '"a" = "b"; junk', '한 = "b";', '"a" = 한;', '"a" = "b;', '= "b";']


class LintTests(unittest.TestCase):
    def test_good(self) -> None:
        for text in GOOD:
            with self.subTest(text):
                lint(text)

    def test_bad(self) -> None:
        for text in BAD:
            with self.subTest(text), self.assertRaises(LintError):
                lint(text)

    def test_line_number_and_encodings(self) -> None:
        with self.assertRaisesRegex(LintError, "line 3"):
            lint('"a" = "b";\n\n"c" "d";\n')
        for encoding in ("utf-8", "utf-8-sig", "utf-16"):
            self.assertEqual(lint(decode('"a" = "한";'.encode(encoding))), 1)


if __name__ == "__main__":
    unittest.main()

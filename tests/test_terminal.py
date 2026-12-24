"""Terminal output escapes by Unicode category, not by a list (TT-3, TT-4).

Synthetic inputs only: strings built in memory, ZIP archives built in memory whose member names are hostile, and
small batch-text temporary files with hostile names. Nothing is run or fetched. Each test fails before the change it
belongs to: tag characters (U+E0000-E007F), U+00AD and other format characters outside the old list reached the
terminal raw."""

import contextlib
import io
import json
import os
import sys
import tempfile
import unicodedata
import unittest
import unittest.mock
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from unmask import cli, report  # noqa: E402
from unmask.report import oneline as clean  # noqa: E402
from unmask.trace import trace  # noqa: E402

UNSAFE = {"Cc", "Cf", "Zl", "Zp", "Cs", "Cn"}
LONE = b"\xff".decode("utf-8", "surrogateescape")        # what a non-UTF-8 byte becomes under surrogateescape
# (raw, as printed)
HOSTILE = [
    ("\x1b[31mred", r"\x1b[31mred"),                     # CSI colour
    ("\x1b[10;5Hmoved", r"\x1b[10;5Hmoved"),             # CSI cursor move
    ("\x1b[2J\x1b[H", r"\x1b[2J\x1b[H"),                 # clear screen, cursor home
    ("\x1b]0;owned\x07", r"\x1b]0;owned\x07"),           # OSC 0 title, BEL terminator
    ("\x1b]52;c;ZXZpbA==\x1b\\", r"\x1b]52;c;ZXZpbA==\x1b" "\\"),   # OSC 52 clipboard, ST terminator
    ("\x9b2J", r"\x9b2J"),                               # C1 CSI
    ("ok\rFAKE", r"ok\x0dFAKE"),                         # carriage return overwrites the line
    ("abc\x08\x08\x08xyz", r"abc\x08\x08\x08xyz"),       # backspace
    ("\u202etxt.exe", r"\u202etxt.exe"),                 # right-to-left override
    ("\u2066\u2067\u2068\u2069", r"\u2066\u2067\u2068\u2069"),   # bidi isolates
    ("a\u2028b\u2029c", r"a\u2028b\u2029c"),             # line and paragraph separators
    ("a\u200bb\ufeffc", r"a\u200bb\ufeffc"),             # zero-width space, BOM
    ("x\U000e0041\U000e007f", r"x\U000e0041\U000e007f"),  # tag characters: invisible text
    ("a\U0001d173b", r"a\U0001d173b"),                   # musical format character
    ("lone" + LONE, r"lone\udcff"),                      # lone surrogate
    ("a\u2065b", r"a\u2065b"),                           # unassigned, inside the bidi block
    ("a\u0378\U00050000b", r"a\u0378\U00050000b"),        # unassigned in Unicode 15.0, 16.0 and 17.0
]
ORDINARY = ["plain ascii ~!@#$%^&*()", "\u0645\u0642\u0647\u0649 \u4e2d\u6587 caf\u00e9 e\u0301", "tab\tkept",
            "\U0001f600 emoji", "\u00a0nbsp and \u3000ideographic space"]


def raw_unsafe(text: str, allowed: str = "\n") -> list[str]:
    return sorted({f"U+{ord(c):04X}" for c in text if unicodedata.category(c) in UNSAFE and c not in allowed})




class Escaper(unittest.TestCase):
    def test_every_control_format_and_separator_character_is_escaped(self):
        bad = [f"U+{n:04X}" for n in range(0x110000)
               if unicodedata.category(chr(n)) in UNSAFE and raw_unsafe(clean(chr(n)), "")]
        self.assertEqual(bad, [])

    def test_hostile_sequences_print_as_escapes_and_ordinary_text_is_unchanged(self):
        for raw, shown in HOSTILE:
            with self.subTest(shown=shown):
                self.assertEqual(clean(f"<{raw}>"), f"<{shown}>")
        self.assertEqual(clean("a\tb\nc"), r"a\x09b\x0ac")
        for text in ORDINARY[:2] + ORDINARY[3:] + ["private use \ue000\U000f0000"]:
            self.assertEqual(clean(text), text)


def zip_of(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


# member names: the hostile battery without the lone surrogate (a ZIP name cannot hold one) and without the
# backslash of the ST terminator (zipfile turns it into a folder separator)
IN_ZIP = [(raw, shown) for raw, shown in HOSTILE if raw != "lone" + LONE and "\\" not in raw]
MEMBERS = {f"m{i}{raw}.bat": f"@echo off\r\nset a={i}\r\n".encode() for i, (raw, _) in enumerate(IN_ZIP)}


class Report(unittest.TestCase):
    def test_member_names_are_escaped_in_the_report_and_the_ioc_list(self):
        root = trace(zip_of(MEMBERS), "a.zip")
        out = report.render(root, 0, color=False)
        listed = report.ioc_list(root)
        self.assertEqual(raw_unsafe(out), [])
        self.assertEqual(raw_unsafe(listed), [])
        for i, (_, shown) in enumerate(IN_ZIP):
            self.assertIn(f"m{i}{shown}.bat", out)
            self.assertIn(f"m{i}{shown}.bat", listed)
        names = {s["name"] for s in json.loads(report.to_json(root, 0))["chain"]["children"]}
        self.assertEqual(names, set(MEMBERS))                  # JSON keeps the names themselves


NAMES = ["bidi\u202eabc.bat", "tag\U000e0041\U000e0042.bat", "zw\u200b\ufeff.bat", "line\u2028sep.bat",
         "isolate\u2066x\u2069.bat", "c1\x9b2J.bat", "nel\x85.bat", "lone\udc80.bat", "soft\xadhyphen.bat",
         "esc\x1b[2J.bat", "cr\rx.bat"]


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main([*map(str, argv), "--no-color"])
    return code, out.getvalue(), err.getvalue()


class HostileFileNames(unittest.TestCase):
    """Files whose names this OS accepts (Windows: bidi, tag, zero-width, U+2028, C1, U+00AD, lone surrogates)."""

    def test_printed_name_is_escaped(self):
        tried = 0
        with tempfile.TemporaryDirectory() as d:
            for name in NAMES:
                try:
                    Path(d, name).write_bytes(b"@echo off\r\nset a=1\r\n")
                except (OSError, UnicodeError):
                    continue                     # this file system does not accept the name
                tried += 1
            code, out, err = run(d)
            self.assertEqual(raw_unsafe(out + err), [], err)
            for name in os.listdir(d):
                self.assertIn(clean(name), out)
        self.assertGreaterEqual(tried, 6)


HOSTILE_NAME = "s\u202eabc\U000e0041\u2028\x9b2J\x85\u200b.bin"
SHOWN_NAME = r"s\u202eabc\U000e0041\u2028\x9b2J\x85\u200b.bin"


class StderrPaths(unittest.TestCase):
    """TT-4: every stderr line names the sample by its path, and the path is the attacker's."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)

    def assert_escaped(self, err):
        self.assertEqual(raw_unsafe(err), [], err)
        self.assertIn(SHOWN_NAME, err)

    def test_missing_file(self):
        code, out, err = run(self.d / HOSTILE_NAME)
        self.assertEqual(code, 2)
        self.assert_escaped(err)

    def test_oversized_file(self):
        (self.d / HOSTILE_NAME).write_bytes(b"x" * 64)
        with unittest.mock.patch.object(cli, "MAX_INPUT", 16):
            code, out, err = run(self.d / HOSTILE_NAME)
        self.assertIn("larger than", err)
        self.assert_escaped(err)

    def test_internal_error_names_the_file_and_the_message_escaped(self):
        (self.d / HOSTILE_NAME).write_bytes(b"@echo off\r\n")
        with unittest.mock.patch.object(cli.Tracer, "trace", side_effect=RuntimeError("bad \x1b]0;t\x07\U000e0042")):
            code, out, err = run(self.d / HOSTILE_NAME)
        self.assertIn(r"internal error RuntimeError: bad \x1b]0;t\x07\U000e0042", err)
        self.assert_escaped(err)

    def test_trace_errors_name_the_file_escaped(self):
        (self.d / HOSTILE_NAME).write_bytes(b"@echo off\r\n")

        def trace(tracer, data, name):
            tracer.errors.append("stage could not be opened")
            return real(tracer, data, name)
        real = cli.Tracer.trace
        with unittest.mock.patch.object(cli.Tracer, "trace", trace):
            code, out, err = run(self.d / HOSTILE_NAME)
        self.assertIn("stage could not be opened", err)
        self.assert_escaped(err)

    def test_link_in_a_folder(self):
        target = self.d / "real.bat"
        target.write_bytes(b"@echo off\r\n")
        try:
            os.symlink(target, self.d / HOSTILE_NAME)
        except (OSError, NotImplementedError) as e:
            self.skipTest(f"cannot create a symbolic link here: {e}")
        code, out, err = run(self.d)
        self.assertIn("a link, skipped", err)
        self.assert_escaped(err)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "needs a FIFO")
    def test_fifo(self):
        os.mkfifo(self.d / HOSTILE_NAME)
        code, out, err = run(self.d / HOSTILE_NAME)
        self.assertIn("not a regular file", err)
        self.assert_escaped(err)


class UnexpectedError(unittest.TestCase):
    """An error outside the per-file handler (rendering, writing --iocs/--yara/--stix) left main: exit 1, which
    means "configuration found", and Python's traceback raw on stderr."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name)
        self.addCleanup(self._tmp.cleanup)
        (self.d / "a.bat").write_bytes(b"@echo off\r\nset a=1\r\n")

    def test_a_bug_exits_2_with_the_traceback_escaped(self):
        bad = "".join(raw for raw, _ in HOSTILE)
        shown = "".join(s for _, s in HOSTILE)
        with unittest.mock.patch.object(report, "render", side_effect=RuntimeError("boom " + bad)):
            code, out, err = run(self.d / "a.bat")
        self.assertEqual(code, 2)                      # could not run, not 1 (configuration found)
        self.assertTrue(err.startswith("Traceback (most recent call last):"), err)
        self.assertIn("\nRuntimeError: boom " + shown + "\n", err)
        self.assertEqual(raw_unsafe(err), [])

    def test_an_output_file_that_cannot_be_written_exits_2(self):
        code, out, err = run(self.d / "a.bat", "--iocs", self.d)     # a folder, not a file
        self.assertEqual(code, 2)
        self.assertRegex(err, r"\n(PermissionError|IsADirectoryError): ")


class SampleColours(unittest.TestCase):
    """A colour code in the sample that equals one of this tool's own is the sample's, and is shown escaped."""

    FORGED = "\x1b[1;31mMALICIOUS\x1b[0m\x1b[2m\x1b[36m"
    SHOWN = r"\x1b[1;31mMALICIOUS\x1b[0m\x1b[2m\x1b[36m"

    def root(self):
        return trace(zip_of({f"a{self.FORGED}.bat": b"@echo off\r\nset a=1\r\n"}), "a.zip")

    def test_without_colour_no_escape_sequence_is_written(self):
        out = report.render(self.root(), 0, color=False)
        self.assertNotIn("\x1b", out)
        self.assertIn(f"a{self.SHOWN}.bat", out)

    def test_with_colour_only_our_own_codes_pass(self):
        out = report.render(self.root(), 0, color=True)
        self.assertIn(f"a{self.SHOWN}.bat", out)
        self.assertIn("\x1b[1;36m unmask v", out)              # our own colours are still written
        self.assertNotIn("\x00", out)                          # and no marker is left behind


class UsageError(unittest.TestCase):
    def test_the_argument_argparse_quotes_back_is_escaped(self):
        # argparse repeats an unknown option in its error; a file name can start with - (tool * in a folder)
        import contextlib, io
        from unmask.cli import build_parser
        bad = "--x" + "".join(raw for raw, _ in HOSTILE)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as e:
            build_parser().parse_args(["x", bad])
        self.assertEqual(e.exception.code, 2)
        self.assertIn("unrecognized arguments: ", err.getvalue())
        self.assertIn("--x" + "".join(s for _, s in HOSTILE), err.getvalue())
        self.assertEqual(raw_unsafe(err.getvalue()), [])


if __name__ == "__main__":
    unittest.main()

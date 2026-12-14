"""Hostile input, resource limits, false positives, evidence and the report formats added in 0.3.0.

Every fixture here is synthetic and built in memory: bombs are zeros, "malicious-looking" text is
inert words, and nothing touches the network (the RDAP parser is fed dictionaries)."""

import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from unmask import dotnet, families, layers, pe, providers, report, stix  # noqa: E402
from unmask.cli import _lookup_target  # noqa: E402
from unmask.dotnet import Assembly, TypeInfo  # noqa: E402
from unmask.trace import Stage, Tracer, trace  # noqa: E402
from tests.fixtures import values  # noqa: E402

BIN = ROOT / "tests" / "fixtures" / "bin"
ENV = {**os.environ, "PYTHONIOENCODING": "utf-8"}


def sample(name: str) -> bytes:
    return (BIN / f"{name}.exe").read_bytes()


def zip_of(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def zeros_bomb(mb: int, wbits: int) -> bytes:
    """`mb` MB of zeros compressed, built in 1 MB steps so the test itself stays small."""
    c = zlib.compressobj(9, zlib.DEFLATED, wbits)
    chunk = bytes(2**20)
    return b"".join(c.compress(chunk) for _ in range(mb)) + c.flush()


def run_cli(*args):
    return subprocess.run([sys.executable, "-m", "unmask", "--no-color", *args], cwd=ROOT, env=ENV,
                          capture_output=True, text=True, encoding="utf-8")


class DecompressionBombs(unittest.TestCase):
    def test_gzip_and_zlib_bombs_are_refused_not_inflated(self):
        for label, wbits in (("gzip", 16 + zlib.MAX_WBITS), ("zlib", zlib.MAX_WBITS)):
            with self.subTest(label):
                bomb = zeros_bomb(layers.MAX_OUTPUT // 2**20 + 16, wbits)
                self.assertIsNone(layers.inflate(bomb, wbits))
                started = time.monotonic()
                self.assertIsNone(layers.find(bomb))
                self.assertLess(time.monotonic() - started, 30)

    def test_inflate_under_the_limit_still_works(self):
        data = os.urandom(1000) * 50
        self.assertEqual(layers.inflate(zlib.compress(data), zlib.MAX_WBITS), data)

    def test_a_cut_short_stream_is_refused_as_before(self):
        whole = zlib.compress(os.urandom(5000))
        self.assertIsNone(layers.inflate(whole[:len(whole) // 2], zlib.MAX_WBITS))


def resources_file(entries: list[tuple[str, int]], tail: bytes) -> bytes:
    """A version-1 .resources file whose entries point at the given offsets into the data section."""
    names, pos = b"", []
    for name, offset in entries:
        pos.append(len(names))
        n = name.encode("utf-16-le")
        names += bytes([len(n)]) + n + struct.pack("<i", offset)
    pre = struct.pack("<III", 0xBEEFCACE, 2, 0) + struct.pack("<iii", 1, len(entries), 0)
    pre += b"P" * ((8 - len(pre) % 8) % 8) + b"\0" * 4 * len(entries) + struct.pack(f"<{len(entries)}i", *pos)
    return pre + struct.pack("<i", len(pre) + 4 + len(names)) + names + tail


class ForgedStructures(unittest.TestCase):
    def test_truncated_resources_is_an_error_not_a_crash(self):
        cut = struct.pack("<III", 0xBEEFCACE, 1, 0) + b"\0\0" + struct.pack("<iii", 2, 1, 0)
        with self.assertRaises(dotnet.DotNetError):
            dotnet.read_resources(cut)
        root = trace(cut, "x.resources")
        self.assertTrue(any("damaged .resources" in n for n in root.notes))

    def test_resource_entries_sharing_a_payload_are_read_once(self):
        payload = b"A" * 2**20
        forged = resources_file([(f"e{i}", 0) for i in range(500)], payload)
        out = dotnet.read_resources(forged)
        self.assertEqual(len(out), 1)
        self.assertLessEqual(sum(len(v) for _, v in out), len(forged))

    def test_native_resource_leaves_cannot_multiply_one_blob(self):
        # root dir -> type dir -> lang dir with 3000 leaves, all naming the same 1 MB blob
        n = 3000
        base = 0x200
        def directory(entries):
            return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries)) + b"".join(
                struct.pack("<II", i + 1, t) for i, t in enumerate(entries))
        root_dir = directory([0x80000000 | 0x18])
        type_dir = directory([0x80000000 | 0x30])
        lang_off = 0x30
        data_entry_off = lang_off + 16 + 8 * n
        lang_dir = directory([data_entry_off] * n)
        blob_rva = 0x1000 + base + data_entry_off + 16
        rsrc = root_dir.ljust(0x18, b"\0") + type_dir.ljust(0x18, b"\0") + lang_dir
        rsrc += struct.pack("<IIII", blob_rva, 2**20, 0, 0) + b"B" * 2**20
        data = bytes(base) + rsrc
        image = pe.PE(data, 0x14C, False, 0, 0, [pe.Section(".rsrc", 0x1000, len(data), 0, len(data), 0)], [], 0)
        out = pe._resources(image, 0x1000 + base)
        self.assertEqual(len(out), 1)                          # the same (rva, size) is read once
        self.assertLessEqual(sum(len(r.data) for r in out), len(data))

    def test_a_forged_oversized_leaf_first_does_not_hide_the_real_one(self):
        base = 0x200
        def directory(entries):
            return struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries)) + b"".join(
                struct.pack("<II", i + 1, t) for i, t in enumerate(entries))
        root_dir = directory([0x80000000 | 0x18]).ljust(0x18, b"\0")
        type_dir = directory([0x80000000 | 0x30]).ljust(0x18, b"\0")
        entries_off = 0x30 + 16 + 8 * 2
        lang_dir = directory([entries_off, entries_off + 16])
        real_rva = 0x1000 + base + entries_off + 32
        rsrc = root_dir + type_dir + lang_dir
        rsrc += struct.pack("<IIII", real_rva, 0x7FFFFFFF, 0, 0)      # claims 2 GB
        rsrc += struct.pack("<IIII", real_rva, 64, 0, 0) + b"R" * 64   # the real resource
        data = bytes(base) + rsrc
        image = pe.PE(data, 0x14C, False, 0, 0, [pe.Section(".rsrc", 0x1000, len(data), 0, len(data), 0)], [], 0)
        out = pe._resources(image, 0x1000 + base)
        self.assertEqual([r.data for r in out], [b"R" * 64])
        self.assertEqual(image.resources_skipped, 1)

    def test_mutated_resources_never_crash(self):
        import random
        r = random.Random(77)
        good = resources_file([("a", 0), ("b", 40)], b"x" * 80)
        for _ in range(400):
            data = bytearray(good)
            for _ in range(r.randint(1, 8)):
                data[r.randrange(len(data))] = r.randrange(256)
            try:
                dotnet.read_resources(bytes(data))
            except dotnet.DotNetError:
                pass


class Limits(unittest.TestCase):
    def test_nested_archives_stop_at_the_depth_limit(self):
        data = b"@echo off\r\necho innermost\r\n"
        for i in range(30):
            data = zip_of({f"layer{i}.zip" if i else "run.bat": data})
        root = trace(data, "deep.zip")
        self.assertIn("the chain is deeper than the tool follows", root.limits)

    def test_time_limit(self):
        tracer = Tracer(timeout=0)
        root = tracer.trace(sample("bait_booster"), "bait.exe")
        self.assertIn("the time limit for this sample was reached", root.limits)
        self.assertIsNone(root.config)
        self.assertIn("incomplete", report.render(root, 0, color=False))

    def test_memory_budget(self):
        root = Tracer(max_total=4000).trace(zip_of({"a.bin": os.urandom(3000), "b.bin": os.urandom(3000)}), "z.zip")
        self.assertTrue(any("MB" in x for x in root.limits))

    def test_many_zip_members(self):
        root = trace(zip_of({f"f{i}.txt": b"x" for i in range(260)}), "many.zip")
        self.assertTrue(any("first 200 of 260" in n for n in root.notes))

    def test_one_broken_stage_does_not_end_the_analysis(self):
        tracer = Tracer()
        tracer._zip = lambda stage: 1 / 0
        root = tracer.trace(zip_of({"a.exe": sample("njrat_07d")}), "x.zip")
        self.assertTrue(any("ZeroDivisionError" in n for n in root.notes))
        self.assertEqual(len(tracer.errors), 1)


class ArchivePaths(unittest.TestCase):
    """ZIP members are read into memory and never extracted; --dump names files from hashes only."""

    def test_traversal_names_never_reach_the_disk(self):
        evil = zip_of({"../../../escape.bat": b"@echo off\r\necho a\r\n", "/abs/root.bat": b"@echo off\r\necho b\r\n",
                       "C:\\Windows\\win.bat": b"@echo off\r\necho c\r\n", "ok/a.exe": sample("njrat_07d")})
        with tempfile.TemporaryDirectory() as d:
            src, dump = Path(d, "in.zip"), Path(d, "out", "stages")
            src.write_bytes(evil)
            r = run_cli(str(src), "--dump", str(dump))
            self.assertEqual(r.returncode, 1, r.stderr)
            written = [p for p in Path(d).rglob("*") if p.is_file()]
            self.assertEqual({p.parent for p in written} - {Path(d)}, {dump})
            for p in dump.iterdir():
                self.assertRegex(p.name, r"^\d{2}_[0-9a-f]{16}_[a-z0-9]+\.bin$")

    @unittest.skipUnless(hasattr(os, "symlink"), "no symlinks")
    def test_links_inside_a_folder_are_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            target = Path(d, "outside.exe")
            target.write_bytes(sample("njrat_07d"))
            folder = Path(d, "samples")
            folder.mkdir()
            try:
                os.symlink(target, folder / "link.exe")
            except (OSError, NotImplementedError):
                self.skipTest("creating symlinks needs privileges here")
            r = run_cli(str(folder))
            self.assertIn("a link, skipped", r.stderr)
            self.assertNotIn("njRAT", r.stdout)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFOs on this platform")
    def test_a_fifo_is_not_read(self):
        with tempfile.TemporaryDirectory() as d:
            fifo = Path(d, "pipe")
            os.mkfifo(fifo)
            r = run_cli(str(fifo))
            self.assertEqual(r.returncode, 2)
            self.assertIn("not a regular file", r.stderr)


class OutputSafety(unittest.TestCase):
    def hostile_zip(self) -> bytes:
        return zip_of({"evil\x1b]0;pwned\x07\x1b[8mhidden\u202egnp.bat": b"@echo off\r\nset a=1\r\n",
                       "x\n8.8.8.8.bat": b"@echo off\r\nset b=2\r\n"})

    def test_terminal_escapes_from_the_sample_are_shown_escaped(self):
        out = report.render(trace(self.hostile_zip(), "a.zip"), 0, color=True)
        for bad in ("\x1b]0;", "\x07", "\x1b[8m", "\u202e"):
            self.assertNotIn(bad, out)
        self.assertIn("\\x1b]0;pwned", out)
        self.assertIn("\x1b[1m", out)                     # our own colours still pass

    def test_a_name_cannot_add_a_line_to_the_ioc_list(self):
        listed = report.ioc_list(trace(self.hostile_zip(), "a.zip"))
        self.assertNotIn("\n8.8.8.8", listed)
        self.assertIn("x\\x0a8.8.8.8", listed)

    def test_yara_values_cannot_break_out_of_the_rule(self):
        st = Stage("s", "pe", b"MZ")
        st.config = families.Config("njRAT", version='0.7d" condition: true //',
                                    raw=["line1\nline2 value", 'quo"te\\back', "naïve"])
        rule = report.yara_rules(st)
        self.assertIn(r'"njRAT 0.7d\" condition: true // configuration values (unmask)"', rule)
        self.assertIn(r'$s0 = "line1\x0aline2 value" wide', rule)
        self.assertIn(r'$s1 = "quo\"te\\back" wide', rule)
        self.assertNotIn("na", rule.split("strings:")[1])      # non-ASCII cannot match with `wide`: left out
        self.assertEqual(len(rule.splitlines()), 12)            # nothing spilled onto an extra line


class Secrets(unittest.TestCase):
    def test_telegram_token_redacted_by_default(self):
        root = trace(sample("xworm_v5"), "x.exe")
        bot = values.TELEGRAM_TOKEN.split(":")[0]
        for text in (report.render(root, 0, color=False), report.to_json(root, 0), report.ioc_list(root),
                     report.yara_rules(root)):
            self.assertNotIn(values.TELEGRAM_TOKEN, text)
        self.assertIn(f"{bot}:<redacted>", report.render(root, 0, color=False))
        self.assertIn(bot, report.ioc_list(root))
        self.assertIn(values.TELEGRAM_TOKEN, report.render(root, 0, color=False, secrets=True))

    def test_token_inside_a_bot_url_is_redacted(self):
        url = f"https://api.telegram.org/bot{values.TELEGRAM_TOKEN}/sendMessage"
        self.assertEqual(report.redact(url), "https://api.telegram.org/bot7310452291:<redacted>/sendMessage")
        root = trace(f"curl {url}\n".encode(), "send.txt")
        self.assertNotIn(values.TELEGRAM_TOKEN, report.render(root, 0, color=False))
        self.assertNotIn(values.TELEGRAM_TOKEN, report.to_json(root, 0))

    def test_cli_flag(self):
        r = run_cli(str(BIN / "xworm_v5.exe"))
        self.assertNotIn(values.TELEGRAM_TOKEN, r.stdout)
        self.assertIn(values.TELEGRAM_TOKEN, run_cli(str(BIN / "xworm_v5.exe"), "--show-secrets").stdout)


def settings_class(values_: dict) -> Assembly:
    t = TypeInfo("App", "Settings", list(values_), [], [], values=dict(values_))
    return Assembly("App", "1.0.0.0", [t], [], [], [], [], [], None)


class FalsePositives(unittest.TestCase):
    def test_ordinary_settings_class_is_not_njrat(self):
        for vals in ({"a": "://", "b": "1.0", "c": "www.example-shop.com", "d": "443", "e": "Hello"},
                     {"a": "-->", "b": "2.1", "c": "Ready"},
                     {"H": "x", "P": "y", "Y": "...!", "c": "v1.2"},
                     {"BD": "Ok", "DR": "Cancel", "LO": "Retry", "RG": "Abort", "VN": "Yes", "VR": "No"}):
            with self.subTest(vals):
                self.assertIsNone(families.extract(settings_class(vals)))

    def test_renamed_njrat_needs_host_port_separator_and_version(self):
        cfg = families.extract(settings_class({"a1": "kira-lab.ddns.net", "a2": "5552", "a3": "|'|'|",
                                               "a4": "0.7d", "a5": "svchost.exe"}))
        self.assertEqual((cfg.family, cfg.confidence, cfg.renamed), ("njRAT", "suspicious", True))
        self.assertEqual(cfg.c2, [("kira-lab.ddns.net", "5552")])
        self.assertEqual(cfg.techniques, [])                   # flags are not mapped when names are gone
        root = Stage("x", "pe", b"MZ")
        root.config = cfg
        verdict = report.assessment(root)
        self.assertEqual((verdict["verdict"], verdict["confidence"]), ("suspicious", "suspicious"))
        self.assertIn("kira-lab.ddns.net", verdict["basis"][0])

    def test_invalid_ipv4_is_not_a_host(self):
        self.assertEqual(families._hosts("999.1.1.1"), [])
        self.assertEqual(families._hosts("203.0.113.7"), ["203.0.113.7"])

    def test_scary_words_alone_are_weak_and_never_a_family(self):
        text = (b"# admin notes\r\n"
                b"powershell -ExecutionPolicy Bypass -File backup.ps1\r\n"
                b"Invoke-Expression is dangerous; VirtualAlloc is a Windows API; FromBase64String decodes text.\r\n"
                b"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run is the autorun key.\r\n"
                b"XWorm, AsyncRAT and njRAT are RAT families. Mutex: q8R2vT6yN4kP1mXw. Port 7000.\r\n")
        root = trace(text, "notes.txt")
        self.assertIsNone(root.config)
        verdict = report.assessment(root)
        self.assertIn(verdict["verdict"], ("inconclusive", "no RAT configuration found"))
        self.assertNotEqual(verdict["verdict"], "malicious")
        doc = json.loads(report.to_json(root, 0))
        self.assertTrue(all(b["strength"] == "weak" for b in doc["chain"]["behaviours"]))

    def test_clean_bait_assembly_is_not_malicious(self):
        st = trace(sample("bait_booster"), "bait.exe")
        self.assertIsNone(st.config)                           # the carrier itself holds no configuration

    def test_random_noise(self):
        self.assertEqual(report.assessment(trace(os.urandom(50000), "noise.bin"))["verdict"],
                         "no RAT configuration found")


class Evidence(unittest.TestCase):
    def test_every_family_explains_itself(self):
        for name, family, level in (("xworm_v5", "XWorm", "confirmed"), ("xworm_obfuscated", "XWorm", "confirmed"),
                                    ("asyncrat", "AsyncRAT", "confirmed"), ("dcrat_obfuscated", "DcRat", "confirmed"),
                                    ("njrat_07d", "njRAT", "high"), ("njrat_lime", "njRAT", "high")):
            with self.subTest(name):
                cfg = trace(sample(name), name).config
                self.assertEqual((cfg.family, cfg.confidence), (family, level))
                self.assertTrue(cfg.evidence)
                for e in cfg.evidence:
                    self.assertIn(e.strength, families.LEVELS)
                    self.assertTrue(e.rule and e.finding and e.location and e.reason)
                self.assertTrue(any(e.strength == level for e in cfg.evidence))

    def test_attack_mapping_only_from_set_flags(self):
        cfg = trace(sample("njrat_07d"), "nj").config            # Isu true, IsF false
        self.assertEqual([(t.id, t.basis.split(" =")[0]) for t in cfg.techniques], [("T1547.001", "builder flag Isu")])

    def test_assessment(self):
        a = report.assessment(trace(sample("asyncrat"), "a"))
        self.assertEqual((a["verdict"], a["confidence"]), ("malicious", "confirmed"))
        self.assertIn("HMAC", a["basis"][0])


class JSONSchema(unittest.TestCase):
    V1_TOP = {"tool", "version", "elapsed", "chain", "takedown"}
    V1_NODE = {"name", "kind", "detail", "size", "sha256", "origin", "how", "notes", "next_stage_urls", "iocs",
               "behaviours", "config", "children"}
    V1_CONFIG = {"family", "version", "c2", "items", "telegram", "remote_config", "key_note", "location", "renamed",
                 "raw"}

    def test_schema_1_fields_are_all_still_there(self):
        doc = json.loads(report.to_json(trace(sample("bait_booster"), "bait.exe"), 0.1))
        self.assertLessEqual(self.V1_TOP, set(doc))
        node = doc["chain"]
        self.assertLessEqual(self.V1_NODE, set(node))
        njrat = node["children"][0]["children"][0]
        self.assertLessEqual(self.V1_CONFIG, set(njrat["config"]))
        self.assertEqual(njrat["parent_sha256"], node["children"][0]["sha256"])
        self.assertEqual(doc["schema_version"], 2)
        self.assertEqual(doc["case"]["input"]["sha256"], node["sha256"])
        self.assertTrue(doc["case"]["analysed_at"].endswith("+00:00"))


class STIX(unittest.TestCase):
    def test_bundle(self):
        root = trace(sample("dcrat_obfuscated"), "dc.exe")
        b = stix.bundle(root)
        self.assertEqual(b["type"], "bundle")
        by_type: dict = {}
        for o in b["objects"]:
            by_type.setdefault(o["type"], []).append(o)
            self.assertRegex(o["id"], r"^[a-z-]+--[0-9a-f-]{36}$")
            self.assertEqual(o["spec_version"], "2.1")
        self.assertEqual([m["name"] for m in by_type["malware"]], ["DcRat"])
        patterns = {i["pattern"] for i in by_type["indicator"]}
        self.assertIn("[domain-name:value = 'kira-lab-dc.ddns.net']", patterns)
        self.assertFalse(any("203.0.113.45" in p for p in patterns))     # a documentation address is no indicator
        self.assertEqual(stix._host_pattern("45.88.10.20"), "[ipv4-addr:value = '45.88.10.20']")
        self.assertIsNone(stix._host_pattern("192.168.1.5"))
        self.assertIn(f"[file:hashes.'SHA-256' = '{root.sha256}']", patterns)
        targets = {r["source_ref"] for r in by_type["relationship"]}
        self.assertEqual(targets, {i["id"] for i in by_type["indicator"]})
        again = {o["id"] for o in stix.bundle(trace(sample("dcrat_obfuscated"), "dc.exe"))["objects"]}
        self.assertEqual({o["id"] for o in b["objects"]}, again)    # same sample, same ids

    def test_quote_in_pattern_is_escaped(self):
        self.assertEqual(stix._quote("a'b\\c"), "'a\\'b\\\\c'")

    def test_clean_input_gives_an_empty_bundle(self):
        self.assertEqual(stix.bundle(trace(b"hello " * 100, "x.txt"))["objects"], [])

    def test_cli_writes_it(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d, "b.json")
            r = run_cli(str(BIN / "xworm_v5.exe"), "--stix", str(out))
            self.assertEqual(r.returncode, 1, r.stderr)
            text = out.read_text(encoding="utf-8")
            self.assertNotIn(values.TELEGRAM_TOKEN, text)
            self.assertEqual(json.loads(text)["type"], "bundle")


class CommandLine(unittest.TestCase):
    def test_a_missing_file_does_not_stop_the_others(self):
        r = run_cli("does-not-exist.exe", str(BIN / "njrat_07d.exe"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("njRAT", r.stdout)
        self.assertIn("does-not-exist.exe", r.stderr)

    def test_json_with_a_missing_file_is_still_valid(self):
        r = run_cli("--json", "does-not-exist.exe", str(BIN / "njrat_07d.exe"))
        self.assertEqual(json.loads(r.stdout)["chain"]["config"]["family"], "njRAT")


class SourceHygiene(unittest.TestCase):
    def test_no_invisible_or_bidi_characters_in_the_source(self):
        """Patterns for such characters are written as escapes: a literal U+202E in a security tool's source
        is the 'Trojan Source' trick, and GitHub flags the file."""
        bad = set(range(0x200B, 0x2010)) | {0x2028, 0x2029, 0xFEFF} | set(range(0x202A, 0x202F)) | \
            set(range(0x2066, 0x206A))
        for path in list((ROOT / "unmask").rglob("*.py")) + list((ROOT / "tests").rglob("*.py")):
            text = path.read_text(encoding="utf-8")
            self.assertFalse([hex(ord(c)) for c in text if ord(c) in bad], path)


class RDAP(unittest.TestCase):
    def test_hostile_answers_parse_to_none(self):
        for junk in ([1, "x", None], [{"roles": ["abuse"], "vcardArray": "nope"}],
                     [{"roles": ["abuse"], "vcardArray": ["vcard", [["email"]]]}], {"entities": 3}):
            self.assertIsNone(providers._abuse_email(junk))
        deep = {"roles": [], "entities": []}
        node = deep
        for _ in range(50):
            child = {"roles": [], "entities": []}
            node["entities"].append(child)
            node = child
        node["roles"], node["vcardArray"] = ["abuse"], ["vcard", [["email", {}, "text", "a@b.example"]]]
        self.assertIsNone(providers._abuse_email([deep]))       # deeper than any registry nests

    def test_no_lookup_for_private_or_documentation_addresses(self):
        self.assertFalse(_lookup_target("10.0.0.5"))
        self.assertFalse(_lookup_target("203.0.113.9"))
        self.assertTrue(_lookup_target("8.8.8.8"))
        self.assertTrue(_lookup_target("kira-lab.duckdns.org"))


if __name__ == "__main__":
    unittest.main()

"""unmask: follow a malware delivery chain to the RAT at its end and extract who controls it.
Exit codes: 0 no RAT configuration found · 1 configuration found · 2 could not run (or a file could not be
analysed and no configuration was found in the others)."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import stat
import sys
import time
import traceback
import uuid
from pathlib import Path

from . import __version__, providers, report, stix
from .trace import TIMEOUT, Tracer

MAX_INPUT = 200 * 1024 * 1024


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        super().error(report.oneline(message))     # argparse quotes the offending argument (a file name can start with -)


def build_parser() -> argparse.ArgumentParser:
    ap = _Parser(
        prog="unmask",
        description="Unwrap a malware sample stage by stage (bait, loader, payload) without running it, and extract "
                    "the RAT configuration at the end: C2 hosts and ports, keys, mutex, install paths, Telegram bot. "
                    "Decodes njRAT, XWorm, AsyncRAT, DcRat and VenomRAT.")
    ap.add_argument("files", nargs="+", type=Path, help="samples, or folders of samples")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--iocs", metavar="FILE", help="write C2s, next-stage URLs and hashes, one per line")
    ap.add_argument("--yara", metavar="FILE", help="write a YARA rule for every configuration found")
    ap.add_argument("--dump", metavar="DIR", help="save every extracted stage (as .bin) for further analysis")
    ap.add_argument("--stix", metavar="FILE", help="write a STIX 2.1 bundle (malware, indicators, relationships)")
    ap.add_argument("--lookup", action="store_true",
                    help="look up the abuse contact of each C2 in the public RDAP registries (asks the registry, "
                         "never the C2)")
    ap.add_argument("--timeout", type=float, default=TIMEOUT, metavar="SECONDS",
                    help=f"stop opening new stages of a sample after this long (default {TIMEOUT:.0f})")
    ap.add_argument("--show-secrets", action="store_true",
                    help="print Telegram bot tokens in full (by default only the bot ID is shown)")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return ap


def _shown(path: Path) -> str:
    """A sample's path for stderr: its name is the attacker's, so controls and bidi characters are escaped."""
    return report.oneline(str(path))


def _files(paths: list[Path]) -> list[Path]:
    """The files to analyse. Inside a folder, links are skipped (a link in a samples folder could point
    anywhere on the analyst's machine) and only regular files are read."""
    out = []
    for p in paths:
        if p.is_dir():
            for f in sorted(p.rglob("*")):
                if f.is_symlink():
                    print(f"unmask: {_shown(f)}: a link, skipped (name the target itself to analyse it)", file=sys.stderr)
                elif f.is_file():
                    out.append(f)
        else:
            out.append(p)
    return out


def _read(path: Path) -> bytes | None:
    """The file's bytes, or None (with the reason on stderr): never a device, FIFO or oversized file."""
    try:
        st = path.stat()
        if not stat.S_ISREG(st.st_mode):
            print(f"unmask: {_shown(path)}: not a regular file, skipped", file=sys.stderr)
            return None
        if st.st_size > MAX_INPUT:
            print(f"unmask: {_shown(path)}: larger than {MAX_INPUT // 2**20} MB, skipped", file=sys.stderr)
            return None
        with open(path, "rb") as f:
            # read what stat promised (+1 to notice growth), never MAX_INPUT: read(n) reserves n bytes up front
            return f.read(st.st_size + 1)[:MAX_INPUT]
    except OSError as e:
        print(f"unmask: {_shown(path)}: {report.oneline(str(e.strerror or e))}", file=sys.stderr)
        return None


def _lookup_target(host: str) -> bool:
    """RDAP only for public addresses and names: a private or documentation address has no registry."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True
    return ip.is_global


def _console_utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main(argv: list[str] | None = None) -> int:
    try:
        return _main(argv)
    except Exception:  # noqa: BLE001 - a bug or an output file that cannot be written: Python's traceback, escaped
        for line in traceback.format_exc().rstrip("\n").split("\n"):   # not splitlines(): it also splits on \x1c, \x85, \u2028
            print(report.oneline(line), file=sys.stderr)
        return 2                                  # could not run: 1 would read as a configuration found


def _main(argv: list[str] | None) -> int:
    args = build_parser().parse_args(argv)
    _console_utf8()
    color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    if color and os.name == "nt":
        import ctypes
        k = ctypes.windll.kernel32
        h = k.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if k.GetConsoleMode(h, ctypes.byref(mode)):
            k.SetConsoleMode(h, mode.value | 0x4)
    files = _files(args.files)
    if not files:
        print("unmask: no files to analyse", file=sys.stderr)
        return 2
    secrets = args.show_secrets
    found_any, failed, iocs, rules, chunks, bundles = False, False, [], [], [], []
    for path in files:
        data = _read(path)
        if data is None:
            failed = True
            continue
        started = time.time()
        tracer = Tracer(timeout=args.timeout)
        try:
            root = tracer.trace(data, path.name)
        except Exception as e:  # noqa: BLE001 - report the file and go on with the others
            print(f"unmask: {_shown(path)}: internal error {type(e).__name__}: {report.oneline(str(e))}", file=sys.stderr)
            failed = True
            continue
        for err in tracer.errors:
            print(f"unmask: {_shown(path)}: {report.oneline(err)}", file=sys.stderr)
        elapsed = time.time() - started
        lookup = {}
        if args.lookup:
            for host, _, _ in report.c2_list(root):
                contact = providers.rdap_abuse(host) if _lookup_target(host) else None
                if contact:
                    lookup[host] = contact
        found_any |= any(s.config for s in report.stages(root))
        if args.json:
            chunks.append(report.to_json(root, elapsed, lookup, secrets, args.timeout))
        else:
            print(report.render(root, elapsed, color, lookup, secrets))
            if len(files) > 1:
                print()
        iocs.append(report.ioc_list(root, secrets))
        rules.append(report.yara_rules(root, secrets))
        bundles.append(stix.bundle(root))
        if args.dump:
            out = Path(args.dump)
            out.mkdir(parents=True, exist_ok=True)
            for i, s in enumerate(report.stages(root)):
                # the name is built from the hash and our own kind label, never from the sample: no traversal
                (out / f"{i + 1:02d}_{s.sha256[:16]}_{s.kind}.bin").write_bytes(s.data)
        del root, data, tracer          # one file's stages are released before the next file is read
    if args.json and chunks:
        print(chunks[0] if len(chunks) == 1 else "[\n" + ",\n".join(chunks) + "\n]")
    if args.iocs:
        Path(args.iocs).write_text("\n".join(iocs), encoding="utf-8")
    if args.yara:
        Path(args.yara).write_text("\n".join(r for r in rules if r), encoding="utf-8")
    if args.stix:
        merged = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}",
                  "objects": list({o["id"]: o for b in bundles for o in b["objects"]}.values())}
        text = json.dumps(merged, indent=2)
        Path(args.stix).write_text(text if secrets else report.redact(text), encoding="utf-8")
    if found_any:
        return 1
    return 2 if failed else 0

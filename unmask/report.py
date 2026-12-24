"""Turning a traced chain into what an analyst acts on: the chain, the configuration, what to report
and to whom, and files to block with (IOC list, YARA rule)."""

from __future__ import annotations

import datetime
import json
import re
import secrets
import unicodedata
import uuid
from dataclasses import asdict

from . import __version__, families, layers, providers, trace
from .families import Config
from .trace import Stage

CIRCLED = "①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳"
SCHEMA_VERSION = 2

# sample-controlled text
# Names, notes and values come from the sample. Control characters and bidi overrides in them could move
# the cursor, rewrite the terminal title, hide a line (ESC[8m) or reverse a file name (U+202E), and a
# newline could add a fake line to an IOC list. They are shown escaped; only this module's colours pass:
# Painter writes a marker holding a random per-process token, which text from a sample cannot contain, and only
# that marker becomes an escape sequence. An ESC[1;31m in the sample is shown escaped like any other.
# Escaped by Unicode category, not a list: controls (C0, C1), format characters (bidi, zero-width, tag
# characters), line and paragraph separators, lone surrogates. Printable ASCII is never looked up.
_CANDIDATE = re.compile("[^\x20-\x7e]")
_UNSAFE = frozenset(("Cc", "Cf", "Zl", "Zp", "Cs", "Cn"))   # Cn: unassigned in this Python's Unicode
_MARK = secrets.token_hex(8)
_OUR_SGR = re.compile(f"\x00{_MARK}([0-9;]+)\x00")
TELEGRAM_TOKEN = re.compile(r"(?<![0-9])(\d{6,12}):[A-Za-z0-9_-]{30,50}(?![A-Za-z0-9_-])")  # also inside .../bot<token>/


def _escape(m: re.Match) -> str:
    c = m.group(0)
    if unicodedata.category(c) not in _UNSAFE:
        return c
    n = ord(c)
    return f"\\x{n:02x}" if n < 0x100 else f"\\u{n:04x}" if n < 0x10000 else f"\\U{n:08x}"


def oneline(text: str) -> str:
    """Sample text made safe for one line of a terminal or a list: every control character escaped."""
    return _CANDIDATE.sub(_escape, text)


def terminal_safe(line: str) -> str:
    parts = _OUR_SGR.split(line)
    return "".join(f"\x1b[{p}m" if i % 2 else oneline(p) for i, p in enumerate(parts))


def redact(text: str) -> str:
    """A Telegram bot token is a credential for someone else's account: keep the bot ID (what Telegram's
    abuse desk needs), drop the secret half."""
    return TELEGRAM_TOKEN.sub(r"\1:<redacted>", text)


def number(i: int) -> str:
    return CIRCLED[i] if i < len(CIRCLED) else f"({i + 1})"


def defang(value: str) -> str:
    """Unclickable but readable: hxxps://host[.]example/path, host[.]example."""
    m = re.match(r"(?i)(\w+)(://)([^/?#]*)(.*)", value, re.S)
    if m:
        return re.sub(r"(?i)^http", "hxxp", m.group(1)) + m.group(2) + m.group(3).replace(".", "[.]") + m.group(4)
    return value.replace(".", "[.]")


def stages(root: Stage) -> list[Stage]:
    return [s for s in root.walk() if not s.duplicate_of]


def c2_list(root: Stage) -> list[tuple[str, str, Stage]]:
    out, seen = [], set()
    for s in stages(root):
        if s.config:
            for host, port in s.config.c2:
                if (host, port) not in seen:
                    seen.add((host, port))
                    out.append((host, port, s))
    return out


def remote_urls(root: Stage) -> list[tuple[str, Stage]]:
    out, seen = [], set()
    for s in stages(root):
        for u in s.urls + (s.config.remote_config if s.config else []):
            if u not in seen:
                seen.add(u)
                out.append((u, s))
    return out


def _host(url: str) -> str:
    m = re.match(r"(?i)\w+://([^/:?#]+)", url)
    return m.group(1) if m else url


class Painter:
    def __init__(self, color: bool):
        self.on = color

    def __call__(self, s: str, code: str) -> str:
        return f"\x00{_MARK}{code}\x00{s}\x00{_MARK}0\x00" if self.on else s


def assessment(root: Stage) -> dict:
    """The overall answer, kept apart from the facts it rests on. A family is called malicious only on a
    confirmed or high-confidence configuration; keyword and API references alone never decide it."""
    order = list(families.LEVELS)
    configs = [s.config for s in stages(root) if s.config]
    limits = ["static analysis only: nothing was run, so behaviour that exists only at run time is not seen",
              "only njRAT, XWorm and the AsyncRAT family are recognised: other families, new builder versions and "
              "packed payloads give no configuration, which does not make a file safe"] + [f"analysis limit hit: {x}" for x in root.limits]
    if configs:
        best = min(configs, key=lambda c: order.index(c.confidence) if c.confidence in order else 2)
        level = best.confidence or "suspicious"
        verdict = "malicious" if level in ("confirmed", "high") else "suspicious"
        def strongest(c) -> str:
            found = [e.finding for e in c.evidence if e.strength in ("confirmed", "high")]
            return "; ".join(found or [e.finding for e in c.evidence if e.strength == "suspicious"])
        basis = [f"{c.family} configuration ({c.confidence or 'suspicious'}): {strongest(c)}" for c in configs]
        return {"verdict": verdict, "confidence": level, "basis": basis, "limitations": limits}
    weak = sorted({d for s in stages(root) for _, d, _ in s.behaviours})
    if weak:
        return {"verdict": "inconclusive", "confidence": "weak",
                "basis": ["only keyword or API references, which legitimate software also has: " + ", ".join(weak)],
                "limitations": limits}
    return {"verdict": "no RAT configuration found", "confidence": "informational", "basis": [],
            "limitations": limits}


def render(root: Stage, elapsed: float, color: bool, lookup: dict[str, str] | None = None,
           secrets: bool = False) -> str:
    text = "\n".join(terminal_safe(line) for line in _render(root, elapsed, color, lookup))
    return text if secrets else redact(text)


def _render(root: Stage, elapsed: float, color: bool, lookup: dict[str, str] | None) -> list[str]:
    p = Painter(color)
    lookup = lookup or {}
    all_stages = stages(root)
    index = {id(s): i for i, s in enumerate(all_stages)}
    out = [p(f" unmask v{__version__}", "1;36") + p(f"  ·  {root.name}  ·  {len(all_stages)} stage(s)  ·  "
                                                     f"{elapsed:.1f}s", "2"), ""]

    out.append(p(" CHAIN", "1"))

    def tree(s: Stage, depth: int):
        pad = "   " * depth
        branch = "└─" if depth else ""
        if s.duplicate_of:
            out.append(f" {pad}{branch}{p('↺', '2')} {s.name}  {p(f'same file as {s.duplicate_of}', '2')}")
            return
        mark = ""
        if s.config:
            mark = p(f"  {s.config.family}" + (f" {s.config.version}" if s.config.version else ""), "1;31")
        out.append(f" {pad}{branch}{p(number(index[id(s)]), '1;35')} {p(s.name, '1')}  "
                   f"{p(s.detail or s.kind, '36')}  {p(f'{len(s.data):,} B', '2')}  {p(s.sha256[:16], '2')}{mark}")
        sub = pad + ("   " if depth else "")
        if depth:
            steps = "  →  ".join(s.how)
            if s.origin != s.name or steps:
                out.append(f" {sub}  {p('from', '2')} {s.origin}" + (p(f"  ·  {steps}", "33") if steps else ""))
        for note in s.notes:
            out.append(f" {sub}  {p('note', '2')} {note}")
        for c in s.children:
            tree(c, depth + 1)

    tree(root, 0)

    for s in all_stages:
        if s.config:
            out += [""] + config_block(s.config, number(index[id(s)]), p, lookup)

    c2 = c2_list(root)
    urls = remote_urls(root)
    telegram = [(s.config.telegram, s) for s in all_stages if s.config and s.config.telegram]
    if c2 or urls or telegram:
        out += ["", p(" TAKE IT DOWN", "1") + p("  ·  report these and the attacker loses every victim at once", "2")]
        for host, port, _ in c2:
            owner = providers.classify(host)
            where = owner.report if owner else "the domain's registrar (--lookup finds its abuse contact)"
            who = f"{owner.provider} · {owner.category}" if owner else "domain"
            if host in lookup:
                where = f"{lookup[host]}  ({where})"
            out.append(f"   {p(defang(host), '1;31')}:{port}  {p(who, '36')}  →  {where}")
        for url, _ in urls:
            owner = providers.classify(_host(url))
            who = f"{owner.provider} · {owner.category}" if owner else "web server"
            where = owner.report if owner else "the site's host"
            out.append(f"   {p(defang(url), '33')}  {p(who, '36')}  →  {where}")
            out.append(p("      a next stage on a server: not downloaded (fetching it can warn the attacker); "
                         "report it so it is removed", "2"))
        for (token, chat), _ in telegram:
            bot = token.split(":")[0]
            out.append(f"   {p('Telegram bot ' + bot, '1;31')}  →  abuse@telegram.org "
                       + p("(send the bot ID; do not use the token yourself)", "2"))
        out.append(p("   also share the C2 and hashes with abuse.ch ThreatFox / URLhaus so every defender blocks them", "2"))

    behaviour = [(b, s) for s in all_stages for b in s.behaviours]
    techniques = [(t, s) for s in all_stages if s.config for t in s.config.techniques]
    if behaviour or techniques:
        out += ["", p(" BEHAVIOUR", "1")]
        for t, s in techniques:
            out.append(f"   {p(t.id.ljust(20), '35')} {t.name}  {p(number(index[id(s)]), '2')}  "
                       + p("from the configuration", "2"))
            out.append(p(f"      {t.basis}", "2"))
        if behaviour:
            out.append(p("   keyword and API references below are weak indicators: legitimate software has them too",
                         "2"))
        seen = set()
        for (tech, desc, evidence), s in behaviour:
            if (tech, desc) in seen:
                continue
            seen.add((tech, desc))
            out.append(f"   {p(tech.ljust(20), '35')} {desc}  {p(number(index[id(s)]), '2')}  " + p("weak", "2"))
            out.append(p(f"      {evidence[:120]}", "2"))

    iocs = other_iocs(root)
    if iocs:
        out += ["", p(" OTHER INDICATORS", "1")]
        for kind, values in iocs.items():
            for v in values[:15]:
                out.append(f"   {p((kind[:-1] if kind.endswith('s') else kind).ljust(10), '2')} {defang(v)}")

    for limit in root.limits:
        out.append(p(f" limit  {limit}: the analysis above is incomplete", "1;33"))
    out.append("")
    configs = [s for s in all_stages if s.config]
    verdict = assessment(root)
    if configs:
        fams = ", ".join(sorted({s.config.family for s in configs}))
        out.append(p(f" {fams} found  ·  {len(c2)} C2 endpoint(s)", "1;31")
                   + p(f"  ·  {verdict['verdict']}, {verdict['confidence']}", "2"))
    elif any(s.kind == "pe" for s in all_stages):
        out.append(p(" no RAT configuration recognised", "1;33") + p("  ·  the chain above is what could be opened "
                                                                       "statically", "2"))
    else:
        out.append(p(" no executable reached", "1;33") + p("  ·  see the notes and next-stage URLs above", "2"))
    return out


def config_block(cfg: Config, num: str, p: Painter, lookup: dict[str, str]) -> list[str]:
    title = f" {cfg.family}" + (f" {cfg.version}" if cfg.version else "") + " configuration"
    out = [p(title, "1;31") + p(f"  ·  stage {num}, class {cfg.location}" +
                                ("  ·  field names were obfuscated, values matched by shape" if cfg.renamed else ""), "2")]
    if cfg.confidence:
        out.append(p(f"   confidence: {cfg.confidence}", "1") + p(f"  ({families.LEVELS[cfg.confidence]})", "2"))
    for e in cfg.evidence:
        out.append(p(f"   evidence  [{e.strength}] {e.rule}: {e.finding}", "2"))
    if cfg.key_note:
        out.append(p(f"   decrypted with {cfg.key_note}", "2"))
    for host, port in cfg.c2:
        owner = providers.classify(host)
        tag = f"{owner.provider} · {owner.category}" if owner else ""
        out.append(f"   {'C2':<32} {p(host + ':' + port, '1;31')}  {p(tag, '36')}")
    for item in cfg.items:
        if item.label in ("C2 host", "C2 hosts", "C2 port"):
            continue
        note = p(f"  {item.note}", "2") if item.note else ""
        out.append(f"   {item.label:<32} {item.value}{note}")
    for url in cfg.remote_config:
        out.append(f"   {'C2 list at':<32} {p(defang(url), '33')}  " + p("the C2 address is read from this page", "2"))
    return out


def other_iocs(root: Stage) -> dict[str, list[str]]:
    c2 = {h.lower() for h, _, _ in c2_list(root)}
    stage_urls = {u for u, _ in remote_urls(root)}
    out: dict[str, list[str]] = {}
    for s in stages(root):
        for kind, values in s.iocs.items():
            for v in values:
                if v.lower() in c2 or v in stage_urls:
                    continue
                bucket = out.setdefault(kind, [])
                if v not in bucket:
                    bucket.append(v)
    return out


def to_json(root: Stage, elapsed: float, lookup: dict[str, str] | None = None, secrets: bool = False,
            timeout: float = trace.TIMEOUT) -> str:
    """Every field of schema 1 is kept as it was; schema 2 only adds keys (case, assessment, per-behaviour
    strength, per-config confidence / evidence / techniques, parent_sha256)."""
    def node(s: Stage, parent: str | None) -> dict:
        d = {"name": s.name, "kind": s.kind, "detail": s.detail, "size": len(s.data), "sha256": s.sha256,
             "parent_sha256": parent, "origin": s.origin, "how": s.how, "notes": s.notes,
             "next_stage_urls": s.urls, "iocs": s.iocs,
             "behaviours": [{"technique": t, "description": d_, "evidence": e, "strength": "weak",
                             "basis": "keyword or API reference"} for t, d_, e in s.behaviours],
             "config": asdict(s.config) if s.config else None,
             "children": [node(c, s.sha256) for c in s.children]}
        if s.duplicate_of:
            d = {"name": s.name, "sha256": s.sha256, "parent_sha256": parent, "duplicate_of": s.duplicate_of}
        return d

    takedown = []
    for host, port, _ in c2_list(root):
        owner = providers.classify(host)
        takedown.append({"c2": f"{host}:{port}", "provider": owner.provider if owner else None,
                         "category": owner.category if owner else None, "report": owner.report if owner else None,
                         "abuse_contact": (lookup or {}).get(host)})
    case = {"id": str(uuid.uuid4()), "analysed_at": datetime.datetime.now(datetime.timezone.utc)
            .isoformat(timespec="seconds"), "tool": "unmask", "tool_version": __version__,
            "input": {"name": root.name, "sha256": root.sha256, "size": len(root.data)},
            "limits": {"timeout_s": timeout, "max_total_bytes": trace.MAX_TOTAL, "max_stages": trace.MAX_STAGES,
                       "max_depth": trace.MAX_DEPTH, "max_decoded_bytes": layers.MAX_OUTPUT},
            "limits_hit": root.limits, "secrets_redacted": not secrets}
    text = json.dumps({"tool": "unmask", "version": __version__, "schema_version": SCHEMA_VERSION,
                       "elapsed": round(elapsed, 3), "case": case, "assessment": assessment(root),
                       "chain": node(root, None), "takedown": takedown}, indent=2)
    return text if secrets else redact(text)


def ioc_list(root: Stage, secrets: bool = False) -> str:
    lines = ["# unmask indicators: one per line, for firewalls, DNS blocklists and threat-intel platforms"]
    c2 = c2_list(root)
    if c2:
        lines.append("# C2 endpoints (host:port)")
        lines += sorted({f"{h}:{p}" for h, p, _ in c2})
        lines.append("# C2 hosts")
        lines += sorted({h for h, _, _ in c2})
    urls = remote_urls(root)
    if urls:
        lines.append("# next-stage URLs")
        lines += [u for u, _ in urls]
    mutexes = sorted({i.value for s in stages(root) if s.config for i in s.config.items if i.label == "Mutex"})
    if mutexes:
        lines.append("# mutexes (host indicators)")
        lines += mutexes
    bots = sorted({s.config.telegram[0].split(":")[0] for s in stages(root) if s.config and s.config.telegram})
    if bots:
        lines.append("# Telegram bot IDs")
        lines += bots
    lines.append("# SHA-256 of every stage")
    lines += [f"{s.sha256}  {s.name}" for s in stages(root)]
    text = "\n".join(oneline(line) for line in lines) + "\n"     # a name with a newline cannot add a line
    return text if secrets else redact(text)


def yara_rules(root: Stage, secrets: bool = False) -> str:
    rules = []
    for s in stages(root):
        cfg = s.config
        if not cfg:
            continue
        # as stored in the binary (UTF-16 in #US); `wide` only widens ASCII, so other text could never match
        strings = [v for v in dict.fromkeys(cfg.raw)
                   if v.isascii() and (secrets or not TELEGRAM_TOKEN.search(v))][:12]
        if not strings:
            continue
        name = re.sub(r"\W", "_", f"unmask_{cfg.family}_{s.sha256[:12]}")
        body = [f"rule {name}", "{", "    meta:",
                f'        description = "{_yara_text(f"{cfg.family} {cfg.version}")} configuration values (unmask)"',
                f'        confidence = "{cfg.confidence}"',
                f'        sha256 = "{s.sha256}"', "    strings:"]
        for i, v in enumerate(strings):
            body.append(f'        $s{i} = "{_yara_text(v)}" wide')
        body += ["    condition:", f"        uint16(0) == 0x5A4D and ({min(3, len(strings))} of them)", "}"]
        rules.append("\n".join(body))
    return "\n\n".join(rules) + ("\n" if rules else "")


def _yara_text(v: str) -> str:
    """A YARA text string: quote and backslash escaped, anything outside printable ASCII as \\xNN, so a
    value from the sample can neither end the string nor break the rule onto a new line."""
    out = []
    for ch in v:
        if ch in '"\\':
            out.append("\\" + ch)
        elif " " <= ch <= "~":
            out.append(ch)
        else:
            out.append("".join(f"\\x{b:02x}" for b in ch.encode("utf-8")))
    return "".join(out)

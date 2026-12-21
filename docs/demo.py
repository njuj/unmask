"""Rebuild docs/demo.svg from a real run: python docs/demo.py

The input is the test fixtures' bait chain (njRAT in a resource, XWorm in an overlay) zipped the way a
"FPS booster" download would arrive. The text and colours are unmask's own report; the njRAT block,
the evidence lines and the behaviour table are left out so the picture stays readable."""

from __future__ import annotations

import base64
import gzip
import html
import io
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from unmask import report  # noqa: E402
from unmask.trace import Tracer  # noqa: E402

BIN = ROOT / "tests" / "fixtures" / "bin"
NAME = "FpsBooster_v2.1.zip"
COLORS = {"1": ("#e6edf3", True), "1;31": ("#ff0055", True), "1;33": ("#ffbd2e", True), "33": ("#ffbd2e", False),
          "1;36": ("#00e5ff", True), "2": ("#6e7681", False)}
PLAIN, PROMPT = "#c9d1d9", "#00ff9c"
CHAR_W, LINE_H, TOP = 7.83, 19, 62


def sample() -> bytes:
    bait = (BIN / "bait_booster.exe").read_bytes()
    xworm = (BIN / "xworm_v5.exe").read_bytes()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:     # fixed dates and mtime: same bytes every run
        for name, data in [("FpsBooster.exe", bait),
                           ("tools/Updater.exe", bait + base64.b64encode(gzip.compress(xworm, mtime=0))[::-1])]:
            z.writestr(zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0)), data, zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def keep(lines: list[str]) -> list[str]:
    plain = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in lines]
    out, skip = [], False
    for line, text in zip(lines, plain):
        if text.startswith(" ✖ njRAT") or text.startswith(" BEHAVIOUR"):
            skip = True
        elif text.startswith(" ✖ ") or text.startswith(" TAKE IT DOWN"):
            skip = False
        if not skip and not text.lstrip().startswith("evidence"):
            out.append(line)
    while out and not out[-1].strip():
        out.pop()
    return out


def spans(line: str) -> str:
    out, code = [], None
    for part in re.split(r"(\x1b\[[0-9;]*m)", line):
        m = re.fullmatch(r"\x1b\[([0-9;]*)m", part)
        if m:
            code = None if m.group(1) in ("", "0") else m.group(1)
        elif part:
            fill, bold = COLORS.get(code, (PLAIN, False))
            weight = ' font-weight="700"' if bold else ""
            text = html.escape(part, quote=False).replace(" ", "\u00a0")    # browsers collapse plain spaces in tspans
            out.append(f'<tspan fill="{fill}"{weight}>{text}</tspan>')
    return "".join(out)


def prompt(rest: str) -> str:
    return (f'<tspan fill="{PROMPT}" font-weight="700">kira@lab</tspan><tspan fill="{PLAIN}">:</tspan>'
            f'<tspan fill="#00e5ff">~</tspan><tspan fill="{PLAIN}">$ {html.escape(rest)}</tspan>')


def svg(lines: list[str]) -> str:
    plain = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in lines]
    width = round(48 + CHAR_W * max(len(t) for t in plain + [f"kira@lab:~$ unmask {NAME}"]))
    height = TOP + LINE_H * (len(lines) + 2) + 20
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
           "font-family=\"'JetBrains Mono','Cascadia Code',Consolas,'Courier New',monospace\" font-size=\"13\" "
           'xml:space="preserve" style="white-space:pre"><defs><style>.l{opacity:0;animation:in .01s forwards}'
           "@keyframes in{to{opacity:1}}.cur{animation:b 1s steps(1) infinite}@keyframes b{50%{opacity:0}}</style></defs>",
           f'<rect x=".5" y=".5" width="{width - 1}" height="{height - 1}" rx="12" fill="#0b0f17" stroke="#1b2533"/>',
           '<circle cx="22" cy="20" r="6" fill="#ff5f56"/><circle cx="42" cy="20" r="6" fill="#ffbd2e"/>'
           '<circle cx="62" cy="20" r="6" fill="#27c93f"/>',
           f'<text x="{width / 2}" y="24" text-anchor="middle" font-size="12" fill="#6e7681">unmask — real run</text>',
           f'<line x1="0" y1="38" x2="{width}" y2="38" stroke="#1b2533"/>',
           f'<text class="l" style="animation-delay:0.30s" x="24" y="{TOP}">{prompt("unmask " + NAME)}</text>']
    for i, line in enumerate(lines, 1):
        if line.strip():
            out.append(f'<text class="l" style="animation-delay:{1.2 + 0.06 * i:.2f}s" x="24" '
                       f'y="{TOP + LINE_H * i}">{spans(line)}</text>')
    end = len(lines) + 1
    out.append(f'<text class="l" style="animation-delay:{1.2 + 0.06 * end + 0.1:.2f}s" x="24" y="{TOP + LINE_H * end}">'
               f'{prompt("")}<tspan class="cur" fill="{PROMPT}">█</tspan></text></svg>')
    return "".join(out)


def main() -> None:
    root = Tracer().trace(sample(), NAME)
    text = report.render(root, 0.0, color=True)
    (ROOT / "docs" / "demo.svg").write_text(svg(keep(text.splitlines())) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()

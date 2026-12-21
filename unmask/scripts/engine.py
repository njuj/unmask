"""Peel layers until nothing more can be decoded. Every step is a pure text transformation."""

from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field

from .transforms import DECODERS, REWRITES, Decoded, TooBig, sniff

MAX_LAYERS = 32
MAX_PASSES = 200
MAX_INPUT = 20 * 1024 * 1024

_SIGNALS = {
    "powershell": [r"\$\w+", r"-join\b", r"\[convert\]", r"\biex\b", r"invoke-expression", r"\[char\]",
                   r"new-object", r"-f\s*['\"]", r"-[ci]?replace\b", r"\bwrite-(?:host|output)\b", r"\bget-\w+",
                   r"\bpowershell\b", r"-bxor\b", r"`[a-z]", r"\bset-\w+"],
    "javascript": [r"\bfunction\s*\(", r"\bvar\s+\w+\s*=", r"\beval\s*\(", r"fromcharcode", r"\batob\(",
                   r"\bdocument\.", r"=>", r"\b(?:let|const)\s+\w+\s*=", r"\bwindow\.", r"activexobject",
                   r"\bunescape\(", r"\bconsole\.log\("],
    "vbscript": [r"\bchrw?\(", r"\bdim\s+\w+", r"\bcreateobject\(", r"\bexecute(?:global)?\b", r"\bwscript\.",
                 r"\bend\s+(?:sub|function)\b", r"\bstrreverse\(", r"\bmsgbox\b", r"\"\s*&\s*"],
    "batch": [r"^\s*@?echo\s+off", r"^\s*set\s+\w+=", r"%\w+(?::~[^%]*)?%", r"\bgoto\s+\w+", r"\bcall\s+",
              r"\bcmd(?:\.exe)?\s+/[ck]\b", r"%comspec%", r"\^\w"],
}


def detect_language(text: str) -> str:
    low = text[:200_000].lower()
    scores = {lang: sum(1 for p in pats if re.search(p, low, re.M)) for lang, pats in _SIGNALS.items()}
    best = max(scores, key=scores.get)
    return best if scores[best] else "unknown"


@dataclass
class Layer:
    index: int
    language: str
    source: str                      # the layer as it arrived
    text: str                        # after rewrites
    rewrites: dict[str, int] = field(default_factory=dict)
    decoded_by: Decoded | None = None


@dataclass
class Artifact:
    kind: str
    size: int
    sha256: str
    layer: int
    technique: str


@dataclass
class Result:
    layers: list[Layer]
    artifacts: list[Artifact]
    stopped: str
    limits: list[str] = field(default_factory=list)    # every limit hit; any one means the result is incomplete

    @property
    def complete(self) -> bool:
        return not self.limits

    @property
    def final(self) -> str:
        return self.layers[-1].text

    @property
    def rewrite_count(self) -> int:
        return sum(sum(layer.rewrites.values()) for layer in self.layers)


class _Deadline(Exception):
    pass


def _check(deadline: float | None) -> None:
    if deadline is not None and time.monotonic() >= deadline:     # >=: Windows' clock ticks every ~15 ms
        raise _Deadline


def _rewrite(layer: Layer, deadline: float | None) -> str | None:
    """Fold to a fixed point. Returns the limit that stopped it early, if one did; the layer keeps every
    fold made before that."""
    rules = [r for r in REWRITES if layer.language in r.langs]
    text = layer.text
    try:
        for _ in range(MAX_PASSES):
            changed = False
            for rule in rules:
                _check(deadline)
                new, n = rule.fn(text)
                if n and new != text:
                    layer.rewrites[rule.name] = layer.rewrites.get(rule.name, 0) + n
                    text, changed = new, True
            if not changed:
                return None
        return f"layer {layer.index}: rewrite pass limit ({MAX_PASSES}) reached"
    except TooBig as e:
        return f"layer {layer.index}: {rule.name}: {e}"
    finally:
        layer.text = text


def _decode(layer: Layer, deadline: float | None, limits: list[str]) -> Decoded | None:
    for dec in DECODERS:
        _check(deadline)
        try:
            decoded = dec(layer.text)
        except TooBig as e:
            limits.append(f"layer {layer.index}: {dec.__name__[4:]}: {e}")
            continue
        if decoded is not None:
            return decoded
    return None


def unwrap(text: str, max_layers: int = MAX_LAYERS, language: str | None = None,
           timeout: float | None = None) -> Result:
    """Peel `text`. `timeout` (seconds) is checked between rewrite rules and decoders; one rule's pass over
    one layer is not interrupted. A limit that is hit ends up in Result.limits."""
    if len(text) > MAX_INPUT:
        raise ValueError(f"input is larger than {MAX_INPUT // (1024 * 1024)} MB")
    deadline = None if not timeout else time.monotonic() + timeout
    layers: list[Layer] = []
    artifacts: list[Artifact] = []
    limits: list[str] = []
    seen: set[str] = set()
    current, stopped = text, "nothing left to decode"
    try:
        for index in range(max_layers):
            layer = Layer(index, language or detect_language(current), current, current)
            layers.append(layer)
            note = _rewrite(layer, deadline)
            if note:
                limits.append(note)
            seen.add(layer.text.strip())
            decoded = _decode(layer, deadline, limits)
            if decoded is None:
                break
            if decoded.text is None:
                data = decoded.data or b""
                layer.decoded_by = decoded
                artifacts.append(Artifact(sniff(data), len(data), hashlib.sha256(data).hexdigest(), index,
                                          decoded.technique))
                stopped = "binary payload extracted"
                break
            if decoded.text.strip() in seen:
                stopped = "decoding loops back to an earlier layer"
                break
            if len(decoded.text) > MAX_INPUT:
                layer.decoded_by = decoded
                stopped = f"next layer is larger than {MAX_INPUT // (1024 * 1024)} MB"
                limits.append(stopped)
                break
            layer.decoded_by = decoded
            current, language = decoded.text, decoded.language    # a wrapper that runs code knows its language
        else:
            stopped = f"layer limit ({max_layers}) reached"
            limits.append(stopped)
    except _Deadline:
        stopped = f"time limit ({timeout:g} s) reached"
        limits.append(stopped)
    return Result(layers, artifacts, stopped, limits)

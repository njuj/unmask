"""A STIX 2.1 bundle of what unmask found, for threat-intel platforms. A subset of STIX: `malware`,
`indicator` (STIX patterns for C2 domains / IPv4 addresses, next-stage URLs and file SHA-256) and
`relationship` (indicator `indicates` malware). No sightings, observed-data or identities.

Object ids are UUIDv5 of their content, so exporting the same sample twice gives the same ids and a
platform deduplicates them. unmask's confidence level is kept as `x_unmask_confidence` (a word, not a
made-up number)."""

from __future__ import annotations

import datetime
import ipaddress
import uuid

from . import __version__
from .trace import Stage

NS = uuid.UUID("5f0c3f5e-5c1e-4b8e-9a77-0d6d2b8c7a11")      # unmask's namespace for UUIDv5 ids


def _id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(NS, kind + '|' + key)}"


def _quote(v: str) -> str:
    return "'" + v.replace("\\", "\\\\").replace("'", "\\'") + "'"


# names that never resolve on the internet (RFC 2606, 6761, 6762, 8375): documentation and local networks
RESERVED_NAMES = ("example", "example.com", "example.net", "example.org", "test", "invalid", "localhost", "local",
                  "home.arpa")


def _host_pattern(host: str) -> str | None:
    """None for a private, loopback or documentation address: shared as an indicator it would make
    other people block their own networks."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        name = host.lower().rstrip(".")
        if name in RESERVED_NAMES or name.endswith(tuple("." + n for n in RESERVED_NAMES)):
            return None
        return f"[domain-name:value = {_quote(name)}]"
    if not ip.is_global:
        return None
    return f"[{'ipv4' if ip.version == 4 else 'ipv6'}-addr:value = {_quote(host)}]"


def _paths(root: Stage) -> list[list[Stage]]:
    """For every stage holding a configuration, the chain of stages from the input down to it."""
    out = []

    def walk(s: Stage, path: list[Stage]):
        path = path + [s]
        if s.config and not s.duplicate_of:
            out.append(path)
        for c in s.children:
            walk(c, path)
    walk(root, [])
    return out


def bundle(root: Stage) -> dict:
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    common = {"spec_version": "2.1", "created": now, "modified": now}
    objects: dict[str, dict] = {}

    def indicator(pattern: str, name: str, description: str, malware_id: str, confidence: str) -> None:
        iid = _id("indicator", pattern)
        objects.setdefault(iid, {"type": "indicator", "id": iid, **common, "name": name, "description": description,
                                 "indicator_types": ["malicious-activity"], "pattern": pattern,
                                 "pattern_type": "stix", "valid_from": now, "x_unmask_confidence": confidence})
        rid = _id("relationship", iid + malware_id)
        objects.setdefault(rid, {"type": "relationship", "id": rid, **common, "relationship_type": "indicates",
                                 "source_ref": iid, "target_ref": malware_id})

    for path in _paths(root):
        stage = path[-1]
        cfg = stage.config
        mid = _id("malware", cfg.family)
        objects.setdefault(mid, {"type": "malware", "id": mid, **common, "name": cfg.family, "is_family": True,
                                 "malware_types": ["remote-access-trojan"],
                                 "description": f"{cfg.family} configuration extracted statically by unmask "
                                                f"{__version__}", "x_unmask_confidence": cfg.confidence})
        for host, port in cfg.c2:
            pattern = _host_pattern(host)
            if pattern:
                indicator(pattern, f"{cfg.family} C2 {host}", f"C2 {host}:{port} from the configuration",
                          mid, cfg.confidence)
        for url in cfg.remote_config + [u for s in path for u in s.urls]:
            indicator(f"[url:value = {_quote(url)}]", f"{cfg.family} remote stage or C2 list",
                      "a URL the chain points at; not fetched by unmask", mid, "suspicious")
        for s in path:
            role = "the RAT itself" if s is stage else "a stage that carries it"
            indicator(f"[file:hashes.'SHA-256' = {_quote(s.sha256)}]", f"{cfg.family} chain: {s.name}"[:120],
                      f"{role} ({s.detail or s.kind})", mid, cfg.confidence)
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(objects.values())}

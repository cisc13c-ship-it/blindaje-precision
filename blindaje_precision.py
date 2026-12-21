#!/usr/bin/env python3
"""Blindaje Precision: deterministic account-cascade risk analyzer.

Fresh implementation for Code Olympics Winter Championship 2026, Precision lane.
Standard library only. Hostile input is rejected with a clean error, never a traceback.
"""
from __future__ import annotations

import argparse
import heapq
import json
import math
import sys
from pathlib import Path
from typing import Any

MAX_BYTES = 1_000_000
MAX_NODES = 500
MAX_EDGES = 2_000
MAX_ID_LEN = 64

CHECKS: dict[str, tuple[int, str]] = {
    "mfa_email": (20, "Enable MFA on the primary email account"),
    "mfa_social": (15, "Enable MFA on social/business accounts"),
    "unique_passwords": (15, "Use unique passwords in a password manager"),
    "recovery_email": (10, "Set a recovery email controlled by the owner"),
    "admin_minimal": (10, "Remove unnecessary admins"),
    "backup_admin": (10, "Add a second trusted backup admin"),
    "whatsapp_pin": (10, "Enable WhatsApp two-step verification PIN"),
    "session_review": (5, "Review and revoke unknown active sessions"),
    "domain_verified": (5, "Verify business domain ownership"),
}


class InputError(ValueError):
    """Clean, user-facing validation error."""


def _is_number(v: Any) -> bool:
    if not isinstance(v, (int, float)) or isinstance(v, bool):
        return False
    try:
        return math.isfinite(float(v))
    except (OverflowError, ValueError):
        return False


# C0/C1/DEL controls, lone surrogates (crash on output), bidi overrides and
# zero-width joiners/spaces (visual spoofing in reports) are never legitimate.
_FORBIDDEN = set(range(0x00, 0x20)) | {0x7F} | set(range(0x80, 0xA0)) | {
    0x200B, 0x200C, 0x200D, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069, 0xFEFF,
}


def _has_forbidden(s: str) -> bool:
    return any(ord(c) in _FORBIDDEN or 0xD800 <= ord(c) <= 0xDFFF for c in s)


def _clean_id(v: Any, field: str) -> str:
    if not isinstance(v, str):
        raise InputError(f"{field} must be a string")
    s = v.strip()
    if not s:
        raise InputError(f"{field} must not be empty")
    if len(s) > MAX_ID_LEN:
        raise InputError(f"{field} exceeds {MAX_ID_LEN} characters")
    if _has_forbidden(s):
        raise InputError(f"{field} contains control characters")
    return s


def validate(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise InputError("top-level value must be a JSON object")
    allowed = {"nodes", "edges", "checks", "seeds", "business"}
    unknown_top = sorted(set(data) - allowed)
    if any(_has_forbidden(k) for k in unknown_top):
        raise InputError("top-level keys contain control characters")
    # Unknown top-level keys are reported, not fatal: forward compatibility.
    nodes_raw = data.get("nodes")
    if not isinstance(nodes_raw, list) or not nodes_raw:
        raise InputError("nodes must be a non-empty list")
    if len(nodes_raw) > MAX_NODES:
        raise InputError(f"nodes exceeds limit {MAX_NODES}")

    nodes: dict[str, dict[str, Any]] = {}
    for i, raw in enumerate(nodes_raw):
        if not isinstance(raw, dict):
            raise InputError(f"nodes[{i}] must be an object")
        nid = _clean_id(raw.get("id"), f"nodes[{i}].id")
        if nid in nodes:
            raise InputError(f"duplicate node id: {nid}")
        kind = raw.get("kind", "account")
        if not isinstance(kind, str) or len(kind.strip()) > 40 or _has_forbidden(kind):
            raise InputError(f"nodes[{i}].kind must be a short string")
        criticality = raw.get("criticality", 1)
        if not _is_number(criticality) or not (0 <= float(criticality) <= 5):
            raise InputError(f"nodes[{i}].criticality must be a number 0..5")
        compromised = raw.get("compromised", False)
        if not isinstance(compromised, bool):
            raise InputError(f"nodes[{i}].compromised must be boolean")
        nodes[nid] = {
            "id": nid,
            "kind": kind.strip() or "account",
            "criticality": float(criticality),
            "compromised": compromised,
        }

    edges_raw = data.get("edges", [])
    if not isinstance(edges_raw, list):
        raise InputError("edges must be a list")
    if len(edges_raw) > MAX_EDGES:
        raise InputError(f"edges exceeds limit {MAX_EDGES}")
    edge_map: dict[tuple[str, str], float] = {}
    self_loops = 0
    for i, raw in enumerate(edges_raw):
        if not isinstance(raw, dict):
            raise InputError(f"edges[{i}] must be an object")
        src = _clean_id(raw.get("from"), f"edges[{i}].from")
        dst = _clean_id(raw.get("to"), f"edges[{i}].to")
        if src not in nodes:
            raise InputError(f"edges[{i}].from references unknown node: {src}")
        if dst not in nodes:
            raise InputError(f"edges[{i}].to references unknown node: {dst}")
        weight = raw.get("weight", 1.0)
        if not _is_number(weight) or not (0 < float(weight) <= 1):
            raise InputError(f"edges[{i}].weight must be a number in (0, 1]")
        if src == dst:
            self_loops += 1
            continue
        key = (src, dst)
        edge_map[key] = max(edge_map.get(key, 0.0), float(weight))
    edges = [
        {"from": s, "to": d, "weight": w}
        for (s, d), w in sorted(edge_map.items())
    ]

    checks_raw = data.get("checks", {})
    if not isinstance(checks_raw, dict):
        raise InputError("checks must be an object")
    checks: dict[str, bool] = {}
    unknown_checks: list[str] = []
    for k, v in checks_raw.items():
        if not isinstance(k, str) or _has_forbidden(k):
            raise InputError("check names must be clean strings")
        if k not in CHECKS:
            unknown_checks.append(k)
            continue
        if not isinstance(v, bool):
            raise InputError(f"checks.{k} must be boolean")
        checks[k] = v

    seeds_raw = data.get("seeds", [])
    if not isinstance(seeds_raw, list):
        raise InputError("seeds must be a list")
    seeds: list[str] = []
    for i, raw in enumerate(seeds_raw):
        sid = _clean_id(raw, f"seeds[{i}]")
        if sid not in nodes:
            raise InputError(f"seeds[{i}] references unknown node: {sid}")
        if sid not in seeds:
            seeds.append(sid)
    for nid, node in nodes.items():
        if node["compromised"] and nid not in seeds:
            seeds.append(nid)

    business = data.get("business", "")
    if not isinstance(business, str) or len(business) > 120 or _has_forbidden(business):
        raise InputError("business must be a clean string up to 120 characters")

    return {
        "business": business.strip(),
        "nodes": nodes,
        "edges": edges,
        "checks": checks,
        "seeds": sorted(seeds),
        "unknown_checks": sorted(unknown_checks),
        "unknown_top_level": unknown_top,
        "self_loops_ignored": self_loops,
    }


def _adjacency(edges: list[dict[str, Any]]) -> dict[str, list[tuple[str, float]]]:
    adj: dict[str, list[tuple[str, float]]] = {}
    for e in edges:
        adj.setdefault(e["from"], []).append((e["to"], e["weight"]))
    for v in adj.values():
        v.sort()
    return adj


def exposure_probabilities(
    adj: dict[str, list[tuple[str, float]]], seeds: list[str]
) -> dict[str, float]:
    """Max-product path probabilities; cycle-safe because weights <= 1."""
    best: dict[str, float] = {s: 1.0 for s in seeds}
    # Max-heap via negative values; tie-break by node id for determinism.
    heap: list[tuple[float, str]] = [(-1.0, s) for s in sorted(seeds)]
    heapq.heapify(heap)
    while heap:
        neg_p, node = heapq.heappop(heap)
        p = -neg_p
        if p < best.get(node, 0.0) - 1e-12:
            continue
        for dst, w in adj.get(node, []):
            cand = p * w
            if cand > best.get(dst, 0.0) + 1e-12:
                best[dst] = cand
                heapq.heappush(heap, (-cand, dst))
    return best


def analyze(data: Any) -> dict[str, Any]:
    v = validate(data)
    nodes, edges, checks = v["nodes"], v["edges"], v["checks"]
    adj = _adjacency(edges)

    score = sum(weight for name, (weight, _) in CHECKS.items() if checks.get(name) is True)
    # Unknown/missing checks earn 0: unknown is not safe.
    missing = [
        {"check": name, "points": weight, "action": action}
        for name, (weight, action) in CHECKS.items()
        if checks.get(name) is not True
    ]
    missing.sort(key=lambda x: (-x["points"], x["check"]))
    top_actions = missing[:3]
    projected = min(100, score + sum(a["points"] for a in top_actions))

    probs = exposure_probabilities(adj, v["seeds"])
    exposed = [
        {
            "id": nid,
            "kind": nodes[nid]["kind"],
            "criticality": nodes[nid]["criticality"],
            "exposure": round(probs[nid], 6),
        }
        for nid in sorted(probs, key=lambda n: (-probs[n], n))
    ]
    total_criticality = sum(n["criticality"] for n in nodes.values())
    exposed_criticality = sum(
        nodes[nid]["criticality"] * probs[nid] for nid in probs
    )
    exposure_pct = (
        round(100.0 * exposed_criticality / total_criticality, 2)
        if total_criticality > 0
        else 0.0
    )

    # Single-point impact: criticality reachable if this node alone falls.
    impacts = []
    for nid in sorted(nodes):
        reach = exposure_probabilities(adj, [nid])
        impact = sum(nodes[r]["criticality"] * p for r, p in reach.items())
        downstream = sorted(r for r in reach if r != nid)
        impacts.append(
            {
                "id": nid,
                "impact": round(impact, 6),
                "downstream": downstream,
            }
        )
    impacts.sort(key=lambda x: (-x["impact"], x["id"]))
    single_points = [x for x in impacts if x["downstream"]][:3]

    if score >= 80:
        band = "GREEN"
    elif score >= 50:
        band = "YELLOW"
    else:
        band = "RED"

    return {
        "business": v["business"],
        "score": score,
        "band": band,
        "projected_score_after_top3": projected,
        "exposure_pct": exposure_pct,
        "seeds": v["seeds"],
        "exposed": exposed,
        "single_points_of_failure": single_points,
        "top_actions": top_actions,
        "missing_checks": [m["check"] for m in missing],
        "unknown_checks_ignored": v["unknown_checks"],
        "unknown_top_level_ignored": v["unknown_top_level"],
        "self_loops_ignored": v["self_loops_ignored"],
        "node_count": len(nodes),
        "edge_count": len(edges),
    }


def render_text(r: dict[str, Any]) -> str:
    title = r["business"] or "Business"
    lines = [
        f"{title}: {r['score']}/100 {r['band']}",
        f"Cascade exposure: {r['exposure_pct']}% of criticality",
        f"Projected after top 3 actions: {r['projected_score_after_top3']}/100",
        "Top actions:",
    ]
    if r["top_actions"]:
        lines += [f"  +{a['points']} {a['action']}" for a in r["top_actions"]]
    else:
        lines.append("  none — all checks pass")
    if r["exposed"]:
        lines.append("Exposed: " + ", ".join(
            f"{e['id']} ({e['exposure']:.0%})" for e in r["exposed"]
        ))
    if r["single_points_of_failure"]:
        lines.append("Single points of failure: " + ", ".join(
            s["id"] for s in r["single_points_of_failure"]
        ))
    return "\n".join(lines) + "\n"


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise InputError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def load_input(path: str | None) -> Any:
    if path:
        with Path(path).open("rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    else:
        raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise InputError(f"input exceeds {MAX_BYTES} bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError("input is not valid UTF-8") from exc
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=lambda c: (_ for _ in ()).throw(
                InputError(f"invalid constant: {c}")
            ),
        )
    except InputError:
        raise
    except json.JSONDecodeError as exc:
        raise InputError(f"invalid JSON: {exc.msg} at line {exc.lineno}") from exc
    except (RecursionError, ValueError) as exc:
        # Deep nesting / integer digit limit: hostile, not a crash.
        raise InputError("invalid JSON: nesting or number too large") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", nargs="?", help="JSON file (default: stdin)")
    parser.add_argument("--format", choices=["json", "text"], default="json")
    args = parser.parse_args(argv)
    try:
        result = analyze(load_input(args.input))
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read input: {exc.strerror or exc}", file=sys.stderr)
        return 2
    if args.format == "text":
        sys.stdout.write(render_text(result))
    else:
        print(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

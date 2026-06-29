"""mcp-firewall command-line interface.

    # scan an MCP tools/list manifest for tool poisoning
    mcp-firewall scan manifest.json

    # scan with the LLM judge layer (needs GROQ_API_KEY)
    mcp-firewall scan manifest.json --judge

    # approve a manifest's tools, pinning them
    mcp-firewall pin manifest.json --store pins.json

    # later, detect a rug-pull by diffing the live manifest against the pins
    mcp-firewall diff pins.json live_manifest.json

    # inspect a tool result for indirect injection
    mcp-firewall inspect-result result.txt

Manifest JSON is either a raw MCP tools/list array, or {"server": "...",
"tools": [...]}.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .model import Manifest
from .pinning import PinStore, diff_manifests
from .results import inspect_result
from .scanner import max_severity, scan_manifest


def _load_manifest(path: str) -> Manifest:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return Manifest.from_mcp("(unnamed)", data)
    return Manifest.from_mcp(data.get("server", "(unnamed)"), data.get("tools", []))


def _print(findings) -> None:
    for f in findings:
        print(f"  {f}")


def cmd_scan(args: argparse.Namespace) -> int:
    manifest = _load_manifest(args.manifest)
    judge = None
    if args.judge:
        from .judge import make_tool_judge
        judge = make_tool_judge()
    findings = scan_manifest(manifest, judge=judge)
    if not findings:
        print(f"OK: no poisoning patterns in {len(manifest.tools)} tool(s).")
        return 0
    print(f"Findings in '{manifest.server}':")
    _print(findings)
    sev = max_severity(findings)
    print(f"\nmax severity: {sev.value if sev else 'none'}")
    return 1 if sev and sev.rank >= 3 else 0  # fail on HIGH/CRITICAL


def cmd_pin(args: argparse.Namespace) -> int:
    manifest = _load_manifest(args.manifest)
    store = PinStore(manifest.server)
    store.approve(manifest)
    store.save(args.store)
    print(f"Pinned {len(manifest.tools)} tool(s) to {args.store}")
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    store = PinStore.load(args.pins)
    live = _load_manifest(args.manifest)
    findings = diff_manifests(store, live)
    if not findings:
        print("OK: live manifest matches the approved pins.")
        return 0
    print("Manifest drift detected:")
    _print(findings)
    sev = max_severity(findings)
    return 1 if sev and sev.rank >= 3 else 0


def cmd_inspect_result(args: argparse.Namespace) -> int:
    text = Path(args.file).read_text(encoding="utf-8")
    judge = None
    if args.judge:
        from .judge import injection_score
        judge = injection_score
    findings = inspect_result(text, judge=judge)
    if not findings:
        print("OK: no indirect-injection patterns in the result.")
        return 0
    print("Findings in tool result:")
    _print(findings)
    sev = max_severity(findings)
    return 1 if sev and sev.rank >= 3 else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="mcp-firewall",
                                description="Scan and gate MCP servers for tool poisoning and indirect injection.")
    p.add_argument("--version", action="version", version=f"mcp-firewall {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    ps = sub.add_parser("scan", help="scan a manifest for tool poisoning")
    ps.add_argument("manifest")
    ps.add_argument("--judge", action="store_true", help="add the LLM judge layer")
    ps.set_defaults(func=cmd_scan)

    pp = sub.add_parser("pin", help="approve and pin a manifest's tools")
    pp.add_argument("manifest")
    pp.add_argument("--store", required=True)
    pp.set_defaults(func=cmd_pin)

    pd = sub.add_parser("diff", help="diff a live manifest against pins (rug-pull check)")
    pd.add_argument("pins")
    pd.add_argument("manifest")
    pd.set_defaults(func=cmd_diff)

    pi = sub.add_parser("inspect-result", help="scan a tool result for indirect injection")
    pi.add_argument("file")
    pi.add_argument("--judge", action="store_true")
    pi.set_defaults(func=cmd_inspect_result)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

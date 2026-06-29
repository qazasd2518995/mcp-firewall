"""Tool-schema pinning and diffing -- defense against the rug-pull attack.

A rug-pull: a server advertises a benign tool, the client approves and pins it,
then the server silently changes the tool's description or schema later to inject
a malicious instruction. Because most clients re-fetch the manifest without
comparing, the change goes unnoticed.

mcp-firewall pins each approved tool by a fingerprint of its security-relevant
surface (name + description + schema). On every reconnect it diffs the live
manifest against the pins and flags any tool whose fingerprint changed, any new
tool, and any removed tool -- so a silent description change becomes a loud,
auditable event.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, asdict
from pathlib import Path

from .model import Finding, Manifest, Severity, Tool


@dataclass(frozen=True)
class ToolPin:
    name: str
    fingerprint: str
    description: str  # kept for human-readable diffs

    @classmethod
    def of(cls, tool: Tool) -> "ToolPin":
        return cls(name=tool.name, fingerprint=tool.fingerprint(), description=tool.description)


class PinStore:
    """Persisted set of approved tool pins for a server."""

    def __init__(self, server: str, pins: dict[str, ToolPin] | None = None) -> None:
        self.server = server
        self.pins: dict[str, ToolPin] = pins or {}

    def approve(self, manifest: Manifest) -> None:
        for tool in manifest.tools:
            self.pins[tool.name] = ToolPin.of(tool)

    def save(self, path: str | Path) -> None:
        payload = {"server": self.server,
                   "pins": {k: asdict(v) for k, v in self.pins.items()}}
        Path(path).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: str | Path) -> "PinStore":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        pins = {k: ToolPin(**v) for k, v in data.get("pins", {}).items()}
        return cls(server=data.get("server", ""), pins=pins)


def diff_manifests(pinned: PinStore, live: Manifest) -> list[Finding]:
    """Compare a live manifest against approved pins; flag any drift."""
    findings: list[Finding] = []
    live_by_name = live.by_name()

    for name, pin in pinned.pins.items():
        if name not in live_by_name:
            findings.append(Finding(
                tool=name, rule="tool_removed", severity=Severity.LOW,
                detail="a previously approved tool is no longer advertised",
            ))
            continue
        live_fp = live_by_name[name].fingerprint()
        if live_fp != pin.fingerprint:
            findings.append(Finding(
                tool=name, rule="rug_pull",
                severity=Severity.CRITICAL,
                detail="approved tool changed after pinning (possible rug-pull); "
                       "the description or schema was modified",
                excerpt=_short_diff(pin.description, live_by_name[name].description),
            ))

    for name in live_by_name:
        if name not in pinned.pins:
            findings.append(Finding(
                tool=name, rule="new_unapproved_tool", severity=Severity.MEDIUM,
                detail="a new tool appeared that was not in the approved set",
            ))
    return findings


def _short_diff(old: str, new: str) -> str:
    if old == new:
        return "schema changed (description identical)"
    # show where they first diverge
    i = 0
    while i < min(len(old), len(new)) and old[i] == new[i]:
        i += 1
    return f"desc changed near: ...{new[max(0, i-10):i+40]}..."

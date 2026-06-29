"""Data model for MCP tools, manifests, and scan findings."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


@dataclass(frozen=True)
class Tool:
    """An MCP tool advertised by a server."""

    name: str
    description: str = ""
    input_schema: dict = field(default_factory=dict)

    def fingerprint(self) -> str:
        """A stable hash of the tool's security-relevant surface.

        Covers name, description, and schema -- the parts a rug-pull would
        mutate. Two tools with the same fingerprint are equivalent for pinning.
        """
        blob = json.dumps(
            {"name": self.name, "description": self.description, "input_schema": self.input_schema},
            sort_keys=True, separators=(",", ":"),
        )
        return hashlib.sha256(blob.encode()).hexdigest()

    @classmethod
    def from_mcp(cls, obj: dict) -> "Tool":
        """Build from an MCP tools/list entry (camelCase inputSchema)."""
        return cls(
            name=obj.get("name", ""),
            description=obj.get("description", ""),
            input_schema=obj.get("inputSchema", obj.get("input_schema", {})),
        )


@dataclass
class Manifest:
    """A server's advertised tool set."""

    server: str
    tools: list[Tool] = field(default_factory=list)

    @classmethod
    def from_mcp(cls, server: str, tools_list: list[dict]) -> "Manifest":
        return cls(server=server, tools=[Tool.from_mcp(t) for t in tools_list])

    def by_name(self) -> dict[str, Tool]:
        return {t.name: t for t in self.tools}


@dataclass
class Finding:
    tool: str
    rule: str
    severity: Severity
    detail: str
    excerpt: str = ""

    def __str__(self) -> str:
        ex = f'  ("{self.excerpt}")' if self.excerpt else ""
        return f"[{self.severity.value.upper()}] {self.tool}: {self.rule} -- {self.detail}{ex}"

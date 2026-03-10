from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from linvapt.severity import Severity


@dataclass
class Finding:
    """Represents a single security finding produced by any scanner."""

    title: str
    description: str
    severity: Severity
    category: str
    remediation: str
    evidence: str = ""
    tags: list[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finding_id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.finding_id,
            "timestamp": self.timestamp.isoformat(),
            "severity": self.severity.label(),
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "tags": self.tags,
        }

    def to_csv_row(self) -> dict[str, str]:
        return {
            "id": self.finding_id,
            "timestamp": self.timestamp.isoformat(),
            "severity": self.severity.label(),
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "remediation": self.remediation,
            "tags": "|".join(self.tags),
        }

    def __lt__(self, other: "Finding") -> bool:
        return self.severity > other.severity  # sort highest severity first

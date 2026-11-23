"""Data Models and Typed Enums for OpenWare Python Client SDK."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class TaskPriority(str, Enum):
    HIGH = "high"
    NORMAL = "normal"
    BATCH = "batch"


class UserRole(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    AUDITOR = "auditor"


@dataclass
class DetonationOptions:
    profile: str = "linux_alpine"
    priority: TaskPriority = TaskPriority.NORMAL
    timeout_sec: int = 120
    custom_options: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["priority"] = self.priority.value if isinstance(self.priority, TaskPriority) else str(self.priority)
        return d


@dataclass
class VerdictSummary:
    score: int
    verdict: str  # "CLEAN", "SUSPICIOUS", "MALICIOUS"
    severity: str
    confidence: float
    detected_signatures: list[str] = field(default_factory=list)
    mitre_count: int = 0


@dataclass
class DetonationResult:
    session_id: str
    sample_name: str
    sample_sha256: str
    profile: str
    status: str
    duration_sec: float
    verdict: VerdictSummary | None = None
    raw_data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VaultMatch:
    session_id: str
    sample_name: str
    sample_sha256: str
    created_at_iso: str
    verdict_score: int
    verdict_severity: str
    detected_rat: str = ""
    ioc_summary: dict[str, Any] = field(default_factory=dict)


@dataclass
class ClusterStatus:
    cluster_id: str
    status: str
    active_workers: int
    queue_depths: dict[str, int]
    prewarmed_pools: list[dict[str, Any]]
    harvester: dict[str, Any]


@dataclass
class TaskRecord:
    task_id: str
    tenant_id: str
    sample_hash: str
    filename: str
    profile: str
    priority: str
    status: str
    created_at: float = 0.0
    timeout_sec: int = 120
    session_id: str | None = None
    assigned_worker_id: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

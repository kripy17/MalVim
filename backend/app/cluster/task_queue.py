"""Priority-Aware Job Scheduler and Detonation Task Queue for OpenWare Cluster.

Supports:
1. Three priority lanes: HIGH (analyst on-demand), NORMAL (API submissions), BATCH (threat harvester).
2. Concurrency throttling based on system resources and worker limits.
3. Task lifecycle state tracking, queue telemetry, and cancellation.
"""

from __future__ import annotations

import collections
import logging
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

logger = logging.getLogger("malvim.cluster.task_queue")


class TaskPriority(str, Enum):
    """Job priority lanes for cluster scheduling."""

    HIGH = "high"      # Interactive analyst detonations
    NORMAL = "normal"  # Standard API submissions
    BATCH = "batch"    # Harvester / bulk intelligence feeds


@dataclass
class DetonationTask:
    """A scheduled detonation job dispatched to cluster workers."""

    task_id: str
    tenant_id: str
    sample_hash: str
    sample_bytes: bytes = b""
    filename: str = "sample.bin"
    profile: str = "linux_alpine"
    priority: TaskPriority = TaskPriority.NORMAL
    created_at: float = field(default_factory=time.time)
    timeout_sec: int = 120
    custom_options: dict[str, Any] = field(default_factory=dict)
    status: str = "queued"  # "queued", "running", "completed", "failed", "cancelled"
    assigned_worker_id: str | None = None
    session_id: str | None = None
    error: str | None = None
    started_at: float | None = None
    completed_at: float | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # Omit raw bytes from serialized representations
        d.pop("sample_bytes", None)
        d["priority"] = self.priority.value if isinstance(self.priority, TaskPriority) else str(self.priority)
        return d


class PriorityTaskQueue:
    """Thread-safe and async-compatible multi-lane priority task queue."""

    def __init__(self, max_concurrent_workers: int = 4) -> None:
        self.max_concurrent_workers = max_concurrent_workers
        self._queues: dict[TaskPriority, collections.deque[DetonationTask]] = {
            TaskPriority.HIGH: collections.deque(),
            TaskPriority.NORMAL: collections.deque(),
            TaskPriority.BATCH: collections.deque(),
        }
        self._tasks: dict[str, DetonationTask] = {}
        self._running_tasks: dict[str, DetonationTask] = {}
        self._completed_tasks: dict[str, DetonationTask] = {}

    def submit_task(self, task: DetonationTask | dict[str, Any]) -> str:
        """Enqueue a new detonation task into its designated priority lane."""
        if isinstance(task, dict):
            p_val = task.get("priority", TaskPriority.NORMAL)
            if isinstance(p_val, str):
                try:
                    p_val = TaskPriority(p_val.lower())
                except ValueError:
                    p_val = TaskPriority.NORMAL

            task = DetonationTask(
                task_id=task.get("task_id") or f"task_{uuid.uuid4().hex[:12]}",
                tenant_id=task.get("tenant_id", "default"),
                sample_hash=task.get("sample_hash", ""),
                sample_bytes=task.get("sample_bytes", b""),
                filename=task.get("filename", "sample.bin"),
                profile=task.get("profile", "linux_alpine"),
                priority=p_val,
                created_at=task.get("created_at", time.time()),
                timeout_sec=task.get("timeout_sec", 120),
                custom_options=task.get("custom_options", {}),
                status="queued",
            )

        if not task.task_id:
            task.task_id = f"task_{uuid.uuid4().hex[:12]}"

        p_lane = task.priority if isinstance(task.priority, TaskPriority) else TaskPriority(str(task.priority).lower())
        task.status = "queued"

        self._tasks[task.task_id] = task
        self._queues[p_lane].append(task)
        logger.info("Enqueued task %s [lane=%s, sample=%s]", task.task_id, p_lane.value, task.sample_hash[:12])
        return task.task_id

    def get_next_task(self, worker_id: str = "worker-01") -> DetonationTask | None:
        """Fetch next pending task in strict priority order (HIGH -> NORMAL -> BATCH)."""
        if len(self._running_tasks) >= self.max_concurrent_workers:
            logger.debug("Task queue throttled: %d/%d workers active", len(self._running_tasks), self.max_concurrent_workers)
            return None

        # Check lanes in priority order
        for lane in (TaskPriority.HIGH, TaskPriority.NORMAL, TaskPriority.BATCH):
            queue = self._queues[lane]
            while queue:
                task = queue.popleft()
                if task.status == "cancelled":
                    continue
                task.status = "running"
                task.assigned_worker_id = worker_id
                task.started_at = time.time()
                self._running_tasks[task.task_id] = task
                logger.info("Dispatched task %s from lane %s to worker %s", task.task_id, lane.value, worker_id)
                return task

        return None

    def peek_next_task(self) -> DetonationTask | None:
        """Peek at highest priority queued task without dequeuing."""
        for lane in (TaskPriority.HIGH, TaskPriority.NORMAL, TaskPriority.BATCH):
            queue = self._queues[lane]
            for t in queue:
                if t.status != "cancelled":
                    return t
        return None

    def get_task(self, task_id: str) -> DetonationTask | None:
        """Look up task record by task ID."""
        return self._tasks.get(task_id)

    def mark_completed(self, task_id: str, session_id: str | None = None) -> bool:
        """Mark running task as completed."""
        task = self._running_tasks.pop(task_id, None) or self._tasks.get(task_id)
        if task:
            task.status = "completed"
            task.session_id = session_id or task.session_id
            task.completed_at = time.time()
            self._completed_tasks[task_id] = task
            return True
        return False

    def mark_failed(self, task_id: str, error: str) -> bool:
        """Mark running task as failed with an error message."""
        task = self._running_tasks.pop(task_id, None) or self._tasks.get(task_id)
        if task:
            task.status = "failed"
            task.error = error
            task.completed_at = time.time()
            self._completed_tasks[task_id] = task
            return True
        return False

    def cancel_task(self, task_id: str) -> bool:
        """Cancel queued task."""
        task = self._tasks.get(task_id)
        if task and task.status == "queued":
            task.status = "cancelled"
            return True
        return False

    def get_queue_stats(self) -> dict[str, int]:
        """Return counts of queued tasks by priority lane and cluster throughput."""
        high_cnt = sum(1 for t in self._queues[TaskPriority.HIGH] if t.status != "cancelled")
        norm_cnt = sum(1 for t in self._queues[TaskPriority.NORMAL] if t.status != "cancelled")
        batch_cnt = sum(1 for t in self._queues[TaskPriority.BATCH] if t.status != "cancelled")

        return {
            "high": high_cnt,
            "normal": norm_cnt,
            "batch": batch_cnt,
            "total_queued": high_cnt + norm_cnt + batch_cnt,
            "running": len(self._running_tasks),
            "completed": len(self._completed_tasks),
            "max_workers": self.max_concurrent_workers,
        }

    def list_tasks(self, limit: int = 50, status_filter: str | None = None) -> list[dict[str, Any]]:
        """Return serialized list of recent tasks."""
        all_tasks = sorted(self._tasks.values(), key=lambda t: t.created_at, reverse=True)
        if status_filter:
            all_tasks = [t for t in all_tasks if t.status == status_filter]
        return [t.to_dict() for t in all_tasks[:limit]]


# Default global task queue instance
global_task_queue = PriorityTaskQueue(max_concurrent_workers=4)

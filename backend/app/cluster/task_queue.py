"""Priority-Aware Job Scheduler and Detonation Task Queue for OpenWare Cluster.

Supports:
1. Three priority lanes: HIGH (analyst on-demand), NORMAL (API submissions), BATCH (threat harvester).
2. Concurrency throttling based on system resources and worker limits.
3. Task lifecycle state tracking, queue telemetry, and cancellation.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import hashlib
import logging
import os
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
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


def resolve_task_sample_bytes(task: DetonationTask) -> tuple[bytes, str]:
    """Resolve executable payload bytes for a queued cluster task from memory, disk, or ThreatVault."""
    safe_name = os.path.basename(task.filename or "sample.bin") or "sample.bin"
    if task.sample_bytes:
        return task.sample_bytes, safe_name

    b64_data = task.custom_options.get("sample_b64")
    if isinstance(b64_data, str) and b64_data.strip():
        try:
            return base64.b64decode(b64_data.strip()), safe_name
        except Exception as err:
            logger.warning("Invalid sample_b64 on task %s: %s", task.task_id, err)

    staged_path = task.custom_options.get("sample_path")
    if isinstance(staged_path, str) and staged_path.strip():
        from ..core.config import settings

        p = Path(staged_path.strip()).resolve()
        allowed_roots = (
            Path(settings.SESSIONS_DIR).resolve(),
            (Path(settings.PROJECT_ROOT) / "samples").resolve(),
        )
        if any(p.is_relative_to(root) for root in allowed_roots) and p.is_file():
            return p.read_bytes(), safe_name or p.name
        logger.warning("Rejected out-of-bounds sample_path on task %s: %s", task.task_id, staged_path)

    # Check ThreatVault archived session directories / .openware bundles matching sample_hash
    if task.sample_hash:
        try:
            from ..core.config import settings
            from ..db.vault import ThreatVault
            import tarfile

            vault = ThreatVault.get_instance()
            with vault._connect() as conn:
                row = conn.execute(
                    "SELECT session_id, sample_name FROM sessions WHERE sample_sha256 = ? ORDER BY created_at DESC LIMIT 1",
                    (task.sample_hash,),
                ).fetchone()
            if row:
                sid = row["session_id"]
                stored_name = row["sample_name"] or safe_name
                sess_dir = Path(settings.SESSIONS_DIR) / sid
                if sess_dir.is_dir():
                    cand = sess_dir / os.path.basename(stored_name)
                    if cand.is_file():
                        return cand.read_bytes(), stored_name
                    bundle_path = sess_dir / f"{sid}.openware"
                    if bundle_path.is_file():
                        with tarfile.open(bundle_path, "r:gz") as tf:
                            for member in tf.getmembers():
                                if member.name.startswith("sample/") or member.name == stored_name:
                                    extracted = tf.extractfile(member)
                                    if extracted:
                                        return extracted.read(), Path(member.name).name or stored_name
        except Exception as err:
            logger.debug("ThreatVault sample resolution skipped for %s: %s", task.task_id, err)

    return b"", safe_name


def _sanitize_task_filename(filename: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9_.-]", "_", os.path.basename(filename or "sample.bin"))
    return clean.strip("._") or "sample.bin"


class ClusterTaskWorker:
    """Asynchronous cluster dispatcher executing PriorityTaskQueue jobs on SessionManager."""

    def __init__(
        self,
        queue: PriorityTaskQueue | None = None,
        poll_interval_sec: float = 0.5,
    ) -> None:
        self.queue = queue or global_task_queue
        self.poll_interval_sec = poll_interval_sec
        self._running = False
        self._task: asyncio.Task[None] | None = None
        self._wake_event = asyncio.Event()
        self._dispatch_lock = asyncio.Lock()

    def notify(self) -> None:
        """Wake background worker immediately after a new dispatchable task is queued."""
        self._wake_event.set()

    def _has_dispatchable_work(self) -> bool:
        for lane in (TaskPriority.HIGH, TaskPriority.NORMAL, TaskPriority.BATCH):
            for t in self.queue._queues[lane]:
                if t.status != "cancelled" and (
                    t.custom_options.get("auto_dispatch")
                    or bool(t.sample_bytes)
                    or bool(t.custom_options.get("sample_b64"))
                    or bool(t.custom_options.get("sample_path"))
                ):
                    return True
        return False

    def _claim_task_matching(self, worker_id: str, target_task_id: str | None = None, auto_only: bool = False) -> DetonationTask | None:
        if len(self.queue._running_tasks) >= self.queue.max_concurrent_workers:
            return None
        if target_task_id:
            for lane in (TaskPriority.HIGH, TaskPriority.NORMAL, TaskPriority.BATCH):
                q = self.queue._queues[lane]
                for idx, t in enumerate(q):
                    if t.task_id == target_task_id and t.status == "queued":
                        del q[idx]
                        t.status = "running"
                        t.assigned_worker_id = worker_id
                        t.started_at = time.time()
                        self.queue._running_tasks[t.task_id] = t
                        return t
            return None

        if auto_only:
            for lane in (TaskPriority.HIGH, TaskPriority.NORMAL, TaskPriority.BATCH):
                q = self.queue._queues[lane]
                for idx, t in enumerate(q):
                    is_ready = bool(
                        t.custom_options.get("auto_dispatch")
                        or t.sample_bytes
                        or t.custom_options.get("sample_b64")
                        or t.custom_options.get("sample_path")
                    )
                    if t.status == "queued" and is_ready:
                        del q[idx]
                        t.status = "running"
                        t.assigned_worker_id = worker_id
                        t.started_at = time.time()
                        self.queue._running_tasks[t.task_id] = t
                        return t
            return None

        return self.queue.get_next_task(worker_id=worker_id)

    async def process_next_task(
        self,
        manager: Any = None,
        pool_manager: Any = None,
        multitenant_manager: Any = None,
        audit_logger: Any = None,
        worker_id: str = "cluster-worker-01",
        target_task_id: str | None = None,
        auto_only: bool = False,
    ) -> DetonationTask | None:
        """Claim one queued task and dispatch a real SessionManager detonation cleanly."""
        async with self._dispatch_lock:
            task = self._claim_task_matching(worker_id=worker_id, target_task_id=target_task_id, auto_only=auto_only)
            if not task:
                return None

            from ..api.sessions import get_manager
            from ..db.audit import AuditLogger
            from ..db.multitenancy import global_multitenant_manager
            from ..hypervisor.models import OSProfile, SessionConfig
            from .vm_pool import global_pool_manager

            mgr = manager or get_manager()
            pool = pool_manager or global_pool_manager
            mt_mgr = multitenant_manager or global_multitenant_manager
            a_logger = audit_logger or AuditLogger.get_instance()

            actor_id = str(task.custom_options.get("actor_id") or "cluster_worker")
            actor_role = str(task.custom_options.get("actor_role") or "analyst")
            slot = None

            def _record_audit(action: str, status_code: int, details: dict[str, Any]) -> None:
                try:
                    mt_mgr.log_audit_event(
                        tenant_id=task.tenant_id,
                        actor_id=actor_id,
                        action=action,
                        resource_type="cluster_task",
                        resource_id=task.task_id,
                        details=details,
                    )
                except Exception:
                    pass
                try:
                    a_logger.log(
                        user_id=actor_id,
                        role=actor_role,
                        action=action,
                        endpoint=f"/api/v1/cluster/tasks/{task.task_id}",
                        status_code=status_code,
                        target_sha256=task.sample_hash or "",
                    )
                except Exception:
                    pass

            try:
                try:
                    profile_enum = OSProfile(task.profile.lower().strip())
                except ValueError as p_err:
                    err_msg = f"Invalid target OS profile '{task.profile}'"
                    self.queue.mark_failed(task.task_id, err_msg)
                    _record_audit("task_failed", 400, {"error": err_msg})
                    return task

                sample_bytes, resolved_name = resolve_task_sample_bytes(task)
                if not sample_bytes:
                    err_msg = f"No sample payload available for task '{task.task_id}' (hash={task.sample_hash[:12] or 'none'})"
                    self.queue.mark_failed(task.task_id, err_msg)
                    _record_audit("task_failed", 400, {"error": err_msg})
                    return task

                if not task.sample_hash:
                    task.sample_hash = hashlib.sha256(sample_bytes).hexdigest()

                session_id = f"sess_cluster_{uuid.uuid4().hex[:10]}"
                sess_dir = Path(mgr.sessions_dir) / session_id
                sess_dir.mkdir(parents=True, exist_ok=True)
                safe_fname = _sanitize_task_filename(resolved_name)
                sample_path = sess_dir / safe_fname
                sample_path.write_bytes(sample_bytes)
                try:
                    os.chmod(sample_path, 0o755)
                except OSError:
                    pass

                from ..core.config import settings

                req_net_mode = str(task.custom_options.get("network_mode", "airgapped")).strip().lower()
                if req_net_mode not in ("airgapped", "offline", "controlled_egress"):
                    req_net_mode = "airgapped"
                if req_net_mode == "controlled_egress" and not (
                    settings.ALLOW_CONTROLLED_EGRESS and actor_role.lower() == "admin"
                ):
                    err_msg = "controlled_egress requires MALVIM_ALLOW_CONTROLLED_EGRESS=1 and admin privilege"
                    self.queue.mark_failed(task.task_id, err_msg)
                    _record_audit("task_failed", 403, {"error": err_msg})
                    return task

                slot = pool.acquire_warm_vm(profile_enum.value, sample_hash=task.sample_hash, session_id=session_id)
                t_spawn0 = time.perf_counter()
                cfg = SessionConfig(
                    session_id=session_id,
                    sample_path=sample_path,
                    timeout_sec=int(task.timeout_sec or 120),
                    os_profile=profile_enum,
                    trace_mode=str(task.custom_options.get("trace_mode", "strace")),
                    network_mode=req_net_mode,
                )

                session = await mgr.create_session(cfg)
                session.sample_name = safe_fname
                session.sample_bytes = sample_bytes
                task.session_id = session.session_id
                _record_audit("task_dispatched", 200, {"session_id": session.session_id, "profile": profile_enum.value})

                await session.initialize()
                await session.spawn()
                spawn_ms = (time.perf_counter() - t_spawn0) * 1000.0
                if slot:
                    pool.record_detonation_timing(
                        slot.slot_id,
                        spawn_ms,
                        qemu_pid=getattr(getattr(session, "status", None), "qemu_pid", None),
                        session_id=session.session_id,
                    )

                self.queue.mark_completed(task.task_id, session_id=session.session_id)
                _record_audit("task_completed", 200, {"session_id": session.session_id, "spawn_ms": round(spawn_ms, 2)})
                return task

            except Exception as exc:
                logger.warning("Cluster task %s failed: %s", task.task_id, exc)
                self.queue.mark_failed(task.task_id, str(exc))
                _record_audit("task_failed", 500, {"error": str(exc)})
                if slot:
                    pool.release_and_recycle(slot.slot_id)
                return task

    async def _run_loop(self) -> None:
        while self._running:
            try:
                if self._has_dispatchable_work():
                    processed = await self.process_next_task(auto_only=True)
                    if processed is not None:
                        continue
                self._wake_event.clear()
                try:
                    await asyncio.wait_for(self._wake_event.wait(), timeout=self.poll_interval_sec)
                except asyncio.TimeoutError:
                    pass
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("ClusterTaskWorker loop error: %s", exc)
                await asyncio.sleep(self.poll_interval_sec)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._task = asyncio.create_task(self._run_loop(), name="cluster-task-worker")

    async def stop(self) -> None:
        self._running = False
        self._wake_event.set()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._task = None


global_task_worker = ClusterTaskWorker(queue=global_task_queue)

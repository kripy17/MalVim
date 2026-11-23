"""Synchronous and Asynchronous OpenWare Python API Clients."""

from __future__ import annotations

import io
from pathlib import Path
from typing import Any

import httpx

from .models import (
    ClusterStatus,
    DetonationResult,
    TaskPriority,
    VaultMatch,
    VerdictSummary,
)


class OpenWareClient:
    """Synchronous Python client for OpenWare Cluster."""

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        api_key: str | None = None,
        timeout_sec: float = 60.0,
        transport: httpx.BaseTransport | None = None,
        client: Any | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_sec = timeout_sec
        self.transport = transport
        self._custom_client = client

    def _client(self) -> Any:
        if self._custom_client is not None:
            class _NoOpCM:
                def __init__(self, c: Any) -> None:
                    self.c = c
                def __enter__(self) -> Any:
                    return self.c
                def __exit__(self, *args: Any) -> None:
                    pass
            return _NoOpCM(self._custom_client)
        return httpx.Client(transport=self.transport, timeout=self.timeout_sec)

    def _headers(self) -> dict[str, str]:
        headers = {"User-Agent": "OpenWare-Python-SDK/2.3.0"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers

    def get_cluster_status(self) -> ClusterStatus:
        """Fetch current worker count, pre-warmed pool slots, and queue depths."""
        with self._client() as client:
            resp = client.get(f"{self.base_url}/api/v1/cluster/status", headers=self._headers())
            resp.raise_for_status()
            data = resp.json()
            return ClusterStatus(
                cluster_id=data.get("cluster_id", "cluster_main"),
                status=data.get("status", "healthy"),
                active_workers=data.get("active_workers", 0),
                queue_depths=data.get("queue_depths", {}),
                prewarmed_pools=data.get("prewarmed_pools", []),
                harvester=data.get("harvester", {}),
            )

    def detonate_file(
        self,
        file_path: Path | str,
        profile: str = "linux_alpine",
        priority: TaskPriority | str = TaskPriority.NORMAL,
        timeout_sec: int = 120,
    ) -> DetonationResult:
        """Upload and execute a sample inside an ephemeral microVM."""
        p = Path(file_path)
        if not p.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        p_str = priority.value if isinstance(priority, TaskPriority) else str(priority)

        with open(p, "rb") as f:
            files = {"file": (p.name, f, "application/octet-stream")}
            data = {
                "os_profile": profile,
                "timeout_sec": str(timeout_sec),
                "priority": p_str,
            }
            with self._client() as client:
                resp = client.post(
                    f"{self.base_url}/api/v1/sessions/detonate",
                    files=files,
                    data=data,
                    headers=self._headers(),
                )
                resp.raise_for_status()
                res_data = resp.json()

        v_data = res_data.get("verdict") or {}
        verdict = None
        if v_data:
            verdict = VerdictSummary(
                score=v_data.get("score", 0),
                verdict=v_data.get("verdict", "CLEAN"),
                severity=v_data.get("severity", "clean"),
                confidence=v_data.get("confidence", 1.0),
                detected_signatures=v_data.get("detectedSignatures", []),
                mitre_count=len(v_data.get("mitreTechniques", [])),
            )

        return DetonationResult(
            session_id=res_data.get("session_id", ""),
            sample_name=p.name,
            sample_sha256=res_data.get("sample", {}).get("sha256", ""),
            profile=profile,
            status=res_data.get("status", "running"),
            duration_sec=float(res_data.get("durationSec", 0.0)),
            verdict=verdict,
            raw_data=res_data,
        )

    def detonate_url(
        self,
        url: str,
        profile: str = "linux_alpine",
        client_mode: str = "headless_curl",
    ) -> dict[str, Any]:
        """Detonate a suspicious URL inside guest browser."""
        with self._client() as client:
            resp = client.post(
                f"{self.base_url}/api/v1/sessions/detonate_url",
                data={"url": url, "os_profile": profile, "client_mode": client_mode},
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    def get_session_status(self, session_id: str) -> dict[str, Any]:
        """Query live hypervisor state for a detonation session."""
        with self._client() as client:
            resp = client.get(
                f"{self.base_url}/api/v1/sessions/{session_id}/status",
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    def get_report(self, session_id: str, format: str = "json") -> Any:
        """Fetch forensic report in JSON or PDF format."""
        with self._client() as client:
            if format.lower() == "pdf":
                resp = client.get(
                    f"{self.base_url}/api/v1/sessions/{session_id}/report.pdf",
                    headers=self._headers(),
                )
                resp.raise_for_status()
                return resp.content
            else:
                resp = client.get(
                    f"{self.base_url}/api/v1/sessions/{session_id}/report.json",
                    headers=self._headers(),
                )
                resp.raise_for_status()
                return resp.json()

    def search_vault(self, query: str, ioc_type: str = "all", limit: int = 10) -> list[VaultMatch]:
        """Query historical Threat Vault repository."""
        with self._client() as client:
            resp = client.get(
                f"{self.base_url}/api/v1/vault/search",
                params={"q": query, "ioc_type": ioc_type, "limit": limit},
                headers=self._headers(),
            )
            resp.raise_for_status()
            data = resp.json()

        matches: list[VaultMatch] = []
        for item in data.get("matches", []):
            matches.append(
                VaultMatch(
                    session_id=item.get("session_id", ""),
                    sample_name=item.get("sample_name", ""),
                    sample_sha256=item.get("sample_sha256", ""),
                    created_at_iso=item.get("created_at_iso", ""),
                    verdict_score=item.get("verdict_score", 0),
                    verdict_severity=item.get("verdict_severity", "clean"),
                    detected_rat=item.get("detected_rat", ""),
                    ioc_summary=item.get("ioc_summary", {}),
                )
            )
        return matches

    def query_sql(self, session_id: str, sql: str) -> dict[str, Any]:
        """Execute read-only SQL query against DuckDB columnar session database."""
        with self._client() as client:
            resp = client.post(
                f"{self.base_url}/api/v1/sessions/{session_id}/duckdb/query",
                json={"sql": sql},
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    def submit_task(
        self,
        sample_hash: str,
        filename: str = "sample.bin",
        profile: str = "linux_alpine",
        priority: TaskPriority | str = TaskPriority.NORMAL,
        timeout_sec: int = 120,
        custom_options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit a detonation job to the cluster task queue."""
        p_str = priority.value if isinstance(priority, TaskPriority) else str(priority)
        payload = {
            "sample_hash": sample_hash,
            "filename": filename,
            "profile": profile,
            "priority": p_str,
            "timeout_sec": timeout_sec,
            "custom_options": custom_options or {},
        }
        with self._client() as client:
            resp = client.post(
                f"{self.base_url}/api/v1/cluster/tasks",
                json=payload,
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    def list_tasks(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """List active and recent cluster tasks."""
        params: dict[str, Any] = {"limit": limit}
        if status:
            params["status"] = status
        with self._client() as client:
            resp = client.get(
                f"{self.base_url}/api/v1/cluster/tasks",
                params=params,
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    def get_task(self, task_id: str) -> dict[str, Any]:
        """Fetch metadata for a specific task."""
        with self._client() as client:
            resp = client.get(
                f"{self.base_url}/api/v1/cluster/tasks/{task_id}",
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    def cancel_task(self, task_id: str) -> bool:
        """Cancel a pending queued task."""
        with self._client() as client:
            resp = client.delete(
                f"{self.base_url}/api/v1/cluster/tasks/{task_id}",
                headers=self._headers(),
            )
            return resp.status_code == 200

    def detonate(
        self,
        sample_path_or_hash: Path | str,
        profile: str = "linux_alpine",
        timeout_sec: int = 120,
        priority: TaskPriority | str = TaskPriority.NORMAL,
    ) -> DetonationResult | dict[str, Any]:
        """Execute sample either by file upload or queue submission."""
        p = Path(sample_path_or_hash)
        if p.exists() and p.is_file():
            return self.detonate_file(p, profile=profile, priority=priority, timeout_sec=timeout_sec)
        return self.submit_task(
            sample_hash=str(sample_path_or_hash),
            filename=p.name,
            profile=profile,
            priority=priority,
            timeout_sec=timeout_sec,
        )

    def get_session(self, session_id: str) -> dict[str, Any]:
        """Fetch full forensic telemetry and status for an active or completed session."""
        with self._client() as client:
            resp = client.get(
                f"{self.base_url}/api/v1/sessions/{session_id}/report",
                headers=self._headers(),
            )
            if resp.status_code == 200:
                return resp.json()
            resp2 = client.get(
                f"{self.base_url}/api/v1/sessions/{session_id}/status",
                headers=self._headers(),
            )
            resp2.raise_for_status()
            return resp2.json()


class AsyncOpenWareClient:
    """Asynchronous Python client for OpenWare Cluster."""

    def __init__(
        self,
        base_url: str = "http://localhost:8000",
        api_key: str | None = None,
        timeout_sec: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
        client: Any | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_sec = timeout_sec
        self.transport = transport
        self._custom_client = client

    def _client(self) -> Any:
        if self._custom_client is not None:
            class _NoOpAsyncCM:
                def __init__(self, c: Any) -> None:
                    self.c = c
                async def __aenter__(self) -> Any:
                    return self.c
                async def __aexit__(self, *args: Any) -> None:
                    pass
            return _NoOpAsyncCM(self._custom_client)
        return httpx.AsyncClient(transport=self.transport, timeout=self.timeout_sec)

    def _headers(self) -> dict[str, str]:
        headers = {"User-Agent": "OpenWare-Python-SDK/2.3.0"}
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers

    async def get_cluster_status(self) -> ClusterStatus:
        """Fetch current worker count, pre-warmed pool slots, and queue depths asynchronously."""
        async with self._client() as client:
            resp = await client.get(f"{self.base_url}/api/v1/cluster/status", headers=self._headers())
            resp.raise_for_status()
            data = resp.json()
            return ClusterStatus(
                cluster_id=data.get("cluster_id", "cluster_main"),
                status=data.get("status", "healthy"),
                active_workers=data.get("active_workers", 0),
                queue_depths=data.get("queue_depths", {}),
                prewarmed_pools=data.get("prewarmed_pools", []),
                harvester=data.get("harvester", {}),
            )

    async def search_vault(self, query: str, ioc_type: str = "all", limit: int = 10) -> list[VaultMatch]:
        """Query historical Threat Vault repository asynchronously."""
        async with self._client() as client:
            resp = await client.get(
                f"{self.base_url}/api/v1/vault/search",
                params={"q": query, "ioc_type": ioc_type, "limit": limit},
                headers=self._headers(),
            )
            resp.raise_for_status()
            data = resp.json()

        return [
            VaultMatch(
                session_id=item.get("session_id", ""),
                sample_name=item.get("sample_name", ""),
                sample_sha256=item.get("sample_sha256", ""),
                created_at_iso=item.get("created_at_iso", ""),
                verdict_score=item.get("verdict_score", 0),
                verdict_severity=item.get("verdict_severity", "clean"),
                detected_rat=item.get("detected_rat", ""),
                ioc_summary=item.get("ioc_summary", {}),
            )
            for item in data.get("matches", [])
        ]

    async def submit_task(
        self,
        sample_hash: str,
        filename: str = "sample.bin",
        profile: str = "linux_alpine",
        priority: TaskPriority | str = TaskPriority.NORMAL,
        timeout_sec: int = 120,
        custom_options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit a detonation job to the cluster task queue asynchronously."""
        p_str = priority.value if isinstance(priority, TaskPriority) else str(priority)
        payload = {
            "sample_hash": sample_hash,
            "filename": filename,
            "profile": profile,
            "priority": p_str,
            "timeout_sec": timeout_sec,
            "custom_options": custom_options or {},
        }
        async with self._client() as client:
            resp = await client.post(
                f"{self.base_url}/api/v1/cluster/tasks",
                json=payload,
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    async def list_tasks(self, status: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """List active and recent cluster tasks asynchronously."""
        params: dict[str, Any] = {"limit": limit}
        if status:
            params["status"] = status
        async with self._client() as client:
            resp = await client.get(
                f"{self.base_url}/api/v1/cluster/tasks",
                params=params,
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    async def get_task(self, task_id: str) -> dict[str, Any]:
        """Fetch metadata for a specific task asynchronously."""
        async with self._client() as client:
            resp = await client.get(
                f"{self.base_url}/api/v1/cluster/tasks/{task_id}",
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

    async def cancel_task(self, task_id: str) -> bool:
        """Cancel a pending queued task asynchronously."""
        async with self._client() as client:
            resp = await client.delete(
                f"{self.base_url}/api/v1/cluster/tasks/{task_id}",
                headers=self._headers(),
            )
            return resp.status_code == 200

    async def detonate(
        self,
        sample_path_or_hash: Path | str,
        profile: str = "linux_alpine",
        timeout_sec: int = 120,
        priority: TaskPriority | str = TaskPriority.NORMAL,
    ) -> dict[str, Any]:
        """Submit sample hash to the cluster task queue asynchronously."""
        p = Path(sample_path_or_hash)
        return await self.submit_task(
            sample_hash=str(sample_path_or_hash),
            filename=p.name,
            profile=profile,
            priority=priority,
            timeout_sec=timeout_sec,
        )

    async def get_session(self, session_id: str) -> dict[str, Any]:
        """Fetch full forensic telemetry and status for a session asynchronously."""
        async with self._client() as client:
            resp = await client.get(
                f"{self.base_url}/api/v1/sessions/{session_id}/report",
                headers=self._headers(),
            )
            if resp.status_code == 200:
                return resp.json()
            resp2 = await client.get(
                f"{self.base_url}/api/v1/sessions/{session_id}/status",
                headers=self._headers(),
            )
            resp2.raise_for_status()
            return resp2.json()

    async def get_report(self, session_id: str, format: str = "json") -> Any:
        """Fetch forensic report in JSON or PDF format asynchronously."""
        async with self._client() as client:
            if format.lower() == "pdf":
                resp = await client.get(
                    f"{self.base_url}/api/v1/sessions/{session_id}/report.pdf",
                    headers=self._headers(),
                )
                resp.raise_for_status()
                return resp.content
            else:
                resp = await client.get(
                    f"{self.base_url}/api/v1/sessions/{session_id}/report.json",
                    headers=self._headers(),
                )
                resp.raise_for_status()
                return resp.json()

    async def query_sql(self, session_id: str, sql: str) -> dict[str, Any]:
        """Execute read-only SQL query against DuckDB columnar session database asynchronously."""
        async with self._client() as client:
            resp = await client.post(
                f"{self.base_url}/api/v1/sessions/{session_id}/duckdb/query",
                json={"sql": sql},
                headers=self._headers(),
            )
            resp.raise_for_status()
            return resp.json()

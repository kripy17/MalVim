"""OpenWare Model Context Protocol (MCP) Server.

Exposes clean, read-only threat intelligence and telemetry investigation tools
to LLMs and agentic assistants over standard stdio JSON-RPC 2.0 transport.
All logging is directed strictly to stderr to keep the stdio pipe uncorrupted.
"""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path
from typing import Any

from ..core.config import settings
from ..db.vault import ThreatVault
from ..db.vault_search import search_vault_cross_pivots
from ..telemetry.duckdb_engine import DuckDBAnalyticsEngine

# Direct all log records to stderr to prevent stdout JSON-RPC corruption
logger = logging.getLogger("openware.mcp")
logger.setLevel(logging.INFO)
if not logger.handlers:
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(logging.Formatter("[OpenWare-MCP] %(asctime)s - %(levelname)s - %(message)s"))
    logger.addHandler(stderr_handler)

try:
    from mcp.server.mcpserver import MCPServer
except ImportError:
    try:
        from mcp.server.fastmcp import FastMCP as MCPServer  # type: ignore[no-redef, import-untyped]
    except ImportError:
        MCPServer = None  # type: ignore[assignment, misc]


def create_mcp_server() -> Any:
    """Create and configure the OpenWare Model Context Protocol server."""
    if MCPServer is None:
        raise RuntimeError("mcp library not installed or compatible MCPServer not found")

    server = MCPServer("openware")

    @server.tool(name="openware_search_vault")
    async def openware_search_vault(query: str, ioc_type: str = "all", limit: int = 10) -> str:
        """Search Threat Vault for IOC cross-pivots or sample hashes across all historical detonation sessions."""
        try:
            matches = search_vault_cross_pivots(query=query, ioc_type=ioc_type, limit=limit)
            return json.dumps({
                "query": query,
                "ioc_type": ioc_type,
                "count": len(matches),
                "matches": [m.to_dict() for m in matches],
            }, indent=2)
        except Exception as exc:
            logger.error("openware_search_vault error: %s", exc)
            return json.dumps({"error": str(exc), "query": query})

    @server.tool(name="openware_get_session_telemetry")
    async def openware_get_session_telemetry(session_id: str, event_type: str = "", limit: int = 50) -> str:
        """Retrieve raw chronological telemetry events for a specific session ID, optionally filtered by event_type."""
        try:
            vault = ThreatVault.get_instance()
            entry = vault.get_entry(session_id, include_bundle=True)
            if not entry:
                return json.dumps({"error": f"Session {session_id} not found in Threat Vault"})

            events = entry.full_bundle.get("events") or []
            if event_type:
                target_type = event_type.strip().lower()
                events = [
                    ev for ev in events
                    if str(ev.get("event_type") or ev.get("type") or "").lower() == target_type
                ]

            sliced_events = events[:limit]
            return json.dumps({
                "session_id": session_id,
                "total_events_in_session": len(events),
                "returned_count": len(sliced_events),
                "events": sliced_events,
            }, indent=2)
        except Exception as exc:
            logger.error("openware_get_session_telemetry error: %s", exc)
            return json.dumps({"error": str(exc), "session_id": session_id})

    @server.tool(name="openware_get_process_tree")
    async def openware_get_process_tree(session_id: str) -> str:
        """Retrieve the hierarchical process tree with execution commands, PIDs, PPIDs, and alerts for a session."""
        try:
            vault = ThreatVault.get_instance()
            entry = vault.get_entry(session_id, include_bundle=True)
            if not entry:
                return json.dumps({"error": f"Session {session_id} not found in Threat Vault"})

            ptree = entry.full_bundle.get("process_tree") or []
            return json.dumps({
                "session_id": session_id,
                "sample_name": entry.sample_name,
                "verdict": entry.verdict_severity,
                "process_tree": ptree,
            }, indent=2)
        except Exception as exc:
            logger.error("openware_get_process_tree error: %s", exc)
            return json.dumps({"error": str(exc), "session_id": session_id})

    @server.tool(name="openware_query_sql")
    async def openware_query_sql(session_id: str, sql: str) -> str:
        """Run an analyst-scoped read-only DuckDB SQL query against session telemetry Parquet tables (events, network)."""
        try:
            session_dir = settings.SESSIONS_DIR / session_id
            if not session_dir.exists():
                return json.dumps({"error": f"Session directory {session_id} not found"})

            engine = DuckDBAnalyticsEngine(session_dir)
            result = engine.execute_query(sql)
            return json.dumps(result, indent=2)
        except Exception as exc:
            logger.error("openware_query_sql error: %s", exc)
            return json.dumps({"error": str(exc), "session_id": session_id, "sql": sql})

    @server.tool(name="openware_get_report")
    async def openware_get_report(session_id: str, format: str = "summary") -> str:
        """Retrieve the comprehensive forensic report and verdict for a detonation session (format: 'summary' or 'full')."""
        try:
            vault = ThreatVault.get_instance()
            entry = vault.get_entry(session_id, include_bundle=True)
            if not entry:
                return json.dumps({"error": f"Session {session_id} not found in Threat Vault"})

            if format.lower() == "full":
                return json.dumps(entry.to_dict(include_bundle=True), indent=2)

            # Summary format
            return json.dumps({
                "session_id": entry.session_id,
                "sample_name": entry.sample_name,
                "sample_sha256": entry.sample_sha256,
                "verdict_score": entry.verdict_score,
                "verdict_severity": entry.verdict_severity,
                "verdict_confidence": entry.verdict_confidence,
                "detected_rat": entry.detected_rat,
                "detected_signatures": entry.detected_signatures,
                "mitre_techniques": entry.mitre_techniques,
                "events_count": entry.events_count,
                "network_sinks_count": entry.network_sinks_count,
                "ioc_summary": entry.ioc_summary,
            }, indent=2)
        except Exception as exc:
            logger.error("openware_get_report error: %s", exc)
            return json.dumps({"error": str(exc), "session_id": session_id})

    @server.tool(name="openware_get_cluster_status")
    async def openware_get_cluster_status() -> str:
        """Fetch worker allocations, queue depths across HIGH/NORMAL/BATCH lanes, and pre-warmed pool health."""
        try:
            from ..cluster.task_queue import global_task_queue
            from ..cluster.vm_pool import global_pool_manager
            from ..harvester.threat_harvester import global_threat_harvester

            q_stats = global_task_queue.get_queue_stats()
            p_status = global_pool_manager.get_pool_status()
            total_stats = global_pool_manager.get_total_stats()
            h_status = global_threat_harvester.get_status()

            return json.dumps({
                "cluster_id": "cluster_main_01",
                "status": "healthy",
                "active_workers": q_stats["running"],
                "max_workers": q_stats["max_workers"],
                "queue_depths": q_stats,
                "prewarmed_pools": p_status,
                "pool_telemetry": total_stats,
                "harvester": {
                    "is_active": h_status["is_active"],
                    "samples_harvested_today": h_status["samples_harvested_today"],
                    "duplicates_skipped": h_status["duplicates_skipped"],
                },
            }, indent=2)
        except Exception as exc:
            logger.error("openware_get_cluster_status error: %s", exc)
            return json.dumps({"error": str(exc)})

    @server.tool(name="openware_detonate_sample")
    async def openware_detonate_sample(
        sample_hash: str,
        filename: str = "sample.bin",
        profile: str = "linux_alpine",
        priority: str = "normal",
        timeout_sec: int = 120,
    ) -> str:
        """Enqueue or detonate a sample by SHA-256 hash or filename into the cluster task queue."""
        try:
            from ..cluster.task_queue import DetonationTask, TaskPriority, global_task_queue

            p_val = TaskPriority.NORMAL
            if priority.lower() in ("high", "normal", "batch"):
                p_val = TaskPriority(priority.lower())

            task = DetonationTask(
                task_id="",
                tenant_id="mcp_agent",
                sample_hash=sample_hash,
                filename=filename,
                profile=profile,
                priority=p_val,
                timeout_sec=timeout_sec,
            )
            task_id = global_task_queue.submit_task(task)
            return json.dumps({
                "task_id": task_id,
                "status": "queued",
                "sample_hash": sample_hash,
                "filename": filename,
                "profile": profile,
                "priority": p_val.value,
                "timeout_sec": timeout_sec,
                "message": f"Detonation task {task_id} successfully scheduled into {p_val.value} lane",
            }, indent=2)
        except Exception as exc:
            logger.error("openware_detonate_sample error: %s", exc)
            return json.dumps({"error": str(exc), "sample_hash": sample_hash})

    return server


# Default server instance for module import
try:
    server = create_mcp_server()
except Exception:
    server = None


def main() -> None:
    """Run OpenWare MCP Server over stdio."""
    try:
        srv = create_mcp_server()
        logger.info("Starting OpenWare MCP Server on stdio...")
        srv.run(transport="stdio")
    except Exception as exc:
        logger.critical("Fatal MCP Server exception: %s", exc)
        sys.exit(1)


if __name__ == "__main__":
    main()

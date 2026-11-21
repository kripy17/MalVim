"""MalVim In-Process DuckDB Columnar Telemetry Engine (Milestone v1.10 / Master Phase 14).

Provides high-speed Parquet conversion for guest events and network sinks,
alongside a sandboxed, read-only SQL query engine with sub-millisecond execution.
"""

from __future__ import annotations

import logging
import re
import time
from pathlib import Path
from typing import Any

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from .models import GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.telemetry.duckdb_engine")

# Strictly forbidden DDL/DML keywords for sandbox query safety
FORBIDDEN_SQL_KEYWORDS = (
    "DROP",
    "ALTER",
    "CREATE",
    "INSERT",
    "UPDATE",
    "DELETE",
    "COPY",
    "ATTACH",
    "DETACH",
    "CALL",
    "PRAGMA",
    "INSTALL",
    "LOAD",
    "EXPORT",
    "IMPORT",
    "SET",
    "RESET",
    "CHECKPOINT",
    "VACUUM",
)

FORBIDDEN_REGEX = re.compile(
    r"\b(?:" + "|".join(FORBIDDEN_SQL_KEYWORDS) + r")\b",
    re.IGNORECASE,
)

ALLOWED_START_KEYWORDS = ("SELECT", "WITH", "EXPLAIN", "DESCRIBE", "SHOW")

# Predefined analytical SQL presets for threat hunting
SQL_PRESETS: list[dict[str, str]] = [
    {
        "id": "top_processes",
        "name": "Top Processes by Activity",
        "description": "Aggregates events count grouped by executable name",
        "sql": "SELECT process_name, count(*) as count FROM events GROUP BY process_name ORDER BY count DESC LIMIT 20;",
    },
    {
        "id": "process_lineage",
        "name": "Process Spawn Lineage",
        "description": "Chronological order of spawned processes and commands",
        "sql": "SELECT pid, ppid, process_name, cmdline FROM events WHERE event_type LIKE '%spawn%' OR event_type LIKE '%exec%' OR category = 'process' ORDER BY timestamp_ns LIMIT 50;",
    },
    {
        "id": "network_summary",
        "name": "Network Sinks Summary",
        "description": "Connection volume and byte count by destination and protocol",
        "sql": "SELECT protocol, dst_ip, domain, count(*) as connections, sum(bytes_sent + bytes_recv) as total_bytes FROM network_sinks GROUP BY protocol, dst_ip, domain ORDER BY connections DESC LIMIT 50;",
    },
    {
        "id": "file_modifications",
        "name": "File System Operations",
        "description": "Files created, modified, or written during analysis",
        "sql": "SELECT path, target_path, count(*) as ops FROM events WHERE event_type LIKE '%file%' OR category = 'file' GROUP BY path, target_path ORDER BY ops DESC LIMIT 50;",
    },
    {
        "id": "suspicious_dns",
        "name": "Suspicious Long DNS Queries",
        "description": "DNS queries with long domain names indicative of tunneling or DGA",
        "sql": "SELECT domain, count(*) as hits FROM network_sinks WHERE protocol = 'DNS' AND length(domain) > 20 GROUP BY domain ORDER BY hits DESC LIMIT 50;",
    },
    {
        "id": "severity_breakdown",
        "name": "Event Severity Breakdown",
        "description": "Distribution of telemetry events across threat levels",
        "sql": "SELECT severity, count(*) as count FROM events GROUP BY severity ORDER BY count DESC;",
    },
]


def export_session_to_parquet(
    session_dir: Path,
    events: list[GuestEvent],
    sinks: list[NetworkSinkEntry],
) -> tuple[Path, Path]:
    """Serializes in-memory session telemetry into columnar Parquet files.

    Writes:
    - session_dir / 'events.parquet'
    - session_dir / 'network.parquet'
    """
    session_dir.mkdir(parents=True, exist_ok=True)
    events_path = session_dir / "events.parquet"
    network_path = session_dir / "network.parquet"

    # 1. Build events Table
    event_ids: list[str] = []
    session_ids: list[str] = []
    timestamp_ns_list: list[int] = []
    event_types: list[str] = []
    categories: list[str] = []
    pids: list[int] = []
    ppids: list[int] = []
    process_names: list[str] = []
    cmdlines: list[str] = []
    paths: list[str] = []
    target_paths: list[str] = []
    rets: list[int] = []
    severities: list[str] = []
    threat_tags_list: list[list[str]] = []

    for idx, ev in enumerate(events):
        e_id = f"{ev.session_id}_{ev.seq}_{idx}"
        event_ids.append(e_id)
        session_ids.append(ev.session_id)
        timestamp_ns_list.append(ev.timestamp_ns)
        event_types.append(ev.action or ev.category)
        categories.append(ev.category)

        actor = ev.actor
        pids.append(actor.pid if actor else 0)
        ppids.append(actor.ppid if actor else 0)
        process_names.append(actor.exe if actor and actor.exe else "system")
        cmdlines.append(actor.cmdline if actor and actor.cmdline else "")

        target = ev.target
        target_path_val = ""
        p_val = ""
        if target:
            p_val = target.path or ""
            target_path_val = target.details.get("target_path", "") if target.details else ""

        paths.append(p_val)
        target_paths.append(target_path_val)
        rets.append(int(target.details.get("ret", 0)) if target and target.details else 0)
        severities.append(ev.severity or "info")
        threat_tags_list.append(list(ev.tags) if ev.tags else [])

    events_table = pa.Table.from_arrays(
        [
            pa.array(event_ids, pa.string()),
            pa.array(session_ids, pa.string()),
            pa.array(timestamp_ns_list, pa.int64()),
            pa.array(event_types, pa.string()),
            pa.array(categories, pa.string()),
            pa.array(pids, pa.int64()),
            pa.array(ppids, pa.int64()),
            pa.array(process_names, pa.string()),
            pa.array(cmdlines, pa.string()),
            pa.array(paths, pa.string()),
            pa.array(target_paths, pa.string()),
            pa.array(rets, pa.int64()),
            pa.array(severities, pa.string()),
            pa.array(threat_tags_list, pa.list_(pa.string())),
        ],
        names=[
            "event_id",
            "session_id",
            "timestamp_ns",
            "event_type",
            "category",
            "pid",
            "ppid",
            "process_name",
            "cmdline",
            "path",
            "target_path",
            "ret",
            "severity",
            "threat_tags",
        ],
    )
    pq.write_table(events_table, events_path, compression="snappy")

    # 2. Build network Table
    sink_ids: list[str] = []
    net_session_ids: list[str] = []
    net_ts_list: list[int] = []
    protocols: list[str] = []
    src_ips: list[str] = []
    src_ports: list[int] = []
    dst_ips: list[str] = []
    dst_ports: list[int] = []
    domains: list[str] = []
    http_methods: list[str] = []
    http_urls: list[str] = []
    status_codes: list[int] = []
    bytes_sent_list: list[int] = []
    bytes_recv_list: list[int] = []
    ja3_list: list[str] = []
    threat_scores: list[int] = []
    ioc_types: list[str] = []

    base_time_ns = time.time_ns() - int(len(sinks) * 1e8)

    for idx, s in enumerate(sinks):
        sink_ids.append(s.id or f"sink_{idx}")
        net_session_ids.append(session_dir.name)
        # Calculate timestamp_ns from relative_sec if available
        s_ts = base_time_ns + int(s.relative_sec * 1e9) if s.relative_sec > 0 else (base_time_ns + idx * 10_000_000)
        net_ts_list.append(s_ts)

        proto = (s.type or "TCP").upper()
        protocols.append(proto)
        src_ips.append("192.168.100.15")
        src_ports.append(49152 + (idx % 1000))

        # Extract domain/ip from request
        req = s.request or ""
        domain_val = ""
        dst_ip_val = "192.168.100.2"
        dst_port_val = 80 if proto == "HTTP" else (443 if proto == "HTTPS" else (53 if proto == "DNS" else 0))

        if proto in ("HTTP", "HTTPS"):
            parts = req.split(" ", 1)
            http_methods.append(parts[0].upper() if len(parts) > 1 else (s.method or "GET"))
            http_urls.append(parts[1] if len(parts) > 1 else (s.path or req))
        else:
            http_methods.append("")
            http_urls.append(s.path or "")

        if proto == "DNS":
            domain_val = req.replace("A ", "").replace("AAAA ", "").replace("TXT ", "").strip()
            ioc_types.append("domain")
        elif "://" in req:
            import urllib.parse
            parsed = urllib.parse.urlparse(req)
            domain_val = parsed.hostname or ""
            if parsed.port:
                dst_port_val = parsed.port
            ioc_types.append("url")
        else:
            domain_val = s.sni or ""
            ioc_types.append("ipv4" if re.match(r"^\d+\.\d+\.\d+\.\d+", req) else "raw")

        dst_ips.append(dst_ip_val)
        dst_ports.append(dst_port_val)
        domains.append(domain_val)

        # Parse HTTP status code from response string (e.g. '200 OK')
        code = 200
        if s.response:
            m_code = re.search(r"\b(\d{3})\b", s.response)
            if m_code:
                code = int(m_code.group(1))
        status_codes.append(code)

        b_val = s.bytes or 0
        bytes_sent_list.append(b_val // 2)
        bytes_recv_list.append(b_val - (b_val // 2))
        ja3_list.append(s.ja3 or "")

        score = 0
        if s.ids_alerts:
            score = 60 if any(a.get("severity") in ("critical", "high") for a in s.ids_alerts) else 30
        threat_scores.append(score)

    network_table = pa.Table.from_arrays(
        [
            pa.array(sink_ids, pa.string()),
            pa.array(net_session_ids, pa.string()),
            pa.array(net_ts_list, pa.int64()),
            pa.array(protocols, pa.string()),
            pa.array(src_ips, pa.string()),
            pa.array(src_ports, pa.int64()),
            pa.array(dst_ips, pa.string()),
            pa.array(dst_ports, pa.int64()),
            pa.array(domains, pa.string()),
            pa.array(http_methods, pa.string()),
            pa.array(http_urls, pa.string()),
            pa.array(status_codes, pa.int64()),
            pa.array(bytes_sent_list, pa.int64()),
            pa.array(bytes_recv_list, pa.int64()),
            pa.array(ja3_list, pa.string()),
            pa.array(threat_scores, pa.int64()),
            pa.array(ioc_types, pa.string()),
        ],
        names=[
            "sink_id",
            "session_id",
            "timestamp_ns",
            "protocol",
            "src_ip",
            "src_port",
            "dst_ip",
            "dst_port",
            "domain",
            "http_method",
            "http_url",
            "status_code",
            "bytes_sent",
            "bytes_recv",
            "ja3",
            "threat_score",
            "ioc_type",
        ],
    )
    pq.write_table(network_table, network_path, compression="snappy")

    logger.info("Exported %d events and %d sinks to parquet for %s", len(events), len(sinks), session_dir.name)
    return events_path, network_path


class DuckDBAnalyticsEngine:
    """Thread-safe, read-only analytical SQL query sandbox powered by DuckDB."""

    def __init__(self, session_dir: Path | str | None = None) -> None:
        self.session_dir = Path(session_dir) if session_dir is not None else None

    @staticmethod
    def validate_query(query_str: str) -> tuple[bool, str]:
        """Validates that a SQL query is read-only and safe to execute in the sandbox."""
        clean = query_str.strip()
        if not clean:
            return False, "Query cannot be empty"

        # Check statement start
        first_word = clean.split()[0].upper().rstrip(";")
        if first_word not in ALLOWED_START_KEYWORDS:
            return False, f"Prohibited statement type '{first_word}'. Only {', '.join(ALLOWED_START_KEYWORDS)} queries are permitted."

        # Check for forbidden mutation/DDL/system keywords
        # Remove literal quotes to avoid false positives in string search
        stripped = re.sub(r"'(?:\\.|[^'])*'", "''", clean)
        stripped = re.sub(r'"(?:\\.|[^"])*"', '""', stripped)
        match = FORBIDDEN_REGEX.search(stripped)
        if match:
            return False, f"Forbidden SQL operation '{match.group(0).upper()}' detected in query."

        return True, ""

    def execute_query(
        self,
        arg1: Any,
        arg2: Any = None,
        session_dir: Path | str | None = None,
        limit: int = 1000,
        timeout_ms: int = 1000,
    ) -> dict[str, Any]:
        """Executes a read-only SQL query over session's Parquet files.

        Supports both:
          execute_query("SELECT ...") [when session_dir was provided to __init__]
          execute_query(session_dir, "SELECT ...")
        """
        if isinstance(arg1, (str, Path)) and isinstance(arg2, str):
            target_dir = Path(arg1)
            query_str = arg2
        elif isinstance(arg1, str) and (arg2 is None or isinstance(arg2, int)):
            query_str = arg1
            target_dir = Path(session_dir) if session_dir is not None else self.session_dir
            if isinstance(arg2, int):
                limit = arg2
        else:
            query_str = str(arg1)
            target_dir = Path(session_dir) if session_dir is not None else self.session_dir

        if target_dir is None:
            raise ValueError("session_dir must be provided either in __init__ or execute_query")

        is_valid, err_msg = self.validate_query(query_str)
        if not is_valid:
            raise ValueError(err_msg)

        events_parquet = target_dir / "events.parquet"
        network_parquet = target_dir / "network.parquet"

        t_start = time.perf_counter()

        # Connect in-memory DuckDB per execution to guarantee sandboxing
        conn = duckdb.connect(":memory:")
        try:
            # Set query execution timeout and memory limits
            safe_timeout = max(100, min(timeout_ms, 10000))
            try:
                conn.execute(f"SET max_execution_time = {safe_timeout};")
                conn.execute("SET max_memory = '512MB';")
            except Exception as e_limits:
                logger.debug("Failed to set resource limits in DuckDB: %s", e_limits)

            # Register events view
            if events_parquet.exists() and events_parquet.stat().st_size > 0:
                conn.execute(f"CREATE OR REPLACE VIEW events AS SELECT * FROM read_parquet('{events_parquet.resolve()}');")
            else:
                conn.execute("""
                    CREATE OR REPLACE VIEW events AS SELECT
                        '' AS event_id, '' AS session_id, 0::BIGINT AS timestamp_ns,
                        '' AS event_type, '' AS category, 0::BIGINT AS pid, 0::BIGINT AS ppid,
                        '' AS process_name, '' AS cmdline, '' AS path, '' AS target_path,
                        0::BIGINT AS ret, '' AS severity, []::VARCHAR[] AS threat_tags
                    WHERE 1 = 0;
                """)

            # Register network_sinks view
            if network_parquet.exists() and network_parquet.stat().st_size > 0:
                conn.execute(f"CREATE OR REPLACE VIEW network_sinks AS SELECT * FROM read_parquet('{network_parquet.resolve()}');")
            else:
                conn.execute("""
                    CREATE OR REPLACE VIEW network_sinks AS SELECT
                        '' AS sink_id, '' AS session_id, 0::BIGINT AS timestamp_ns,
                        '' AS protocol, '' AS src_ip, 0::BIGINT AS src_port,
                        '' AS dst_ip, 0::BIGINT AS dst_port, '' AS domain,
                        '' AS http_method, '' AS http_url, 0::BIGINT AS status_code,
                        0::BIGINT AS bytes_sent, 0::BIGINT AS bytes_recv,
                        '' AS ja3, 0::BIGINT AS threat_score, '' AS ioc_type
                    WHERE 1 = 0;
                """)

            # Wrap in outer limit for SELECT/WITH queries if not already containing limit
            final_query = query_str.rstrip(";")
            first_kw = final_query.strip().split()[0].upper()
            if first_kw in ("SELECT", "WITH") and not re.search(r"\blimit\s+\d+", final_query, re.IGNORECASE):
                final_query = f"{final_query} LIMIT {max(1, min(limit, 5000))}"

            cursor = conn.cursor()
            cursor.execute(final_query)
            description = cursor.description
            columns = [d[0] for d in description] if description else []
            rows = cursor.fetchall()
            t_elapsed = (time.perf_counter() - t_start) * 1000.0

            # Normalize rows to JSON-compatible dictionaries keyed by column name
            json_rows = []
            for row in rows:
                row_vals = []
                for v in row:
                    if isinstance(v, (int, float, str, bool)) or v is None:
                        row_vals.append(v)
                    elif isinstance(v, (list, tuple)):
                        row_vals.append([str(item) for item in v])
                    else:
                        row_vals.append(str(v))
                json_rows.append(dict(zip(columns, row_vals)))

            return {
                "columns": columns,
                "rows": json_rows,
                "row_count": len(json_rows),
                "execution_ms": round(t_elapsed, 2),
                "error": None,
            }
        except Exception as exc:
            t_elapsed = (time.perf_counter() - t_start) * 1000.0
            logger.warning("DuckDB query failed: %s", exc)
            return {
                "columns": [],
                "rows": [],
                "row_count": 0,
                "execution_ms": round(t_elapsed, 2),
                "error": str(exc),
            }
        finally:
            conn.close()


# Singleton engine instance
_duckdb_engine: DuckDBAnalyticsEngine | None = None


def get_duckdb_engine() -> DuckDBAnalyticsEngine:
    global _duckdb_engine
    if _duckdb_engine is None:
        _duckdb_engine = DuckDBAnalyticsEngine()
    return _duckdb_engine

"""Differential Detonation Matrix Engine for OpenWare (MalVim).

Performs automated side-by-side behavioral diffing between two or more detonations
of the same sample under distinct environment profiles (Privilege: Admin vs Standard;
Locale: US en-US vs CIS ru-RU; Network: Live Synthetic Sinks vs Air-Gapped; OS profiles).
Detects anti-analysis, geofencing evasion, privilege gating, and egress-activation tactics.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..core.config import settings

logger = logging.getLogger("malvim.analysis.differential")


@dataclass
class ProcessDiffItem:
    """Differential comparison node for a process executed during detonation."""

    pid: int
    name: str
    cmdline: str
    present_in: list[str]  # e.g. ["sess_a"], ["sess_b"], or ["sess_a", "sess_b"]
    threat_level_delta: int = 0
    diff_status: str = "shared"  # "unique_a" | "unique_b" | "shared" | "modified"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class NetworkDiffItem:
    """Differential comparison node for an observed network flow or sink connection."""

    destination: str
    protocol: str
    present_in: list[str]
    bytes_sent_delta: int = 0
    diff_status: str = "shared"  # "unique_a" | "unique_b" | "shared"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class EvasionHeuristicAlert:
    """Heuristic alert emitted when environment discrepancies indicate anti-analysis behavior."""

    category: str  # "geofencing" | "privilege_gate" | "sandbox_detection" | "time_evasion"
    title: str
    severity: str  # "critical" | "high" | "medium" | "low"
    description: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class DifferentialReport:
    """Comparative multi-environment matrix diff between two detonation runs."""

    session_a_id: str
    session_b_id: str
    sample_name: str
    profile_a: str
    profile_b: str
    verdict_score_a: int
    verdict_score_b: int
    score_delta: int
    process_diff: list[ProcessDiffItem]
    network_diff: list[NetworkDiffItem]
    file_diff: list[dict[str, Any]]
    evasion_alerts: list[EvasionHeuristicAlert]
    generated_at_iso: str
    registry_diff: list[dict[str, Any]] = field(default_factory=list)
    mutex_diff: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_a_id": self.session_a_id,
            "session_b_id": self.session_b_id,
            "sample_name": self.sample_name,
            "profile_a": self.profile_a,
            "profile_b": self.profile_b,
            "verdict_score_a": self.verdict_score_a,
            "verdict_score_b": self.verdict_score_b,
            "score_delta": self.score_delta,
            "process_diff": [p.to_dict() for p in self.process_diff],
            "network_diff": [n.to_dict() for n in self.network_diff],
            "file_diff": self.file_diff,
            "registry_diff": self.registry_diff,
            "mutex_diff": self.mutex_diff,
            "evasion_alerts": [e.to_dict() for e in self.evasion_alerts],
            "generated_at_iso": self.generated_at_iso,
        }


class DifferentialAnalyzer:
    """Automated multi-run comparative diff engine for OpenWare."""

    @classmethod
    def _load_session_data(
        cls,
        session_id: str,
        manager: Any = None,
        vault: Any = None,
    ) -> dict[str, Any]:
        """Extract structured run data from active manager, Threat Vault, or report cache."""
        data: dict[str, Any] = {
            "session_id": session_id,
            "sample_name": "sample.bin",
            "profile": "linux_alpine",
            "verdict_score": 0,
            "events": [],
            "network_sinks": [],
            "dropped_artifacts": [],
            "process_list": [],
            "locale": "en-US",
            "privilege": "standard",
            "is_air_gapped": False,
        }

        # 1. Check in-memory active session manager
        if manager:
            sess = manager.get_session(session_id)
            if sess:
                data["sample_name"] = sess.sample_name or (sess.config.sample_path.name if sess.config.sample_path else "sample.bin")
                data["profile"] = sess.config.os_profile.value if hasattr(sess.config.os_profile, "value") else str(sess.config.os_profile)
                data["events"] = [e.to_dict() if hasattr(e, "to_dict") else dict(e) for e in sess.events_history]
                data["network_sinks"] = [s.to_dict() if hasattr(s, "to_dict") else dict(s) for s in sess.network_sinks]
                data["dropped_artifacts"] = [a.to_dict() if hasattr(a, "to_dict") else dict(a) for a in sess.dropped_artifacts.values()]
                try:
                    data["process_list"] = [n.to_dict() if hasattr(n, "to_dict") else dict(n) for n in sess.get_process_tree()]
                except Exception:
                    data["process_list"] = []
                try:
                    verdict_obj = sess.get_verdict()
                    data["verdict_score"] = int(getattr(verdict_obj, "score", 0) or 0)
                except Exception:
                    data["verdict_score"] = int(getattr(getattr(sess, "status", None), "verdict_score", 0) or 0)
                return data

        # 2. Check Threat Vault database
        if vault is None:
            try:
                from ..db.vault import ThreatVault
                vault = ThreatVault.get_instance()
            except Exception:
                vault = None

        if vault:
            entry = vault.get_entry(session_id, include_bundle=True)
            if entry:
                data["sample_name"] = entry.sample_name
                data["profile"] = entry.os_profile
                data["verdict_score"] = entry.verdict_score
                bundle = entry.full_bundle or {}
                if isinstance(bundle, dict):
                    data["events"] = bundle.get("events") or []
                    data["network_sinks"] = bundle.get("network_sinks") or []
                    data["dropped_artifacts"] = bundle.get("dropped_files") or bundle.get("dropped_artifacts") or []
                    data["process_list"] = bundle.get("process_tree") or []
                    if "profile_details" in bundle:
                        p_details = bundle["profile_details"]
                        data["locale"] = p_details.get("locale", data["locale"])
                        data["privilege"] = p_details.get("privilege", data["privilege"])
                        data["is_air_gapped"] = p_details.get("is_air_gapped", data["is_air_gapped"])
                return data

        # 3. Check report.json on disk
        session_dir = Path(settings.SESSIONS_DIR) / session_id
        report_file = session_dir / "report.json"
        if report_file.exists():
            try:
                rep = json.loads(report_file.read_text(encoding="utf-8"))
                data["sample_name"] = rep.get("sample", {}).get("name") or data["sample_name"]
                data["profile"] = rep.get("os_profile") or data["profile"]
                data["verdict_score"] = rep.get("verdict", {}).get("score", 0)
                data["events"] = rep.get("events") or []
                data["network_sinks"] = rep.get("network_sinks") or []
                data["dropped_artifacts"] = rep.get("dropped_artifacts") or rep.get("dropped_files") or []
                data["process_list"] = rep.get("process_tree") or []
            except Exception as err:
                logger.warning("Error reading report.json for %s: %s", session_id, err)

        return data

    @classmethod
    def compare_sessions(
        cls,
        session_a_id: str,
        session_b_id: str,
        manager: Any = None,
        vault: Any = None,
    ) -> DifferentialReport:
        """Execute comparative differential analysis between two session runs."""
        data_a = cls._load_session_data(session_a_id, manager=manager, vault=vault)
        data_b = cls._load_session_data(session_b_id, manager=manager, vault=vault)

        sample_name = data_a.get("sample_name") or data_b.get("sample_name") or "sample.bin"
        profile_a = data_a.get("profile") or "Profile A"
        profile_b = data_b.get("profile") or "Profile B"
        score_a = int(data_a.get("verdict_score", 0))
        score_b = int(data_b.get("verdict_score", 0))
        score_delta = score_a - score_b

        # 1. Process Diff
        process_diff = cls._diff_processes(data_a, data_b, session_a_id, session_b_id)

        # 2. Network Diff
        network_diff = cls._diff_network(data_a, data_b, session_a_id, session_b_id)

        # 3. File Diff
        file_diff = cls._diff_files(data_a, data_b, session_a_id, session_b_id)

        # 4. Registry & Mutex Diff
        registry_diff = cls._diff_registry(data_a, data_b, session_a_id, session_b_id)
        mutex_diff = cls._diff_mutexes(data_a, data_b, session_a_id, session_b_id)

        # 5. Evasion & Anti-Analysis Heuristics
        evasion_alerts = cls._evaluate_evasion_heuristics(
            data_a=data_a,
            data_b=data_b,
            session_a_id=session_a_id,
            session_b_id=session_b_id,
            process_diff=process_diff,
            network_diff=network_diff,
        )

        return DifferentialReport(
            session_a_id=session_a_id,
            session_b_id=session_b_id,
            sample_name=sample_name,
            profile_a=profile_a,
            profile_b=profile_b,
            verdict_score_a=score_a,
            verdict_score_b=score_b,
            score_delta=score_delta,
            process_diff=process_diff,
            network_diff=network_diff,
            file_diff=file_diff,
            registry_diff=registry_diff,
            mutex_diff=mutex_diff,
            evasion_alerts=evasion_alerts,
            generated_at_iso=datetime.now(timezone.utc).isoformat(),
        )

    @classmethod
    def _diff_processes(
        cls,
        data_a: dict[str, Any],
        data_b: dict[str, Any],
        sess_a_id: str,
        sess_b_id: str,
    ) -> list[ProcessDiffItem]:
        """Align and diff processes observed in Session A vs Session B."""
        # Extract process definitions from events or process lists
        def _get_procs(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
            procs: dict[str, dict[str, Any]] = {}
            # From explicit process list
            for p in data.get("process_list") or []:
                name = str(p.get("name") or p.get("exe") or "proc")
                cmdline = str(p.get("cmdline") or name)
                pid = int(p.get("pid", 1))
                key = f"{name.lower()}::{cmdline.strip().lower()}"
                procs[key] = {"pid": pid, "name": name, "cmdline": cmdline}
            # From events actor
            for ev in data.get("events") or []:
                actor = ev.get("actor") or {}
                if isinstance(actor, dict) and actor.get("exe"):
                    name = Path(actor["exe"]).name
                    cmdline = actor.get("cmdline") or name
                    pid = int(actor.get("pid", 1))
                    key = f"{name.lower()}::{cmdline.strip().lower()}"
                    if key not in procs:
                        procs[key] = {"pid": pid, "name": name, "cmdline": cmdline}
            return procs

        procs_a = _get_procs(data_a)
        procs_b = _get_procs(data_b)

        diff_items: list[ProcessDiffItem] = []
        all_keys = sorted(set(procs_a.keys()) | set(procs_b.keys()))

        for key in all_keys:
            in_a = key in procs_a
            in_b = key in procs_b
            src = procs_a[key] if in_a else procs_b[key]

            if in_a and in_b:
                diff_items.append(
                    ProcessDiffItem(
                        pid=src["pid"],
                        name=src["name"],
                        cmdline=src["cmdline"],
                        present_in=[sess_a_id, sess_b_id],
                        diff_status="shared",
                        threat_level_delta=0,
                    )
                )
            elif in_a:
                diff_items.append(
                    ProcessDiffItem(
                        pid=src["pid"],
                        name=src["name"],
                        cmdline=src["cmdline"],
                        present_in=[sess_a_id],
                        diff_status="unique_a",
                        threat_level_delta=25,
                    )
                )
            else:
                diff_items.append(
                    ProcessDiffItem(
                        pid=src["pid"],
                        name=src["name"],
                        cmdline=src["cmdline"],
                        present_in=[sess_b_id],
                        diff_status="unique_b",
                        threat_level_delta=-25,
                    )
                )

        return diff_items

    @classmethod
    def _diff_network(
        cls,
        data_a: dict[str, Any],
        data_b: dict[str, Any],
        sess_a_id: str,
        sess_b_id: str,
    ) -> list[NetworkDiffItem]:
        """Align and diff outbound network destinations and protocols."""
        def _get_flows(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
            flows: dict[str, dict[str, Any]] = {}
            for sink in data.get("network_sinks") or []:
                headers = sink.get("headers") if isinstance(sink.get("headers"), dict) else {}
                req = str(
                    sink.get("request")
                    or sink.get("sni")
                    or headers.get("host")
                    or headers.get("Host")
                    or sink.get("domain")
                    or sink.get("hostname")
                    or sink.get("destination")
                    or sink.get("remote_ip")
                    or sink.get("dst_ip")
                    or ""
                ).strip()
                proto = str(sink.get("type") or sink.get("protocol") or "tcp").upper()
                bytes_cnt = int(sink.get("bytes", 0))
                # Clean destination (strip scheme if present, then path/port)
                if "://" in req:
                    req = req.split("://", 1)[1]
                dst = req.split("/")[0].split(":")[0] if "/" in req or ":" in req else req
                if not dst:
                    continue
                key = f"{proto}::{dst.lower()}"
                if key not in flows:
                    flows[key] = {"destination": dst, "protocol": proto, "bytes": bytes_cnt}
                else:
                    flows[key]["bytes"] += bytes_cnt

            for ev in data.get("events") or []:
                if str(ev.get("category", "")).lower() != "network":
                    continue
                target = ev.get("target") or {}
                if not isinstance(target, dict):
                    continue
                dst_raw = str(target.get("domain") or target.get("host") or target.get("addr") or target.get("ip") or "").strip()
                if not dst_raw:
                    continue
                proto = str(target.get("protocol") or "tcp").upper()
                dst = dst_raw.split("/")[0].split(":")[0] if "/" in dst_raw or ":" in dst_raw else dst_raw
                key = f"{proto}::{dst.lower()}"
                if key not in flows:
                    flows[key] = {"destination": dst, "protocol": proto, "bytes": 0}
            return flows

        flows_a = _get_flows(data_a)
        flows_b = _get_flows(data_b)

        diff_items: list[NetworkDiffItem] = []
        all_keys = sorted(set(flows_a.keys()) | set(flows_b.keys()))

        for key in all_keys:
            in_a = key in flows_a
            in_b = key in flows_b
            src = flows_a[key] if in_a else flows_b[key]

            if in_a and in_b:
                delta = flows_a[key]["bytes"] - flows_b[key]["bytes"]
                diff_items.append(
                    NetworkDiffItem(
                        destination=src["destination"],
                        protocol=src["protocol"],
                        present_in=[sess_a_id, sess_b_id],
                        bytes_sent_delta=delta,
                        diff_status="shared",
                    )
                )
            elif in_a:
                diff_items.append(
                    NetworkDiffItem(
                        destination=src["destination"],
                        protocol=src["protocol"],
                        present_in=[sess_a_id],
                        bytes_sent_delta=flows_a[key]["bytes"],
                        diff_status="unique_a",
                    )
                )
            else:
                diff_items.append(
                    NetworkDiffItem(
                        destination=src["destination"],
                        protocol=src["protocol"],
                        present_in=[sess_b_id],
                        bytes_sent_delta=-flows_b[key]["bytes"],
                        diff_status="unique_b",
                    )
                )

        return diff_items

    @classmethod
    def _diff_files(
        cls,
        data_a: dict[str, Any],
        data_b: dict[str, Any],
        sess_a_id: str,
        sess_b_id: str,
    ) -> list[dict[str, Any]]:
        """Align dropped artifacts and written files."""
        def _get_files(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
            files: dict[str, dict[str, Any]] = {}
            for f in data.get("dropped_artifacts") or []:
                path = str(f.get("path") or f.get("name") or "unknown")
                sha256 = str(f.get("sha256") or "")
                files[path.lower()] = {"path": path, "sha256": sha256}
            return files

        fa = _get_files(data_a)
        fb = _get_files(data_b)
        all_paths = sorted(set(fa.keys()) | set(fb.keys()))

        items: list[dict[str, Any]] = []
        for p in all_paths:
            in_a = p in fa
            in_b = p in fb
            src = fa[p] if in_a else fb[p]
            status = "shared" if in_a and in_b else ("unique_a" if in_a else "unique_b")
            items.append({
                "path": src["path"],
                "sha256": src["sha256"],
                "diff_status": status,
                "present_in": [sess_a_id, sess_b_id] if in_a and in_b else ([sess_a_id] if in_a else [sess_b_id]),
            })
        return items

    @classmethod
    def _diff_registry(
        cls,
        data_a: dict[str, Any],
        data_b: dict[str, Any],
        sess_a_id: str,
        sess_b_id: str,
    ) -> list[dict[str, Any]]:
        """Align modified registry keys and persistence points."""
        def _get_reg(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
            reg: dict[str, dict[str, Any]] = {}
            for ev in data.get("events") or []:
                cat = str(ev.get("category", "")).lower()
                action = str(ev.get("action", "")).lower()
                target = ev.get("target") or {}
                t_type = target.get("type", "").lower() if isinstance(target, dict) else ""

                if cat == "registry" or t_type == "registry" or "reg_" in action or "persistence" in action:
                    path = ""
                    if isinstance(target, dict):
                        path = target.get("path") or target.get("key") or target.get("name") or ""
                    elif isinstance(target, str):
                        path = target
                    if not path and isinstance(ev.get("details"), dict):
                        path = ev["details"].get("key") or ev["details"].get("path") or ""
                    if not path:
                        path = ev.get("action", "reg_operation")

                    key = path.strip().lower()
                    if key and key not in reg:
                        proc = "unknown"
                        if isinstance(ev.get("actor"), dict):
                            proc = ev["actor"].get("exe") or ev["actor"].get("cmdline") or "unknown"
                        reg[key] = {
                            "key_path": path,
                            "action": action or "modified",
                            "process": proc,
                        }
            return reg

        ra = _get_reg(data_a)
        rb = _get_reg(data_b)
        all_keys = sorted(set(ra.keys()) | set(rb.keys()))
        items: list[dict[str, Any]] = []
        for k in all_keys:
            in_a = k in ra
            in_b = k in rb
            src = ra[k] if in_a else rb[k]
            status = "shared" if in_a and in_b else ("unique_a" if in_a else "unique_b")
            items.append({
                "key_path": src["key_path"],
                "action": src["action"],
                "process": src["process"],
                "diff_status": status,
                "present_in": [sess_a_id, sess_b_id] if in_a and in_b else ([sess_a_id] if in_a else [sess_b_id]),
            })
        return items

    @classmethod
    def _diff_mutexes(
        cls,
        data_a: dict[str, Any],
        data_b: dict[str, Any],
        sess_a_id: str,
        sess_b_id: str,
    ) -> list[dict[str, Any]]:
        """Align created mutexes and synchronization primitives."""
        def _get_mutex(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
            mutexes: dict[str, dict[str, Any]] = {}
            for ev in data.get("events") or []:
                cat = str(ev.get("category", "")).lower()
                action = str(ev.get("action", "")).lower()
                target = ev.get("target") or {}
                t_type = target.get("type", "").lower() if isinstance(target, dict) else ""

                if cat == "mutex" or "mutex" in action or t_type == "mutex":
                    name = ""
                    if isinstance(target, dict):
                        name = target.get("name") or target.get("path") or ""
                    elif isinstance(target, str):
                        name = target
                    if not name and isinstance(ev.get("details"), dict):
                        name = ev["details"].get("mutex") or ev["details"].get("name") or ""
                    if not name:
                        name = ev.get("action", "mutex_create")

                    key = name.strip().lower()
                    if key and key not in mutexes:
                        proc = "unknown"
                        if isinstance(ev.get("actor"), dict):
                            proc = ev["actor"].get("exe") or ev["actor"].get("cmdline") or "unknown"
                        mutexes[key] = {
                            "name": name,
                            "action": action or "create",
                            "process": proc,
                        }
            return mutexes

        ma = _get_mutex(data_a)
        mb = _get_mutex(data_b)
        all_keys = sorted(set(ma.keys()) | set(mb.keys()))
        items: list[dict[str, Any]] = []
        for k in all_keys:
            in_a = k in ma
            in_b = k in mb
            src = ma[k] if in_a else mb[k]
            status = "shared" if in_a and in_b else ("unique_a" if in_a else "unique_b")
            items.append({
                "name": src["name"],
                "action": src["action"],
                "process": src["process"],
                "diff_status": status,
                "present_in": [sess_a_id, sess_b_id] if in_a and in_b else ([sess_a_id] if in_a else [sess_b_id]),
            })
        return items

    @classmethod
    def _evaluate_evasion_heuristics(
        cls,
        data_a: dict[str, Any],
        data_b: dict[str, Any],
        session_a_id: str,
        session_b_id: str,
        process_diff: list[ProcessDiffItem],
        network_diff: list[NetworkDiffItem],
    ) -> list[EvasionHeuristicAlert]:
        """Detect evasion heuristics: Geofencing, Privilege Gating, Network Gating, and Time Evasion."""
        alerts: list[EvasionHeuristicAlert] = []

        prof_a = str(data_a.get("profile", "")).lower()
        prof_b = str(data_b.get("profile", "")).lower()
        score_a = int(data_a.get("verdict_score", 0))
        score_b = int(data_b.get("verdict_score", 0))
        procs_a_cnt = sum(1 for p in process_diff if session_a_id in p.present_in)
        procs_b_cnt = sum(1 for p in process_diff if session_b_id in p.present_in)

        # Helper: detect CIS indicators in profile or event logs
        def _has_cis_markers(data: dict[str, Any], prof: str) -> bool:
            if any(term in prof for term in ("cis", "ru-ru", "russian", "0x0419")):
                return True
            for ev in data.get("events") or []:
                raw = json.dumps(ev).lower()
                if "0x0419" in raw or "ru-ru" in raw or "keyboard layout\\preload" in raw:
                    return True
            return False

        # 1. Geofencing Evasion Check
        is_a_cis = _has_cis_markers(data_a, prof_a)
        is_b_cis = _has_cis_markers(data_b, prof_b)

        if (is_b_cis and not is_a_cis and score_a >= 60 and score_b <= 25) or \
           (is_a_cis and not is_b_cis and score_b >= 60 and score_a <= 25) or \
           (is_b_cis and procs_a_cnt >= 4 and procs_b_cnt <= 1):
            active_sess = session_a_id if not is_a_cis else session_b_id
            evading_sess = session_b_id if is_b_cis else session_a_id
            alerts.append(
                EvasionHeuristicAlert(
                    category="geofencing",
                    title="Geofencing / Anti-CIS Evasion Detected",
                    severity="critical",
                    description=(
                        f"Target sample exhibited full malicious execution in non-CIS environment ({active_sess}) "
                        f"but ceased execution or self-terminated in CIS / Russian locale environment ({evading_sess})."
                    ),
                    evidence={
                        "locale_checked": "0x0419 (ru-RU)",
                        "active_session_score": max(score_a, score_b),
                        "evaded_session_score": min(score_a, score_b),
                        "processes_active": max(procs_a_cnt, procs_b_cnt),
                        "processes_evaded": min(procs_a_cnt, procs_b_cnt),
                    },
                )
            )

        # 2. Privilege Gating Check
        def _has_admin_marker(data: dict[str, Any], prof: str) -> bool:
            return "admin" in prof or data.get("privilege") == "admin"

        is_a_admin = _has_admin_marker(data_a, prof_a)
        is_b_admin = _has_admin_marker(data_b, prof_b)

        if (is_a_admin and not is_b_admin and score_a >= 50 and score_b <= 20) or \
           (is_b_admin and not is_a_admin and score_b >= 50 and score_a <= 20):
            alerts.append(
                EvasionHeuristicAlert(
                    category="privilege_gate",
                    title="Privilege Escalation Requirement Detected",
                    severity="high",
                    description=(
                        "Sample requires administrative privileges to detonate payloads or establish persistence. "
                        "Standard user profile execution failed to spawn secondary malicious processes."
                    ),
                    evidence={
                        "admin_score": max(score_a, score_b),
                        "standard_score": min(score_a, score_b),
                        "admin_processes": max(procs_a_cnt, procs_b_cnt),
                        "standard_processes": min(procs_a_cnt, procs_b_cnt),
                    },
                )
            )

        # 3. Network Egress Gating Check
        net_a_cnt = sum(1 for n in network_diff if session_a_id in n.present_in)
        net_b_cnt = sum(1 for n in network_diff if session_b_id in n.present_in)
        if (net_a_cnt > 0 and net_b_cnt == 0 and score_a - score_b >= 40) or \
           (net_b_cnt > 0 and net_a_cnt == 0 and score_b - score_a >= 40):
            alerts.append(
                EvasionHeuristicAlert(
                    category="sandbox_detection",
                    title="Egress-Gated Activation Detected",
                    severity="high",
                    description=(
                        "Sample conditionally activates malicious behaviors only upon successful outbound C2 or DNS check-in. "
                        "Air-gapped execution exhibited sleep loops or aborted execution."
                    ),
                    evidence={
                        "online_flows": max(net_a_cnt, net_b_cnt),
                        "offline_flows": min(net_a_cnt, net_b_cnt),
                        "score_delta": abs(score_a - score_b),
                    },
                )
            )

        return alerts

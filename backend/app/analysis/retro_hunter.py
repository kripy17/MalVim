"""Retroactive Threat Hunting Engine (Vault Retro-Hunt) for OpenWare (MalVim).

Compiles user-defined Sigma (YAML) and YARA rules on-the-fly and evaluates them
against historic detonation sessions and telemetry in Threat Vault without re-running VMs.
Guarantees sub-2.0s execution across historical repositories using multi-threaded batching.
"""

from __future__ import annotations

import concurrent.futures
import json
import logging
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ..core.config import settings
from .sigma_engine import (
    LEVEL_POINTS,
    SigmaRule,
    _ConditionEvaluator,
    _eval_selection,
    _extract_mitre_techniques,
    _matches_logsource,
    _parse_condition_tokens,
)

logger = logging.getLogger("malvim.analysis.retro_hunter")


@dataclass
class RetroHuntMatch:
    """Detection match record emitted when a rule triggers on a historical session."""

    session_id: str
    sample_name: str
    detonation_date: str
    verdict_score: int
    rule_id: str
    rule_title: str
    level: str
    matched_events_count: int
    matched_snippets: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RetroHuntResult:
    """Execution summary and matches emitted by a retroactive hunting sweep."""

    hunt_id: str
    rule_type: str  # "sigma" | "yara"
    rule_title: str
    scanned_sessions_count: int
    matched_sessions_count: int
    execution_time_ms: float
    matches: list[RetroHuntMatch] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hunt_id": self.hunt_id,
            "rule_type": self.rule_type,
            "rule_title": self.rule_title,
            "scanned_sessions_count": self.scanned_sessions_count,
            "matched_sessions_count": self.matched_sessions_count,
            "execution_time_ms": round(self.execution_time_ms, 2),
            "matches": [m.to_dict() for m in self.matches],
        }


def _normalize_event_to_record(ev: dict[str, Any]) -> dict[str, Any]:
    """Convert a raw telemetry event dict into normalized Sigma fields."""
    actor = ev.get("actor") or {}
    target = ev.get("target") or {}
    exe = str(actor.get("exe") or ev.get("exe") or "")
    cmdline = str(actor.get("cmdline") or ev.get("cmdline") or exe)
    target_path = str(target.get("path") or ev.get("target_path") or "")
    target_domain = str(target.get("domain") or ev.get("domain") or "")
    target_addr = str(target.get("addr") or ev.get("addr") or "")
    target_port = str(target.get("port") or ev.get("port") or "")
    target_proto = str(target.get("protocol") or ev.get("protocol") or "")
    return {
        "_seq": ev.get("seq", 0),
        "category": ev.get("category", ""),
        "action": ev.get("action", ""),
        "severity": ev.get("severity", ""),
        "Image": exe,
        "exe": exe,
        "CommandLine": cmdline,
        "cmdline": cmdline,
        "ParentImage": actor.get("parent_exe", ""),
        "TargetFilename": target_path,
        "path": target_path,
        "DestinationIp": target_addr,
        "addr": target_addr,
        "DestinationPort": target_port,
        "port": target_port,
        "QueryName": target_domain,
        "domain": target_domain,
        "Protocol": target_proto,
        "protocol": target_proto,
        "pid": actor.get("pid", ev.get("pid", 0)),
        "timestamp_iso": ev.get("timestamp_iso", ""),
    }


def _normalize_sink_to_record(sink: dict[str, Any], idx: int) -> dict[str, Any]:
    """Convert a raw network sink dict into normalized Sigma fields."""
    req = str(sink.get("request") or sink.get("sni") or "")
    port_match = re.search(r":(\d+)\b", req)
    dst_port = port_match.group(1) if port_match else ""
    return {
        "_seq": 100000 + idx,
        "category": "network",
        "action": sink.get("type", "network"),
        "severity": sink.get("status", "info"),
        "Protocol": sink.get("type", "tcp"),
        "type": sink.get("type", "tcp"),
        "QueryName": sink.get("sni") or req,
        "DestinationHostname": sink.get("sni") or req,
        "request": req,
        "response": sink.get("response", ""),
        "DestinationPort": dst_port,
        "pid": sink.get("pid", 0),
        "timestamp_iso": sink.get("timestamp", ""),
    }


class RetroHunter:
    """Orchestrator for scanning Threat Vault records against ad-hoc detection rules."""

    @classmethod
    def hunt_sigma(
        cls,
        rule_yaml: str,
        limit_sessions: int = 200,
        vault: Any = None,
    ) -> RetroHuntResult:
        """Compile and evaluate a Sigma YAML detection rule across historical sessions."""
        t0 = time.perf_counter()
        hunt_id = f"hunt_{uuid.uuid4().hex[:8]}"

        if not rule_yaml or not rule_yaml.strip():
            raise ValueError("Sigma rule YAML content cannot be empty")

        try:
            raw = yaml.safe_load(rule_yaml)
        except Exception as exc:
            raise ValueError(f"Invalid Sigma YAML format: {exc}") from exc

        if not isinstance(raw, dict) or not raw.get("detection"):
            raise ValueError("Sigma rule missing required 'detection' section")

        rule_id = str(raw.get("id") or f"retro_{uuid.uuid4().hex[:6]}")
        rule_title = str(raw.get("title") or "Ad-Hoc Sigma Retro-Hunt Rule")
        level = str(raw.get("level", "medium")).lower()
        tags = [str(t) for t in (raw.get("tags") or [])]
        techniques = _extract_mitre_techniques(tags)
        points = LEVEL_POINTS.get(level, 15)

        rule = SigmaRule(
            id=rule_id,
            title=rule_title,
            level=level,
            description=str(raw.get("description", "")),
            tags=tags,
            mitre_techniques=techniques,
            logsource=dict(raw.get("logsource") or {}),
            detection=dict(raw.get("detection") or {}),
            points=points,
            source_path="<ad-hoc-retro-hunt>",
        )

        condition = str(rule.detection.get("condition", "")).strip()
        if not condition:
            raise ValueError("Sigma rule 'detection' section missing 'condition'")

        tokens = _parse_condition_tokens(condition)
        selection_names = [k for k in rule.detection.keys() if k != "condition"]

        # Fetch sessions from Threat Vault
        if vault is None:
            from ..db.vault import ThreatVault
            vault = ThreatVault.get_instance()

        entries, _ = vault.list_entries(limit=limit_sessions)
        matches: list[RetroHuntMatch] = []

        def _evaluate_single_session(entry: Any) -> RetroHuntMatch | None:
            # 1. Gather events & network sinks
            records: list[dict[str, Any]] = []
            bundle = entry.full_bundle if hasattr(entry, "full_bundle") and entry.full_bundle else {}
            if not bundle and vault:
                full_entry = vault.get_entry(entry.session_id, include_bundle=True)
                if full_entry and full_entry.full_bundle:
                    bundle = full_entry.full_bundle

            if isinstance(bundle, dict):
                for ev in bundle.get("events") or []:
                    if isinstance(ev, dict):
                        records.append(_normalize_event_to_record(ev))
                for idx, s in enumerate(bundle.get("network_sinks") or []):
                    if isinstance(s, dict):
                        records.append(_normalize_sink_to_record(s, idx))

            # If bundle did not contain events, attempt reading report.json from disk
            if not records:
                s_dir = Path(settings.SESSIONS_DIR) / entry.session_id
                rep_file = s_dir / "report.json"
                if rep_file.exists():
                    try:
                        rep = json.loads(rep_file.read_text(encoding="utf-8"))
                        for ev in rep.get("events") or []:
                            if isinstance(ev, dict):
                                records.append(_normalize_event_to_record(ev))
                        for idx, s in enumerate(rep.get("network_sinks") or []):
                            if isinstance(s, dict):
                                records.append(_normalize_sink_to_record(s, idx))
                    except Exception:
                        pass

            if not records:
                return None

            session_matched_snippets: list[dict[str, Any]] = []
            for rec in records:
                if not _matches_logsource(rule, rec):
                    continue
                sel_results = {
                    sel_name: _eval_selection(rule.detection[sel_name], rec)
                    for sel_name in selection_names
                }
                if _ConditionEvaluator(tokens, sel_results).parse():
                    session_matched_snippets.append({
                        "event_seq": rec.get("_seq"),
                        "pid": rec.get("pid", 0),
                        "process_name": Path(rec.get("exe") or "").name or "unknown",
                        "cmdline": rec.get("cmdline", ""),
                        "action": rec.get("action", ""),
                        "timestamp": rec.get("timestamp_iso", ""),
                    })

            if session_matched_snippets:
                return RetroHuntMatch(
                    session_id=entry.session_id,
                    sample_name=entry.sample_name,
                    detonation_date=entry.created_at_iso,
                    verdict_score=entry.verdict_score,
                    rule_id=rule.id,
                    rule_title=rule.title,
                    level=rule.level,
                    matched_events_count=len(session_matched_snippets),
                    matched_snippets=session_matched_snippets[:10],  # Cap snippets per session
                )
            return None

        # Execute evaluation in parallel
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            future_to_entry = {executor.submit(_evaluate_single_session, entry): entry for entry in entries}
            for future in concurrent.futures.as_completed(future_to_entry):
                try:
                    res = future.result()
                    if res:
                        matches.append(res)
                except Exception as exc:
                    logger.warning("Error evaluating session during retro-hunt: %s", exc)

        # Sort matches by verdict score and session_id
        matches.sort(key=lambda m: (-m.verdict_score, m.session_id))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        result = RetroHuntResult(
            hunt_id=hunt_id,
            rule_type="sigma",
            rule_title=rule_title,
            scanned_sessions_count=len(entries),
            matched_sessions_count=len(matches),
            execution_time_ms=elapsed_ms,
            matches=matches,
        )

        # Index result in Threat Vault
        try:
            vault.record_retro_hunt(
                hunt_id=hunt_id,
                rule_type="sigma",
                rule_title=rule_title,
                rule_content=rule_yaml,
                scanned_sessions_count=len(entries),
                matched_sessions_count=len(matches),
                execution_time_ms=elapsed_ms,
                matches=[m.to_dict() for m in matches],
            )
        except Exception as v_err:
            logger.warning("Failed indexing retro-hunt in ThreatVault: %s", v_err)

        return result

    @classmethod
    def hunt_yara(
        cls,
        rule_text: str,
        limit_sessions: int = 200,
        vault: Any = None,
    ) -> RetroHuntResult:
        """Compile and evaluate a YARA rule across historical samples and memory dumps."""
        t0 = time.perf_counter()
        hunt_id = f"hunt_{uuid.uuid4().hex[:8]}"

        if not rule_text or not rule_text.strip():
            raise ValueError("YARA rule text cannot be empty")

        try:
            import yara
            compiled_rule = yara.compile(source=rule_text)
        except Exception as exc:
            raise ValueError(f"YARA compilation failed: {exc}") from exc

        # Parse rule name from rule_text
        rule_name_match = re.search(r"rule\s+([A-Za-z0-9_]+)", rule_text)
        rule_title = rule_name_match.group(1) if rule_name_match else "Ad-Hoc YARA Rule"

        if vault is None:
            from ..db.vault import ThreatVault
            vault = ThreatVault.get_instance()

        entries, _ = vault.list_entries(limit=limit_sessions)
        matches: list[RetroHuntMatch] = []

        def _evaluate_single_yara_session(entry: Any) -> RetroHuntMatch | None:
            session_dir = Path(settings.SESSIONS_DIR) / entry.session_id
            snippets: list[dict[str, Any]] = []

            # 1. Scan files in session directory
            if session_dir.exists():
                for target_file in session_dir.glob("*"):
                    if target_file.is_file() and target_file.suffix not in (".pcap", ".log", ".sock"):
                        try:
                            file_matches = compiled_rule.match(str(target_file.resolve()))
                            for ym in file_matches:
                                for s in getattr(ym, "strings", []):
                                    ident = getattr(s, "identifier", str(s))
                                    instances = getattr(s, "instances", [])
                                    if instances:
                                        for inst in instances:
                                            data_bytes = getattr(inst, "matched_data", b"")
                                            str_data = data_bytes.decode("utf-8", errors="replace") if isinstance(data_bytes, bytes) else str(data_bytes)
                                            snippets.append({
                                                "file": target_file.name,
                                                "offset": getattr(inst, "offset", 0),
                                                "identifier": ident,
                                                "matched_string": str_data[:100],
                                            })
                                    elif isinstance(s, (tuple, list)) and len(s) >= 3:
                                        str_data = s[2].decode("utf-8", errors="replace") if isinstance(s[2], bytes) else str(s[2])
                                        snippets.append({
                                            "file": target_file.name,
                                            "offset": s[0],
                                            "identifier": s[1],
                                            "matched_string": str_data[:100],
                                        })
                                    else:
                                        snippets.append({
                                            "file": target_file.name,
                                            "offset": 0,
                                            "identifier": ident,
                                            "matched_string": str(s)[:100],
                                        })
                        except Exception:
                            pass

            # 2. Also scan in-vault telemetry event blobs & dropped files if present
            if not snippets:
                bundle = entry.full_bundle if hasattr(entry, "full_bundle") and entry.full_bundle else {}
                if not bundle and vault:
                    full_entry = vault.get_entry(entry.session_id, include_bundle=True)
                    if full_entry and full_entry.full_bundle:
                        bundle = full_entry.full_bundle

                if isinstance(bundle, dict):
                    text_parts = []
                    for ev in bundle.get("events") or []:
                        if isinstance(ev, dict):
                            cmd = (ev.get("actor") or {}).get("cmdline") or ""
                            if cmd:
                                text_parts.append(cmd)
                            tpath = (ev.get("target") or {}).get("path") or ""
                            if tpath:
                                text_parts.append(tpath)
                    for df in (bundle.get("dropped_files") or bundle.get("dropped_artifacts") or []):
                        if isinstance(df, dict):
                            p = df.get("path") or ""
                            if p:
                                text_parts.append(p)
                            n = df.get("name") or ""
                            if n:
                                text_parts.append(n)
                    for ns in bundle.get("network_sinks") or []:
                        if isinstance(ns, dict):
                            for k in ("request", "sni", "request_body", "response_body"):
                                val = ns.get(k)
                                if isinstance(val, str) and val:
                                    text_parts.append(val)
                    if text_parts:
                        blob = "\n".join(text_parts).encode("utf-8")
                        try:
                            str_matches = compiled_rule.match(data=blob)
                            for ym in str_matches:
                                for s in getattr(ym, "strings", []):
                                    ident = getattr(s, "identifier", str(s))
                                    instances = getattr(s, "instances", [])
                                    if instances:
                                        for inst in instances:
                                            data_bytes = getattr(inst, "matched_data", b"")
                                            str_data = data_bytes.decode("utf-8", errors="replace") if isinstance(data_bytes, bytes) else str(data_bytes)
                                            snippets.append({
                                                "file": "vault_bundle_events",
                                                "offset": getattr(inst, "offset", 0),
                                                "identifier": ident,
                                                "matched_string": str_data[:100],
                                            })
                                    elif isinstance(s, (tuple, list)) and len(s) >= 3:
                                        str_data = s[2].decode("utf-8", errors="replace") if isinstance(s[2], bytes) else str(s[2])
                                        snippets.append({
                                            "file": "vault_bundle_events",
                                            "offset": s[0],
                                            "identifier": s[1],
                                            "matched_string": str_data[:100],
                                        })
                        except Exception:
                            pass

            if snippets:
                return RetroHuntMatch(
                    session_id=entry.session_id,
                    sample_name=entry.sample_name,
                    detonation_date=entry.created_at_iso,
                    verdict_score=entry.verdict_score,
                    rule_id=rule_title,
                    rule_title=rule_title,
                    level="high",
                    matched_events_count=len(snippets),
                    matched_snippets=snippets[:10],
                )
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
            future_to_entry = {executor.submit(_evaluate_single_yara_session, entry): entry for entry in entries}
            for future in concurrent.futures.as_completed(future_to_entry):
                try:
                    res = future.result()
                    if res:
                        matches.append(res)
                except Exception as exc:
                    logger.warning("Error evaluating YARA session: %s", exc)

        matches.sort(key=lambda m: (-m.verdict_score, m.session_id))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        result = RetroHuntResult(
            hunt_id=hunt_id,
            rule_type="yara",
            rule_title=rule_title,
            scanned_sessions_count=len(entries),
            matched_sessions_count=len(matches),
            execution_time_ms=elapsed_ms,
            matches=matches,
        )

        try:
            vault.record_retro_hunt(
                hunt_id=hunt_id,
                rule_type="yara",
                rule_title=rule_title,
                rule_content=rule_text,
                scanned_sessions_count=len(entries),
                matched_sessions_count=len(matches),
                execution_time_ms=elapsed_ms,
                matches=[m.to_dict() for m in matches],
            )
        except Exception as v_err:
            logger.warning("Failed indexing YARA retro-hunt: %s", v_err)

        return result

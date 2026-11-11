"""Clean-room MIT Sigma YAML rule loader and telemetry evaluator for OpenWare (MalVim).

Evaluates standard Sigma-formatted YAML detection rules against normalized Host
(GuestEvent) and Network (NetworkSinkEntry) telemetry without relying on
third-party GPL/AGPL engines.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..telemetry.models import GuestEvent, NetworkSinkEntry

logger = logging.getLogger("malvim.analysis.sigma")

DEFAULT_RULES_DIR = Path(__file__).resolve().parent / "sigma_rules"

LEVEL_POINTS: dict[str, int] = {
    "critical": 35,
    "high": 25,
    "medium": 15,
    "low": 8,
    "informational": 0,
}


@dataclass
class SigmaRule:
    """Parsed Sigma detection rule."""

    id: str
    title: str
    level: str = "medium"
    description: str = ""
    tags: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    logsource: dict[str, Any] = field(default_factory=dict)
    detection: dict[str, Any] = field(default_factory=dict)
    points: int = 15
    source_path: str = ""


@dataclass
class SigmaMatch:
    """Record emitted when a Sigma rule matches session telemetry."""

    rule_id: str
    title: str
    level: str
    points: int
    technique_id: str
    description: str
    matched_event_seq: int = 0
    matched_fields: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "level": self.level,
            "points": self.points,
            "technique_id": self.technique_id,
            "description": self.description,
            "matched_event_seq": self.matched_event_seq,
            "matched_fields": self.matched_fields,
        }


def _extract_mitre_techniques(tags: list[str]) -> list[str]:
    """Normalize Sigma `attack.t1059.001` tags into `T1059.001` IDs."""
    techniques: list[str] = []
    for raw in tags:
        tag = str(raw).strip().lower()
        if tag.startswith("attack.t"):
            tech = tag.removeprefix("attack.").upper()
            if tech not in techniques:
                techniques.append(tech)
    return techniques


def _parse_condition_tokens(condition: str) -> list[str]:
    """Tokenize a Sigma boolean condition expression cleanly (no eval)."""
    token_re = re.compile(r"\(|\)|\b1\s+of\s+[^\s()]+|\ball\s+of\s+[^\s()]+|[^\s()]+", re.IGNORECASE)
    return [m.group(0) for m in token_re.finditer(condition)]


def _glob_match(name: str, pattern: str) -> bool:
    """Match simple Sigma selection patterns like `selection_*` or `them`."""
    if pattern.lower() == "them":
        return True
    escaped = re.escape(pattern).replace(r"\*", ".*")
    return re.fullmatch(escaped, name, flags=re.IGNORECASE) is not None


class _ConditionEvaluator:
    """Recursive-descent boolean evaluator for Sigma detection `condition`."""

    def __init__(self, tokens: list[str], results: dict[str, bool]) -> None:
        self.tokens = tokens
        self.results = results
        self.pos = 0

    def parse(self) -> bool:
        if not self.tokens:
            return False
        val = self._parse_or()
        return val

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def _parse_or(self) -> bool:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok.lower() == "or":
            self._consume()
            right = self._parse_and()
            left = left or right
        return left

    def _parse_and(self) -> bool:
        left = self._parse_not()
        while (tok := self._peek()) is not None and tok.lower() == "and":
            self._consume()
            right = self._parse_not()
            left = left and right
        return left

    def _parse_not(self) -> bool:
        if (tok := self._peek()) is not None and tok.lower() == "not":
            self._consume()
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        tok = self._peek()
        if tok is None:
            return False
        if tok == "(":
            self._consume()
            val = self._parse_or()
            if self._peek() == ")":
                self._consume()
            return val
        self._consume()
        lower = tok.lower()
        if lower.startswith("1 of "):
            pattern = tok[5:].strip()
            matched = [v for k, v in self.results.items() if _glob_match(k, pattern)]
            return any(matched)
        if lower.startswith("all of "):
            pattern = tok[7:].strip()
            matched = [v for k, v in self.results.items() if _glob_match(k, pattern)]
            return bool(matched) and all(matched)
        return bool(self.results.get(tok, False))


def _match_field_value(actual: Any, expected: Any, modifiers: list[str]) -> bool:
    """Evaluate a field matcher with Sigma modifiers (`contains`, `startswith`, `endswith`, `re`, `all`)."""
    if expected is None:
        return actual is None or actual == ""

    actual_str = "" if actual is None else str(actual)
    require_all = "all" in modifiers
    candidates = expected if isinstance(expected, list) else [expected]

    def _check_single(candidate: Any) -> bool:
        cand_str = "" if candidate is None else str(candidate)
        if "re" in modifiers:
            try:
                return re.search(cand_str, actual_str, flags=re.IGNORECASE) is not None
            except re.error:
                return False
        actual_l = actual_str.lower()
        cand_l = cand_str.lower()
        if "contains" in modifiers:
            return cand_l in actual_l
        if "startswith" in modifiers:
            return actual_l.startswith(cand_l)
        if "endswith" in modifiers:
            return actual_l.endswith(cand_l)
        return actual_l == cand_l

    if require_all:
        return bool(candidates) and all(_check_single(c) for c in candidates)
    return any(_check_single(c) for c in candidates)


def _eval_selection(selection: Any, record: dict[str, Any]) -> bool:
    """Evaluate a single Sigma detection selection mapping or list of mappings."""
    if isinstance(selection, list):
        return any(_eval_selection(item, record) for item in selection)
    if not isinstance(selection, dict):
        return False

    for field_spec, expected in selection.items():
        parts = str(field_spec).split("|")
        field_name = parts[0]
        modifiers = [m.lower() for m in parts[1:]]
        actual = record.get(field_name)
        if actual is None:
            # Case-insensitive fallback lookup on record keys
            fname_l = field_name.lower()
            for k, v in record.items():
                if k.lower() == fname_l:
                    actual = v
                    break
        if not _match_field_value(actual, expected, modifiers):
            return False
    return True


def _matches_logsource(rule: SigmaRule, record: dict[str, Any]) -> bool:
    """Check whether normalized telemetry record aligns with the rule's logsource.category."""
    cat_req = str(rule.logsource.get("category", "") or "").strip().lower()
    if not cat_req:
        return True

    rec_cat = str(record.get("category", "")).lower()
    rec_act = str(record.get("action", "")).lower()
    if cat_req == "process_creation":
        return rec_cat == "process" or rec_act in ("execve", "process_create", "fork", "spawn")
    if cat_req == "file_event":
        return rec_cat == "file" or rec_act in ("open", "write", "unlink", "rename", "create", "read")
    if cat_req in ("network_connection", "dns_query", "dns"):
        return rec_cat == "network" or rec_act in ("connect", "dns_query", "http", "https", "doh", "dot", "quic")
    return rec_cat == cat_req


def _event_to_record(ev: GuestEvent) -> dict[str, Any]:
    """Flatten a GuestEvent into Sigma-standard field aliases."""
    actor = ev.actor
    target = ev.target
    details_str = ""
    if target and target.details:
        details_str = " ".join(f"{k}={v}" for k, v in target.details.items())
    target_path = (target.path or "") if target else ""
    target_domain = (target.domain or "") if target else ""
    target_addr = (target.addr or "") if target else ""
    target_port = str(target.port) if (target and target.port is not None) else ""
    target_proto = (target.protocol or "") if target else ""

    return {
        "_seq": ev.seq,
        "category": ev.category,
        "action": ev.action,
        "severity": ev.severity,
        "Image": actor.exe or "",
        "exe": actor.exe or "",
        "CommandLine": actor.cmdline or actor.exe or "",
        "cmdline": actor.cmdline or actor.exe or "",
        "ParentImage": getattr(actor, "parent_exe", "") or "",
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
        "details": details_str,
        "Tags": ",".join(ev.tags),
    }


def _sink_to_record(sink: NetworkSinkEntry, idx: int) -> dict[str, Any]:
    """Flatten a NetworkSinkEntry into Sigma network field aliases."""
    port_match = re.search(r":(\d+)\b", sink.request or "")
    dst_port = port_match.group(1) if port_match else ""
    return {
        "_seq": 100000 + idx,
        "category": "network",
        "action": sink.type,
        "severity": sink.status,
        "Protocol": sink.type,
        "type": sink.type,
        "QueryName": sink.sni or sink.request or "",
        "DestinationHostname": sink.sni or sink.request or "",
        "request": sink.request or "",
        "response": sink.response or "",
        "DestinationPort": dst_port,
        "ja3": getattr(sink, "ja3", "") or "",
        "status": sink.status,
    }


class SigmaEngine:
    """Pure-Python clean-room Sigma rule loader and matching engine."""

    def __init__(self, rules_dir: Path | str | None = None) -> None:
        self.rules_dir = Path(rules_dir) if rules_dir else DEFAULT_RULES_DIR
        self.rules: list[SigmaRule] = []
        self.load_rules()

    def load_rules(self) -> None:
        """Load all `.yml` and `.yaml` Sigma rules from `self.rules_dir`."""
        loaded: list[SigmaRule] = []
        if not self.rules_dir.exists():
            self.rules = loaded
            return

        for path in sorted(self.rules_dir.glob("*.y*ml")):
            try:
                raw = yaml.safe_load(path.read_text(encoding="utf-8"))
            except Exception as err:
                logger.warning("Skipping invalid Sigma rule %s: %s", path.name, err)
                continue

            if not isinstance(raw, dict) or not raw.get("detection"):
                continue

            level = str(raw.get("level", "medium")).lower()
            tags = [str(t) for t in (raw.get("tags") or [])]
            techniques = _extract_mitre_techniques(tags)
            points = LEVEL_POINTS.get(level, 15)

            loaded.append(
                SigmaRule(
                    id=str(raw.get("id", path.stem)),
                    title=str(raw.get("title", path.stem)),
                    level=level,
                    description=str(raw.get("description", "")),
                    tags=tags,
                    mitre_techniques=techniques,
                    logsource=dict(raw.get("logsource") or {}),
                    detection=dict(raw.get("detection") or {}),
                    points=points,
                    source_path=str(path),
                )
            )
        self.rules = loaded

    def evaluate(
        self,
        events: list[GuestEvent] | None = None,
        network_sinks: list[NetworkSinkEntry] | None = None,
    ) -> list[SigmaMatch]:
        """Evaluate loaded Sigma rules against normalized host events and network sinks."""
        records: list[dict[str, Any]] = []
        for ev in events or []:
            records.append(_event_to_record(ev))
        for idx, sink in enumerate(network_sinks or []):
            records.append(_sink_to_record(sink, idx))

        if not records or not self.rules:
            return []

        matches: list[SigmaMatch] = []
        for rule in self.rules:
            condition = str(rule.detection.get("condition", "")).strip()
            if not condition:
                continue
            tokens = _parse_condition_tokens(condition)
            selection_names = [k for k in rule.detection.keys() if k != "condition"]

            for rec in records:
                if not _matches_logsource(rule, rec):
                    continue
                sel_results = {
                    sel_name: _eval_selection(rule.detection[sel_name], rec)
                    for sel_name in selection_names
                }
                if _ConditionEvaluator(tokens, sel_results).parse():
                    tech_id = rule.mitre_techniques[0] if rule.mitre_techniques else "T1059"
                    matches.append(
                        SigmaMatch(
                            rule_id=rule.id,
                            title=rule.title,
                            level=rule.level,
                            points=rule.points,
                            technique_id=tech_id,
                            description=rule.description,
                            matched_event_seq=int(rec.get("_seq", 0) or 0),
                            matched_fields={
                                k: v
                                for k, v in rec.items()
                                if k in ("Image", "CommandLine", "TargetFilename", "QueryName", "Protocol", "DestinationPort") and v
                            },
                        )
                    )
                    break  # One deduplicated match per rule per session evaluation
        return matches


_default_sigma_engine: SigmaEngine | None = None


def get_sigma_engine() -> SigmaEngine:
    """Return cached singleton SigmaEngine loaded from starter rules."""
    global _default_sigma_engine
    if _default_sigma_engine is None:
        _default_sigma_engine = SigmaEngine()
    return _default_sigma_engine

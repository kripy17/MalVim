"""MalVim Fuzzy & Behavioral Similarity Engine.

Computes static binary fuzzy hashes (ssdeep, TLSH, imphash) and behavioral
attack sequence hashes (chronological MITRE ATT&CK transitions) to calculate
blended cross-session similarity scores (0.0 - 100.0).
Zero external cloud or network dependencies.
"""

from __future__ import annotations

import difflib
import hashlib
import logging
from dataclasses import asdict, dataclass, field
from typing import Any

logger = logging.getLogger("malvim.analysis.similarity")

try:
    import pefile  # type: ignore[import-untyped]
    _PEFILE_AVAILABLE = True
except ImportError:
    _PEFILE_AVAILABLE = False
    logger.warning("pefile not available; imphash computation disabled")

try:
    import ppdeep  # type: ignore[import-untyped]
    _PPDEEP_AVAILABLE = True
except ImportError:
    _PPDEEP_AVAILABLE = False
    logger.warning("ppdeep not available; ssdeep computation disabled")

try:
    import tlsh  # type: ignore[import-untyped]
    _TLSH_AVAILABLE = True
except ImportError:
    _TLSH_AVAILABLE = False
    logger.warning("tlsh not available; TLSH computation disabled")


@dataclass
class SimilarityHashes:
    """Collection of static and behavioral similarity hashes for a sample or session."""

    imphash: str = ""
    ssdeep: str = ""
    tlsh: str = ""
    attack_sequence_hash: str = ""
    technique_sequence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> SimilarityHashes:
        if not data:
            return cls()
        return cls(
            imphash=str(data.get("imphash") or ""),
            ssdeep=str(data.get("ssdeep") or ""),
            tlsh=str(data.get("tlsh") or ""),
            attack_sequence_hash=str(data.get("attack_sequence_hash") or data.get("attack_seq_hash") or ""),
            technique_sequence=list(data.get("technique_sequence") or []),
        )


@dataclass
class SimilarityComparisonResult:
    """Pairwise similarity comparison breakdown between two sessions or samples."""

    overall_score: float  # 0.0 - 100.0
    imphash_match: bool = False
    ssdeep_score: int = 0  # 0 - 100
    tlsh_score: float = 0.0  # 0.0 - 100.0
    attack_sequence_score: float = 0.0  # 0.0 - 100.0
    attack_sequence_match: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_imphash(file_bytes: bytes) -> str:
    """Compute Portable Executable (PE) import table hash (imphash).

    Returns hexadecimal imphash string, or empty string if not a valid PE or lacks imports.
    """
    if not _PEFILE_AVAILABLE or len(file_bytes) < 64:
        return ""

    if file_bytes[:2] != b"MZ":
        return ""

    try:
        pe = pefile.PE(data=file_bytes, fast_load=True)
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            ih = pe.get_imphash()
            return str(ih) if ih else ""
        finally:
            pe.close()
    except Exception as exc:
        logger.debug("PE imphash calculation error: %s", exc)
        return ""


def compute_ssdeep(file_bytes: bytes) -> str:
    """Compute Context Triggered Piecewise Hash (CTPH / ssdeep).

    Returns ssdeep fuzzy hash string, or empty string on error.
    """
    if not _PPDEEP_AVAILABLE or not file_bytes:
        return ""

    try:
        return str(ppdeep.hash(file_bytes))
    except Exception as exc:
        logger.debug("ssdeep calculation error: %s", exc)
        return ""


def compute_tlsh(file_bytes: bytes) -> str:
    """Compute Locality Sensitive Hash (TLSH).

    Requires at least 50 bytes and sufficient byte entropy.
    Returns TLSH string or empty string if conditions are not met.
    """
    if not _TLSH_AVAILABLE or len(file_bytes) < 50:
        return ""

    try:
        res = tlsh.hash(file_bytes)
        return str(res) if res else ""
    except Exception as exc:
        logger.debug("TLSH calculation error: %s", exc)
        return ""


def compute_attack_sequence_hash(techniques_or_events: list[Any]) -> tuple[str, list[str]]:
    """Extract chronological MITRE ATT&CK technique transitions and generate sequence hash.

    Compacts consecutive duplicate techniques.
    Returns (16-char sha256 prefix, compacted_technique_list).
    """
    raw_ids: list[str] = []
    for item in techniques_or_events:
        if isinstance(item, str):
            tid = item.strip().upper()
            if tid.startswith("T"):
                raw_ids.append(tid)
        elif isinstance(item, dict):
            tid = item.get("id") or item.get("mitre_technique") or item.get("attack_id") or ""
            if isinstance(tid, str) and tid.strip().upper().startswith("T"):
                raw_ids.append(tid.strip().upper())
        elif hasattr(item, "id") and getattr(item, "id", "").startswith("T"):
            raw_ids.append(getattr(item, "id"))
        elif hasattr(item, "mitre_technique") and getattr(item, "mitre_technique", "").startswith("T"):
            raw_ids.append(getattr(item, "mitre_technique"))

    # Compact consecutive duplicates to reflect distinct behavioral phases
    compacted: list[str] = []
    for tid in raw_ids:
        if not compacted or compacted[-1] != tid:
            compacted.append(tid)

    if not compacted:
        return ("", [])

    sequence_str = "->".join(compacted)
    seq_hash = hashlib.sha256(sequence_str.encode("utf-8")).hexdigest()[:16]
    return (seq_hash, compacted)


def calculate_similarity_score(
    h1: SimilarityHashes | dict[str, Any],
    h2: SimilarityHashes | dict[str, Any],
) -> SimilarityComparisonResult:
    """Calculate composite pairwise similarity score between two sets of hashes.

    Weights:
    - ImpHash (PE import table match): 20%
    - ssdeep (Piecewise fuzzy hash): 30%
    - TLSH (Locality sensitive hash distance): 30%
    - Attack Sequence (MITRE ATT&CK transitions): 20%

    If certain components are unavailable, weights are automatically re-normalized.
    """
    hashes1 = h1 if isinstance(h1, SimilarityHashes) else SimilarityHashes.from_dict(h1)
    hashes2 = h2 if isinstance(h2, SimilarityHashes) else SimilarityHashes.from_dict(h2)

    imphash_score = 0.0
    imphash_weight = 0.0
    imphash_match = False

    ssdeep_score = 0
    ssdeep_weight = 0.0

    tlsh_score = 0.0
    tlsh_weight = 0.0

    attack_score = 0.0
    attack_weight = 0.0
    attack_match = False

    # 1. ImpHash evaluation
    if hashes1.imphash and hashes2.imphash:
        imphash_weight = 0.20
        if hashes1.imphash.lower() == hashes2.imphash.lower():
            imphash_match = True
            imphash_score = 100.0
        else:
            imphash_score = 0.0

    # 2. ssdeep evaluation
    if _PPDEEP_AVAILABLE and hashes1.ssdeep and hashes2.ssdeep:
        try:
            ssdeep_weight = 0.30
            ssdeep_score = max(0, min(100, ppdeep.compare(hashes1.ssdeep, hashes2.ssdeep)))
        except Exception:
            ssdeep_score = 0

    # 3. TLSH evaluation
    if _TLSH_AVAILABLE and hashes1.tlsh and hashes2.tlsh:
        try:
            tlsh_weight = 0.30
            diff = tlsh.diff(hashes1.tlsh, hashes2.tlsh)
            # Distance 0 => 100%, Distance 300 => 0%
            tlsh_score = max(0.0, min(100.0, 100.0 - (float(diff) / 3.0)))
        except Exception:
            tlsh_score = 0.0

    # 4. Behavioral ATT&CK sequence evaluation
    if hashes1.attack_sequence_hash and hashes2.attack_sequence_hash:
        attack_weight = 0.20
        if hashes1.attack_sequence_hash == hashes2.attack_sequence_hash:
            attack_match = True
            attack_score = 100.0
        else:
            # Calculate Jaccard similarity and SequenceMatcher ratio
            set1 = set(hashes1.technique_sequence)
            set2 = set(hashes2.technique_sequence)
            union = set1 | set2
            jaccard = (len(set1 & set2) / max(1, len(union))) * 100.0
            ratio = difflib.SequenceMatcher(
                None, hashes1.technique_sequence, hashes2.technique_sequence
            ).ratio() * 100.0
            attack_score = (jaccard + ratio) / 2.0

    total_weight = imphash_weight + ssdeep_weight + tlsh_weight + attack_weight
    if total_weight > 0:
        weighted_sum = (
            (imphash_score * imphash_weight)
            + (float(ssdeep_score) * ssdeep_weight)
            + (tlsh_score * tlsh_weight)
            + (attack_score * attack_weight)
        )
        overall = weighted_sum / total_weight
    else:
        overall = 0.0

    return SimilarityComparisonResult(
        overall_score=round(max(0.0, min(100.0, overall)), 1),
        imphash_match=imphash_match,
        ssdeep_score=ssdeep_score,
        tlsh_score=round(tlsh_score, 1),
        attack_sequence_score=round(attack_score, 1),
        attack_sequence_match=attack_match,
    )

"""MalVim Static & Dynamic Analysis Package."""

from .correlator import ProcessNodeData, build_process_tree, build_unified_timeline
from .reporter import generate_forensic_report, generate_html_report
from .static_pipeline import StaticAnalysisResult, analyze_sample, scan_yara_rules
from .verdict import MitreTechniqueInfo, VerdictSummary, calculate_verdict

__all__ = [
    "StaticAnalysisResult",
    "analyze_sample",
    "scan_yara_rules",
    "ProcessNodeData",
    "build_process_tree",
    "build_unified_timeline",
    "VerdictSummary",
    "MitreTechniqueInfo",
    "calculate_verdict",
    "generate_forensic_report",
    "generate_html_report",
]

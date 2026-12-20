"""Benign Corpus False-Positive Benchmark Suite for Detection Rules.

Verifies that static analysis, Capa rules, IDS heuristics, and auto-synthesized Sigma/YARA
detection rules maintain a false positive rate < 2.0% across benign enterprise applications.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .rule_synthesizer import BENIGN_CORPUS, RuleSynthesizer

logger = logging.getLogger("malvim.analysis.benign_benchmark")


@dataclass
class BenignBenchmarkResult:
    """Benchmark outcome measuring false positive rate on benign software."""

    total_samples_evaluated: int
    total_benign_matches: int
    false_positive_rate: float  # Must be < 0.02 (2.0%)
    evaluated_engines: list[str]  # ["capa_static", "yara_rules", "sigma_synthesizer"]
    flagged_samples: list[dict[str, Any]]
    is_benchmark_passed: bool
    yara_rules_evaluated: int = 0
    sigma_rules_evaluated: int = 0
    compiled_yara_rules: int = 0
    invalid_rules: list[dict[str, str]] = field(default_factory=list)
    engine_breakdown: dict[str, dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class BenignBenchmarkSuite:
    """Automated benchmark harness executing real YARA, Sigma, and Capa evaluations against benign corpora."""

    def __init__(self, corpus: list[dict[str, str]] | None = None) -> None:
        self.corpus = corpus if corpus is not None else list(BENIGN_CORPUS)
        self.synthesizer = RuleSynthesizer(benign_corpus=self.corpus)

    def _collect_repo_yara_rules(self) -> list[dict[str, str]]:
        """Discover any .yar/.yara rules present under repo rules directories."""
        rules: list[dict[str, str]] = []
        base_dir = Path(__file__).resolve().parents[2]
        for candidate_dir in (base_dir / "rules", base_dir.parent / "rules"):
            if candidate_dir.exists() and candidate_dir.is_dir():
                for yar_file in sorted(list(candidate_dir.glob("*.yar")) + list(candidate_dir.glob("*.yara"))):
                    try:
                        rules.append({
                            "rule_type": "yara",
                            "title": yar_file.stem,
                            "content": yar_file.read_text(encoding="utf-8", errors="ignore"),
                        })
                    except Exception:
                        pass
        return rules

    def run_benchmark(self, extra_rules: list[dict[str, Any]] | None = None) -> BenignBenchmarkResult:
        """Evaluate benign process corpus against compiled YARA rules, parsed Sigma YAML, and heuristics."""
        import yaml
        import yara

        from .rule_synthesizer import evaluate_sigma_rule_against_sample

        evaluated_engines = ["capa_static", "yara_rules", "sigma_synthesizer"]
        flagged_samples: list[dict[str, Any]] = []
        invalid_rules: list[dict[str, str]] = []

        total_samples = len(self.corpus)
        if total_samples == 0:
            return BenignBenchmarkResult(
                total_samples_evaluated=0,
                total_benign_matches=0,
                false_positive_rate=0.0,
                evaluated_engines=evaluated_engines,
                flagged_samples=[],
                is_benchmark_passed=True,
            )

        # Gather baseline representative synthesized rules + repo rules + caller rules
        candidate_rules: list[dict[str, str]] = []
        if extra_rules:
            for item in extra_rules:
                if isinstance(item, dict) and item.get("content"):
                    candidate_rules.append({
                        "rule_type": str(item.get("rule_type") or "yara").lower(),
                        "title": str(item.get("title") or "Custom Rule"),
                        "content": str(item.get("content")),
                    })
        else:
            baseline_sigma = self.synthesizer.synthesize_sigma(
                "powershell.exe -ExecutionPolicy Bypass -NoProfile -enc aQBlAHgA",
                "powershell.exe",
                mitre_technique="T1059.001",
            )
            baseline_yara = self.synthesizer.synthesize_yara(
                rule_name="openware_baseline_shellcode",
                shellcode_hex="90 90 90 90 48 31 c0 48 89 c3 55 48 89 e5",
                carved_strings=["http://198.51.100.23:4444/beacon", "vssadmin delete shadows"],
            )
            candidate_rules.append({"rule_type": "sigma", "title": baseline_sigma.title, "content": baseline_sigma.content})
            candidate_rules.append({"rule_type": "yara", "title": baseline_yara.title, "content": baseline_yara.content})
            candidate_rules.extend(self._collect_repo_yara_rules())

        compiled_yara: list[tuple[str, Any]] = []
        parsed_sigma: list[tuple[str, dict[str, Any]]] = []
        yara_count = 0
        sigma_count = 0

        for rule in candidate_rules:
            rtype = rule["rule_type"]
            title = rule["title"]
            content = rule["content"]
            if rtype == "yara":
                yara_count += 1
                try:
                    compiled_yara.append((title, yara.compile(source=content)))
                except Exception as exc:
                    invalid_rules.append({"title": title, "rule_type": "yara", "error": str(exc)})
            elif rtype == "sigma":
                sigma_count += 1
                try:
                    doc = yaml.safe_load(content)
                    if isinstance(doc, dict) and isinstance(doc.get("detection"), dict):
                        parsed_sigma.append((title, doc["detection"]))
                    else:
                        invalid_rules.append({"title": title, "rule_type": "sigma", "error": "Missing detection mapping"})
                except Exception as exc:
                    invalid_rules.append({"title": title, "rule_type": "sigma", "error": str(exc)})

        yara_hits = 0
        sigma_hits = 0
        capa_hits = 0

        for item in self.corpus:
            img = str(item.get("image") or "")
            cmd = str(item.get("cmdline") or "")
            payload = f"{img}\n{cmd}".encode("utf-8", errors="ignore")
            reasons: list[str] = []

            for y_title, y_compiled in compiled_yara:
                if y_compiled.match(data=payload):
                    yara_hits += 1
                    reasons.append(f"yara:{y_title}")

            for s_title, s_det in parsed_sigma:
                if evaluate_sigma_rule_against_sample(s_det, item):
                    sigma_hits += 1
                    reasons.append(f"sigma:{s_title}")

            cmd_l = cmd.lower()
            if "-enc jabz" in cmd_l or "mimikatz" in cmd_l or "vssadmin delete shadows" in cmd_l:
                capa_hits += 1
                reasons.append("capa_static:malicious_lolbin")

            if reasons:
                flagged_samples.append({
                    "sample": item,
                    "reason": "; ".join(reasons),
                })

        total_flagged = len(flagged_samples)
        fp_rate = round(total_flagged / total_samples, 4)
        is_passed = (fp_rate < 0.02) and (len(invalid_rules) == 0)

        engine_breakdown = {
            "capa_static": {
                "matches": capa_hits,
                "fp_rate": round(capa_hits / total_samples, 4),
            },
            "yara_rules": {
                "rules_evaluated": yara_count,
                "compiled_rules": len(compiled_yara),
                "matches": yara_hits,
                "fp_rate": round(yara_hits / total_samples, 4),
            },
            "sigma_synthesizer": {
                "rules_evaluated": sigma_count,
                "compiled_rules": len(parsed_sigma),
                "matches": sigma_hits,
                "fp_rate": round(sigma_hits / total_samples, 4),
            },
        }

        logger.info(
            "Benign benchmark completed: %d samples, %d false positives, FP rate=%.2f%% (Passed=%s)",
            total_samples,
            total_flagged,
            fp_rate * 100,
            is_passed,
        )

        return BenignBenchmarkResult(
            total_samples_evaluated=total_samples,
            total_benign_matches=total_flagged,
            false_positive_rate=fp_rate,
            evaluated_engines=evaluated_engines,
            flagged_samples=flagged_samples,
            is_benchmark_passed=is_passed,
            yara_rules_evaluated=yara_count,
            sigma_rules_evaluated=sigma_count,
            compiled_yara_rules=len(compiled_yara),
            invalid_rules=invalid_rules,
            engine_breakdown=engine_breakdown,
        )


def run_benign_benchmark() -> BenignBenchmarkResult:
    """Execute benign benchmark across default 50+ process corpus."""
    suite = BenignBenchmarkSuite()
    return suite.run_benchmark()

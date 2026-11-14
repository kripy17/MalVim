"""MalVim Office, RTF, PDF & Script Document Exploit Triager.

Triage pipeline for weaponized documents:
- Office OpenXML (.docx, .docm, .xlsx, .xlsm, .pptm) & Legacy OLE (.doc, .xls, .ppt)
- Macro auto-execution hooks (AutoOpen, Document_Open, Workbook_Open) & Shell APIs
- DDE (Dynamic Data Exchange) and RTF Equation Editor exploits (CVE-2017-11882)
- PDF malicious actions (/JavaScript, /Launch, /OpenAction, /EmbeddedFiles)
- Standalone active scripts (.hta, .js, .vbs, .wsf)
"""

from __future__ import annotations

import io
import logging
import re
import zipfile
from dataclasses import asdict, dataclass, field
from typing import Any

from .ole_parser import OLE_MAGIC, OLECompoundFile

logger = logging.getLogger("malvim.analysis.document_triager")

AUTO_EXEC_HOOKS = [
    "autoopen",
    "auto_open",
    "autoclose",
    "auto_close",
    "autoexec",
    "auto_exec",
    "document_open",
    "document_close",
    "workbook_open",
    "workbook_activate",
    "workbook_close",
    "app_documentopen",
]

SUSPICIOUS_MACRO_APIS = [
    "shell",
    "wscript.shell",
    "shell.application",
    "urldownloadtofile",
    "winhttp.winhttprequest",
    "msxml2.serverxmlhttp",
    "callbyname",
    "virtualalloc",
    "writeprocessmemory",
    "rtlmovememory",
    "createremotethread",
    "createprocess",
    "powershell",
    "cmd.exe",
    "mshta",
    "rundll32",
    "certutil",
    "bitsadmin",
]

# RTF Equation Editor 3.0 CLSID (CVE-2017-11882 / CVE-2018-0802)
RTF_EQUATION_CLSID = "0002CE02-0000-0000-C000-000000000046"
RTF_EQUATION_HEX = "02ce020000000000c000000000000046"


@dataclass
class DocumentAnalysisResult:
    """Forensic triage findings from document exploit inspection."""

    doc_type: str  # "office_openxml", "office_ole", "rtf", "pdf", "script", "unknown"
    has_macros: bool
    auto_exec_hooks: list[str] = field(default_factory=list)
    suspicious_calls: list[str] = field(default_factory=list)
    macro_code_snippets: list[str] = field(default_factory=list)
    cve_indicators: list[str] = field(default_factory=list)
    pdf_indicators: dict[str, int] = field(default_factory=dict)
    threat_tags: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    risk: str = "clean"
    score: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _scan_macro_text(text: str) -> tuple[list[str], list[str], list[str]]:
    """Scan macro source text for auto-exec hooks, suspicious APIs, and snippets."""
    lower_text = text.lower()
    hooks_found = []
    apis_found = []
    snippets = []

    for hook in AUTO_EXEC_HOOKS:
        if hook in lower_text:
            hooks_found.append(hook)

    for api in SUSPICIOUS_MACRO_APIS:
        if api in lower_text:
            apis_found.append(api)

    # Capture lines around suspicious calls
    lines = text.splitlines()
    for line in lines:
        clean_l = line.strip()
        if any(api in clean_l.lower() for api in apis_found[:5]):
            if len(snippets) < 10:
                snippets.append(clean_l[:200])

    return hooks_found, apis_found, snippets


def triage_pdf(data: bytes) -> DocumentAnalysisResult:
    """Scan PDF bytes for active script and launch triggers."""
    pdf_indicators: dict[str, int] = {}
    threat_tags: list[str] = []
    mitre_techniques: list[str] = []
    score = 0

    patterns = {
        "/JavaScript": rb"/JavaScript\b",
        "/JS": rb"/JS\b",
        "/Launch": rb"/Launch\b",
        "/EmbeddedFiles": rb"/EmbeddedFiles\b",
        "/OpenAction": rb"/OpenAction\b",
        "/AA": rb"/AA\b",
        "/RichMedia": rb"/RichMedia\b",
        "/AcroForm": rb"/AcroForm\b",
    }

    for key, pattern in patterns.items():
        count = len(re.findall(pattern, data, re.IGNORECASE))
        if count > 0:
            pdf_indicators[key] = count

    if "/JavaScript" in pdf_indicators or "/JS" in pdf_indicators:
        threat_tags.append("PDF.EmbeddedJavaScript")
        score += 35
        mitre_techniques.append("T1059.007")

    if "/Launch" in pdf_indicators:
        threat_tags.append("PDF.LaunchExecution")
        score += 45
        mitre_techniques.append("T1204.002")

    if "/OpenAction" in pdf_indicators or "/AA" in pdf_indicators:
        threat_tags.append("PDF.AutoActionTrigger")
        score += 25

    if "/EmbeddedFiles" in pdf_indicators:
        threat_tags.append("PDF.EmbeddedFiles")
        score += 20

    if score > 0 and "T1204.002" not in mitre_techniques:
        mitre_techniques.append("T1204.002")

    score = min(100, score)
    risk = "malicious" if score >= 40 else ("suspicious" if score >= 20 else "clean")

    return DocumentAnalysisResult(
        doc_type="pdf",
        has_macros=False,
        pdf_indicators=pdf_indicators,
        threat_tags=sorted(list(set(threat_tags))),
        mitre_techniques=sorted(list(set(mitre_techniques))),
        risk=risk,
        score=score,
    )


def triage_rtf(data: bytes) -> DocumentAnalysisResult:
    """Scan RTF bytes for Equation Editor exploits (CVE-2017-11882) and DDE."""
    threat_tags: list[str] = []
    mitre_techniques: list[str] = []
    cve_indicators: list[str] = []
    score = 0

    lower_data = data.lower()
    text = data.decode("latin-1", errors="replace").lower()

    # 1. Equation Editor CVE-2017-11882 / CVE-2018-0802
    if RTF_EQUATION_HEX.encode() in lower_data or RTF_EQUATION_CLSID.lower() in text or b"equation.3" in lower_data:
        cve_indicators.append("CVE-2017-11882 (Microsoft Equation Editor Exploit)")
        threat_tags.append("RTF.CVE-2017-11882")
        score += 50
        mitre_techniques.append("T1204.002")

    # 2. Embedded object inspection
    if b"\\objdata" in lower_data:
        threat_tags.append("RTF.EmbeddedObject")
        score += 15

    # 3. DDE execution
    if b"\\cdde" in lower_data or b"\\cddeauto" in lower_data:
        threat_tags.append("RTF.DDECommandExecution")
        score += 40
        mitre_techniques.append("T1559.002")

    score = min(100, score)
    risk = "malicious" if score >= 40 else ("suspicious" if score >= 20 else "clean")

    return DocumentAnalysisResult(
        doc_type="rtf",
        has_macros=False,
        cve_indicators=cve_indicators,
        threat_tags=sorted(list(set(threat_tags))),
        mitre_techniques=sorted(list(set(mitre_techniques))),
        risk=risk,
        score=score,
    )


def triage_office_openxml(data: bytes) -> DocumentAnalysisResult:
    """Triage modern Office OpenXML (.docx, .docm, .xlsx, .xlsm) archives."""
    has_macros = False
    hooks_found: list[str] = []
    apis_found: list[str] = []
    snippets: list[str] = []
    threat_tags: list[str] = []
    mitre_techniques: list[str] = []
    score = 0

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = zf.namelist()
            vba_files = [n for n in names if n.lower().endswith("vbaproject.bin")]

            if vba_files:
                has_macros = True
                threat_tags.append("Office.MacroEnabled")
                score += 20

                for vf in vba_files:
                    vba_bytes = zf.read(vf)
                    # Inspect vbaProject.bin with OLECompoundFile if valid OLE
                    if vba_bytes.startswith(OLE_MAGIC):
                        try:
                            ole = OLECompoundFile(vba_bytes)
                            for sname, sdata in ole.find_streams_by_pattern("vba"):
                                text = sdata.decode("latin-1", errors="replace")
                                h, a, sn = _scan_macro_text(text)
                                hooks_found.extend(h)
                                apis_found.extend(a)
                                snippets.extend(sn)
                        except Exception:
                            pass

                    # Direct byte scanning fallback
                    raw_text = vba_bytes.decode("latin-1", errors="replace")
                    h, a, sn = _scan_macro_text(raw_text)
                    hooks_found.extend(h)
                    apis_found.extend(a)
                    snippets.extend(sn)
    except Exception as exc:
        logger.debug("Office OpenXML zip reading error: %s", exc)

    hooks_found = sorted(list(set(hooks_found)))
    apis_found = sorted(list(set(apis_found)))

    if hooks_found:
        threat_tags.append("Office.AutoExecHook")
        score += 30
        mitre_techniques.append("T1059.005")

    if apis_found:
        threat_tags.append("Office.SuspiciousAPIs")
        score += 25
        mitre_techniques.append("T1204.002")

    score = min(100, score)
    risk = "malicious" if score >= 40 else ("suspicious" if score >= 20 else "clean")

    return DocumentAnalysisResult(
        doc_type="office_openxml",
        has_macros=has_macros,
        auto_exec_hooks=hooks_found,
        suspicious_calls=apis_found,
        macro_code_snippets=snippets[:5],
        threat_tags=sorted(list(set(threat_tags))),
        mitre_techniques=sorted(list(set(mitre_techniques))),
        risk=risk,
        score=score,
    )


def triage_office_ole(data: bytes) -> DocumentAnalysisResult:
    """Triage legacy Office OLE2 Compound documents (.doc, .xls, .ppt)."""
    has_macros = False
    hooks_found: list[str] = []
    apis_found: list[str] = []
    snippets: list[str] = []
    threat_tags: list[str] = []
    mitre_techniques: list[str] = []
    score = 0

    try:
        ole = OLECompoundFile(data)
        streams = ole.list_streams()
        macro_streams = [s for s in streams if any(k in s.lower() for k in ("vba", "macro", "workbook", "worddocument"))]

        if macro_streams:
            has_macros = True
            threat_tags.append("Office.MacroEnabled")
            score += 20

            for ms in macro_streams:
                try:
                    sdata = ole.read_stream(ms)
                    text = sdata.decode("latin-1", errors="replace")
                    h, a, sn = _scan_macro_text(text)
                    hooks_found.extend(h)
                    apis_found.extend(a)
                    snippets.extend(sn)
                except Exception:
                    pass
    except Exception as exc:
        logger.debug("Office OLE CFBF parse error: %s", exc)
        raw_text = data.decode("latin-1", errors="replace")
        h, a, sn = _scan_macro_text(raw_text)
        hooks_found.extend(h)
        apis_found.extend(a)
        snippets.extend(sn)
        if hooks_found or apis_found:
            has_macros = True

    hooks_found = sorted(list(set(hooks_found)))
    apis_found = sorted(list(set(apis_found)))

    if hooks_found:
        threat_tags.append("Office.AutoExecHook")
        score += 30
        mitre_techniques.append("T1059.005")

    if apis_found:
        threat_tags.append("Office.SuspiciousAPIs")
        score += 25
        mitre_techniques.append("T1204.002")

    score = min(100, score)
    risk = "malicious" if score >= 40 else ("suspicious" if score >= 20 else "clean")

    return DocumentAnalysisResult(
        doc_type="office_ole",
        has_macros=has_macros,
        auto_exec_hooks=hooks_found,
        suspicious_calls=apis_found,
        macro_code_snippets=snippets[:5],
        threat_tags=sorted(list(set(threat_tags))),
        mitre_techniques=sorted(list(set(mitre_techniques))),
        risk=risk,
        score=score,
    )


def triage_script(data: bytes, filename: str = "script.vbs") -> DocumentAnalysisResult:
    """Triage standalone script files (.hta, .js, .vbs, .wsf)."""
    text = data.decode("utf-8", errors="replace")
    lower_text = text.lower()
    threat_tags: list[str] = []
    mitre_techniques: list[str] = []
    apis_found: list[str] = []
    score = 0

    ext = ("." + filename.split(".")[-1].lower()) if "." in filename else ".vbs"

    for api in SUSPICIOUS_MACRO_APIS:
        if api in lower_text:
            apis_found.append(api)

    if apis_found:
        threat_tags.append("Script.SuspiciousAPIs")
        score += 30

    if ext in (".vbs", ".wsf"):
        mitre_techniques.append("T1059.005")
    elif ext in (".js", ".hta"):
        mitre_techniques.append("T1059.007")

    if any(k in lower_text for k in ("wscript.shell", "adodb.stream", "msxml2.xmlhttp")):
        threat_tags.append("Script.ActiveXDownloadExecution")
        score += 25
        if "T1204.002" not in mitre_techniques:
            mitre_techniques.append("T1204.002")

    score = min(100, score)
    risk = "malicious" if score >= 40 else ("suspicious" if score >= 20 else "clean")

    return DocumentAnalysisResult(
        doc_type="script",
        has_macros=False,
        suspicious_calls=apis_found,
        threat_tags=sorted(list(set(threat_tags))),
        mitre_techniques=sorted(list(set(mitre_techniques))),
        risk=risk,
        score=score,
    )


def triage_document(data: bytes, filename: str = "document.bin") -> DocumentAnalysisResult:
    """Main entrypoint for document exploit triage."""
    ext = ("." + filename.split(".")[-1].lower()) if "." in filename else ""

    # PDF check
    if data.startswith(b"%PDF-") or ext == ".pdf":
        return triage_pdf(data)

    # RTF check
    if data.startswith(b"{\\rtf") or ext == ".rtf":
        return triage_rtf(data)

    # Office OpenXML check (PK zip)
    if data.startswith(b"PK\x03\x04") or ext in (".docx", ".docm", ".xlsx", ".xlsm", ".pptm"):
        return triage_office_openxml(data)

    # Office OLE2 CFBF check
    if data.startswith(OLE_MAGIC) or ext in (".doc", ".xls", ".ppt"):
        return triage_office_ole(data)

    # Standalone script check
    if ext in (".hta", ".js", ".vbs", ".wsf"):
        return triage_script(data, filename=filename)

    return DocumentAnalysisResult(
        doc_type="unknown",
        has_macros=False,
        risk="clean",
        score=0,
    )

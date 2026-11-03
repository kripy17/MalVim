"""MalVim Mandiant capa Static Capability Engine.

High-performance, clean-room capability matching engine. Evaluates binary
code patterns, API symbols, and behavioral strings against high-priority
curated rules to attribute MITRE ATT&CK techniques prior to dynamic detonation.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

logger = logging.getLogger("malvim.analysis.capa_engine")


@dataclass
class CapabilityMatch:
    """A matched capability rule with metadata and MITRE ATT&CK mapping."""

    name: str
    namespace: str
    description: str
    attack_ids: list[str] = field(default_factory=list)
    scope: str = "file"
    matched_features: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CapaAnalysisResult:
    """Aggregated capability analysis report for a sample binary."""

    capabilities: list[CapabilityMatch] = field(default_factory=list)
    attack_mapping: dict[str, list[str]] = field(default_factory=dict)
    total_capabilities: int = 0
    namespaces: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "capabilities": [c.to_dict() for c in self.capabilities],
            "attack_mapping": self.attack_mapping,
            "total_capabilities": self.total_capabilities,
            "namespaces": self.namespaces,
        }


class CapaRule:
    """Rule definition evaluating raw binary bytes for specific malware capability."""

    def __init__(
        self,
        name: str,
        namespace: str,
        description: str,
        attack_ids: list[str],
        evaluator: Callable[[bytes, bytes], tuple[bool, list[str]]],
        scope: str = "file",
    ):
        self.name = name
        self.namespace = namespace
        self.description = description
        self.attack_ids = attack_ids
        self.evaluator = evaluator
        self.scope = scope

    def match(self, raw_data: bytes, data_lower: bytes) -> CapabilityMatch | None:
        matched, features = self.evaluator(raw_data, data_lower)
        if matched:
            return CapabilityMatch(
                name=self.name,
                namespace=self.namespace,
                description=self.description,
                attack_ids=list(self.attack_ids),
                scope=self.scope,
                matched_features=features,
            )
        return None


# Helper to check if any or multiple substrings exist in lowercased bytes
def _find_substrings(data_lower: bytes, targets: list[str]) -> list[str]:
    hits: list[str] = []
    for t in targets:
        b = t.lower().encode("ascii", errors="ignore")
        if b in data_lower:
            hits.append(t)
    return hits


# ==============================================================================
# Built-In Curated Community Capability Rule Library (~20 High-Priority Rules)
# ==============================================================================

def _rule_anti_debug_win(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "outputdebugstringa",
        "outputdebugstringw",
        "ntqueryinformationprocess",
        "ntsetinformationthread",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_anti_debug_linux(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = ["ptrace", "tracerpid", "/proc/self/status", "p_traced"]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_anti_vm(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "vmware",
        "vbox",
        "qemu",
        "virtio",
        "bochs",
        "xen",
        "red hat",
        "seabios",
        "ami bios",
        "sandbox",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_sleep_evasion(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "start-sleep",
        "timeout.exe",
        "timeout /t",
        "ping 127.0.0.1",
        "nanosleep",
        "waitforsingleobject",
        "sleepex",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_process_hollowing(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "virtualallocex",
        "writeprocessmemory",
        "setthreadcontext",
        "resumethread",
        "ntunmapviewofsection",
        "createprocess",
        "zwunmapviewofsection",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 3, hits


def _rule_remote_thread_injection(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    thread_apis = ["createremotethread", "ntcreatethreadex", "rtlcreateuserthread"]
    mem_apis = ["virtualallocex", "writeprocessmemory", "openprocess"]
    t_hits = _find_substrings(lower, thread_apis)
    m_hits = _find_substrings(lower, mem_apis)
    matched = len(t_hits) >= 1 and len(m_hits) >= 1
    return matched, t_hits + m_hits


def _rule_reflective_dll(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "reflectiveloader",
        "virtualprotect",
        "getprocaddress",
        "loadlibrarya",
        "loadlibraryw",
        "dllregisterserver",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 3, hits


def _rule_run_keys_persistence(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        r"currentversion\run",
        r"currentversion\runonce",
        r"software\microsoft\windows\currentversion\run",
        r"software\microsoft\windows\currentversion\policies\explorer\run",
        "regsetvalueex",
        "regcreatekey",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_service_persistence(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "createservicea",
        "createservicew",
        "openscmanager",
        "sc.exe create",
        "sc start",
        "startservicectrldispatcher",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_scheduled_task(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "schtasks /create",
        "schtasks.exe",
        "itaskservice",
        "registertaskdefinition",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_cron_persistence(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "/etc/cron",
        "/etc/crontab",
        "/var/spool/cron",
        "crontab -",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_lsass_dump(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "lsass.exe",
        "minidumpwritedump",
        "sekurlsa",
        "logonpasswords",
        "sedebugprivilege",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_browser_stealer(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "login data",
        "key4.db",
        "logins.json",
        "cryptunprotectdata",
        "web data",
        "cookies.sqlite",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_account_harvest(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "/etc/shadow",
        "/etc/passwd",
        "/etc/security/opasswd",
        "getpwnam",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_raw_sockets(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = ["wsastartup", "getaddrinfo", "connect", "sendto", "socket", "af_inet"]
    hits = _find_substrings(lower, features)
    return len(hits) >= 2, hits


def _rule_http_c2_gate(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "gate.php",
        "panel.php",
        "upload.php",
        "login.php",
        "httpsendrequesta",
        "httpsendrequestw",
        "internetopenurla",
        "curl_easy_perform",
        "curl -x post",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_crypto_miner(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "stratum+tcp://",
        "stratum+ssl://",
        "mining.subscribe",
        "mining.authorize",
        "supportxmr.com",
        "xmrig",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_defender_tamper(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "disableantispyware",
        "disablerealtimemonitoring",
        "set-mppreference",
        "add-mppreference",
        "exclusionpath",
        "disablebehaviorinspection",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_shadow_copy_delete(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "vssadmin delete shadows",
        "vssadmin.exe delete shadows",
        "wmic shadowcopy delete",
        "resize shadowstorage",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


def _rule_ransomware_encrypt(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    enc_apis = ["cryptencrypt", "bcryptencrypt", "aes_encrypt", "rsa_encrypt", "cryptgenrandom"]
    ransom_notes = ["readme_decrypt", ".locked", "how_to_recover", "your files are encrypted", "restore-my-files"]
    e_hits = _find_substrings(lower, enc_apis)
    n_hits = _find_substrings(lower, ransom_notes)
    matched = (len(e_hits) >= 1 and len(n_hits) >= 1) or len(n_hits) >= 1
    return matched, e_hits + n_hits


def _rule_system_discovery(raw: bytes, lower: bytes) -> tuple[bool, list[str]]:
    features = [
        "getsysteminfo",
        "getnativesysteminfo",
        "getcomputernamea",
        "uname -a",
        "/proc/cpuinfo",
        "systeminfo.exe",
    ]
    hits = _find_substrings(lower, features)
    return len(hits) >= 1, hits


CAPA_RULES: list[CapaRule] = [
    CapaRule(
        name="check for debugger (Windows)",
        namespace="anti-analysis/anti-debugging",
        description="Checks for debugger presence via WinAPI (IsDebuggerPresent, CheckRemoteDebuggerPresent)",
        attack_ids=["T1622"],
        evaluator=_rule_anti_debug_win,
    ),
    CapaRule(
        name="check for debugger (Linux ptrace)",
        namespace="anti-analysis/anti-debugging",
        description="Detects debugging on Linux via ptrace or TracerPid",
        attack_ids=["T1622"],
        evaluator=_rule_anti_debug_linux,
    ),
    CapaRule(
        name="check for hypervisor or sandbox indicators",
        namespace="anti-analysis/anti-vm",
        description="Detects virtualization and analysis environments (VMware, VirtualBox, QEMU, KVM)",
        attack_ids=["T1497.001"],
        evaluator=_rule_anti_vm,
    ),
    CapaRule(
        name="delay execution via sleep or timeout",
        namespace="anti-analysis/time-evasion",
        description="Stalls execution using sleep, timeout, or pause loops to evade dynamic sandboxes",
        attack_ids=["T1497.003"],
        evaluator=_rule_sleep_evasion,
    ),
    CapaRule(
        name="inject code via process hollowing",
        namespace="execution/process-injection",
        description="Hollows target process memory and overwrites executable section with payload",
        attack_ids=["T1055.012"],
        evaluator=_rule_process_hollowing,
    ),
    CapaRule(
        name="inject code via remote thread",
        namespace="execution/process-injection",
        description="Allocates memory in target process and creates remote thread execution",
        attack_ids=["T1055.002"],
        evaluator=_rule_remote_thread_injection,
    ),
    CapaRule(
        name="execute shellcode or reflective dll",
        namespace="execution/process-injection",
        description="Loads code reflectively into memory and changes page permissions to RWX",
        attack_ids=["T1055.001"],
        evaluator=_rule_reflective_dll,
    ),
    CapaRule(
        name="persist via Run registry keys",
        namespace="persistence/registry",
        description="Writes autorun payload to Windows Registry Run or RunOnce keys",
        attack_ids=["T1547.001"],
        evaluator=_rule_run_keys_persistence,
    ),
    CapaRule(
        name="persist via Windows Service installation",
        namespace="persistence/service",
        description="Installs and configures auto-start Windows system service",
        attack_ids=["T1543.003"],
        evaluator=_rule_service_persistence,
    ),
    CapaRule(
        name="persist via Scheduled Task",
        namespace="persistence/scheduled-task",
        description="Registers recurring scheduled task in Task Scheduler",
        attack_ids=["T1053.005"],
        evaluator=_rule_scheduled_task,
    ),
    CapaRule(
        name="persist via cron job (Linux)",
        namespace="persistence/cron",
        description="Appends payload execution to /etc/crontab or user cron directory",
        attack_ids=["T1053.003"],
        evaluator=_rule_cron_persistence,
    ),
    CapaRule(
        name="access LSASS process memory",
        namespace="credential-access/lsass",
        description="Targets LSASS process memory to extract plaintext credentials and hashes",
        attack_ids=["T1003.001"],
        evaluator=_rule_lsass_dump,
    ),
    CapaRule(
        name="steal web browser credentials",
        namespace="credential-access/browser",
        description="Accesses Chrome, Firefox, or Edge SQLite database stores for saved passwords and cookies",
        attack_ids=["T1555.003"],
        evaluator=_rule_browser_stealer,
    ),
    CapaRule(
        name="harvest system account databases (Linux)",
        namespace="credential-access/account",
        description="Reads /etc/passwd or /etc/shadow credential files",
        attack_ids=["T1003.008"],
        evaluator=_rule_account_harvest,
    ),
    CapaRule(
        name="communicate over raw sockets",
        namespace="communication/socket",
        description="Initiates low-level network communication using socket and connect APIs",
        attack_ids=["T1095"],
        evaluator=_rule_raw_sockets,
    ),
    CapaRule(
        name="communicate via HTTP POST gate",
        namespace="communication/c2",
        description="Connects to web C2 gate or exfiltration endpoint via HTTP POST",
        attack_ids=["T1071.001"],
        evaluator=_rule_http_c2_gate,
    ),
    CapaRule(
        name="mine cryptocurrency (Stratum protocol)",
        namespace="impact/resource-hijacking",
        description="Joins cryptocurrency mining pool using Stratum RPC mining protocol",
        attack_ids=["T1496"],
        evaluator=_rule_crypto_miner,
    ),
    CapaRule(
        name="tamper with Windows Defender or Antivirus",
        namespace="defense-evasion/tampering",
        description="Disables Microsoft Defender, real-time protection, or configures AV folder exclusions",
        attack_ids=["T1562.001"],
        evaluator=_rule_defender_tamper,
    ),
    CapaRule(
        name="inhibit system recovery via shadow copy deletion",
        namespace="defense-evasion/shadow-copies",
        description="Deletes Volume Shadow Copies (vssadmin) to prevent system restore",
        attack_ids=["T1490"],
        evaluator=_rule_shadow_copy_delete,
    ),
    CapaRule(
        name="encrypt files for impact (Ransomware)",
        namespace="impact/ransomware",
        description="Encrypts filesystem assets and generates ransom note instructions",
        attack_ids=["T1486"],
        evaluator=_rule_ransomware_encrypt,
    ),
    CapaRule(
        name="query system and hardware configuration",
        namespace="discovery/system-info",
        description="Gathers operating system version, hostname, and CPU hardware details",
        attack_ids=["T1082"],
        evaluator=_rule_system_discovery,
    ),
]


def analyze_binary(content: bytes, filename: str = "") -> CapaAnalysisResult:
    """Analyze executable bytes against capability rule library.

    Returns structured CapaAnalysisResult with attributed MITRE ATT&CK techniques.
    """
    if not content:
        return CapaAnalysisResult()

    data_lower = content.lower()
    capabilities: list[CapabilityMatch] = []
    attack_mapping: dict[str, list[str]] = {}
    namespaces_set: set[str] = set()

    for rule in CAPA_RULES:
        match = rule.match(content, data_lower)
        if match:
            capabilities.append(match)
            namespaces_set.add(match.namespace.split("/")[0])
            for attack_id in match.attack_ids:
                if attack_id not in attack_mapping:
                    attack_mapping[attack_id] = []
                attack_mapping[attack_id].append(match.name)

    return CapaAnalysisResult(
        capabilities=capabilities,
        attack_mapping=attack_mapping,
        total_capabilities=len(capabilities),
        namespaces=sorted(list(namespaces_set)),
    )

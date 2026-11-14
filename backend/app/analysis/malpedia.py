"""MalVim Malpedia Malware Family Normalization Engine.

Provides an offline curated catalog of 30+ top commodity, enterprise, and APT
malware families, mapping disparate signature names, RAT decoder outputs, and
YARA matches to authoritative Malpedia identifiers, canonical names, categories,
known threat actors, ATT&CK techniques, and reference URLs.
Zero external cloud or network dependencies.
"""

from __future__ import annotations

import logging
import re
from dataclasses import asdict, dataclass, field
from typing import Any

logger = logging.getLogger("malvim.analysis.malpedia")


@dataclass
class MalpediaEntry:
    """Authoritative Malpedia family intelligence record."""

    canonical_name: str
    family_id: str
    category: str  # infostealer, c2_framework, rat, trojan, ransomware, loader, botnet
    aliases: list[str] = field(default_factory=list)
    common_actors: list[str] = field(default_factory=list)
    description: str = ""
    mitre_techniques: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Offline curated catalog of 35 prominent enterprise & commodity malware families
_MALPEDIA_CATALOG: list[MalpediaEntry] = [
    MalpediaEntry(
        canonical_name="RedLine Stealer",
        family_id="win.redline",
        category="infostealer",
        aliases=["redline", "redlinestealer", "redline-stealer", "redlinestealer_payload"],
        common_actors=[],
        description="Commodity .NET infostealer harvesting browser credentials, crypto wallets, VPN sessions, and system telemetry.",
        mitre_techniques=["T1059.001", "T1555.003", "T1005", "T1071.001", "T1082"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.redline"],
    ),
    MalpediaEntry(
        canonical_name="Vidar",
        family_id="win.vidar",
        category="infostealer",
        aliases=["vidar", "vidarstealer", "vidar-stealer", "arkei_fork"],
        common_actors=[],
        description="C++ information stealer fork of Arkei that retrieves configuration and C2 lists via social media descriptions.",
        mitre_techniques=["T1555.003", "T1082", "T1071.001", "T1105"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.vidar"],
    ),
    MalpediaEntry(
        canonical_name="Agent Tesla",
        family_id="win.agent_tesla",
        category="infostealer",
        aliases=["agenttesla", "agent tesla", "agent-tesla", "agent_tesla"],
        common_actors=[],
        description="Widespread .NET keylogger and information stealer capable of exfiltrating sensitive credentials via SMTP, FTP, or HTTP.",
        mitre_techniques=["T1056.001", "T1555.003", "T1071.001", "T1041"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.agent_tesla"],
    ),
    MalpediaEntry(
        canonical_name="Cobalt Strike",
        family_id="win.cobalt_strike",
        category="c2_framework",
        aliases=["cobaltstrike", "cobalt strike", "cobalt_strike", "beacon"],
        common_actors=["FIN7", "Wizard Spider", "APT29"],
        description="Commercial adversary simulation and red team platform widely abused by threat actors for interactive post-exploitation and lateral movement.",
        mitre_techniques=["T1055.002", "T1055.012", "T1071.001", "T1071.004", "T1059"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.cobalt_strike"],
    ),
    MalpediaEntry(
        canonical_name="Sliver",
        family_id="multi.sliver",
        category="c2_framework",
        aliases=["sliver", "sliver c2", "sliver-c2", "bishopfox_sliver"],
        common_actors=[],
        description="Open-source cross-platform adversary emulation and C2 framework written in Go, supporting mTLS, WireGuard, HTTP(S), and DNS beacons.",
        mitre_techniques=["T1059", "T1071.001", "T1071.004", "T1573"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/multi.sliver"],
    ),
    MalpediaEntry(
        canonical_name="Havoc",
        family_id="win.havoc",
        category="c2_framework",
        aliases=["havoc", "havoc c2", "havoc-c2", "demon"],
        common_actors=[],
        description="Modern C2 framework featuring the Demon agent written in C and ASM, equipped with sleep obfuscation and indirect syscalls.",
        mitre_techniques=["T1055", "T1071.001", "T1562.001", "T1497"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.havoc"],
    ),
    MalpediaEntry(
        canonical_name="Emotet",
        family_id="win.emotet",
        category="loader",
        aliases=["emotet", "geodo", "heodo"],
        common_actors=["MUMMY SPIDER"],
        description="Sophisticated modular trojan and malware delivery botnet renowned for weaponized spam email reply-chain hijacking.",
        mitre_techniques=["T1566.001", "T1059.001", "T1105", "T1071.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.emotet"],
    ),
    MalpediaEntry(
        canonical_name="QakBot",
        family_id="win.qakbot",
        category="loader",
        aliases=["qakbot", "qbot", "quakbot", "pinkslipbot"],
        common_actors=["GOLD LAGOON", "Black Basta"],
        description="Modular banking trojan turned enterprise initial-access loader delivering ransomware and secondary Cobalt Strike beacons.",
        mitre_techniques=["T1566.001", "T1055", "T1071.001", "T1059.003"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.qakbot"],
    ),
    MalpediaEntry(
        canonical_name="Remcos",
        family_id="win.remcos",
        category="rat",
        aliases=["remcos", "remcosrat", "remcos rat", "remcos_rat"],
        common_actors=[],
        description="Commercial remote access tool heavily weaponized by threat actors to execute commands, capture keystrokes, and exfiltrate data.",
        mitre_techniques=["T1056.001", "T1071.001", "T1059", "T1082"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.remcos"],
    ),
    MalpediaEntry(
        canonical_name="AsyncRAT",
        family_id="win.asyncrat",
        category="rat",
        aliases=["asyncrat", "async rat", "async_rat"],
        common_actors=[],
        description="Open-source .NET remote administration tool featuring encrypted C2 channels, keylogging, and dynamic payload execution.",
        mitre_techniques=["T1059.001", "T1573", "T1056.001", "T1082"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.asyncrat"],
    ),
    MalpediaEntry(
        canonical_name="LockBit",
        family_id="win.lockbit",
        category="ransomware",
        aliases=["lockbit", "lockbit 2.0", "lockbit 3.0", "lockbit black", "lockbit green"],
        common_actors=["LockBit Supporter"],
        description="High-velocity Ransomware-as-a-Service (RaaS) featuring multi-threaded encryption and shadow copy deletion.",
        mitre_techniques=["T1486", "T1490", "T1059.003", "T1083"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.lockbit"],
    ),
    MalpediaEntry(
        canonical_name="BlackCat / ALPHV",
        family_id="win.blackcat",
        category="ransomware",
        aliases=["blackcat", "alphv", "noberus", "blackcat/alphv"],
        common_actors=["ALPHV"],
        description="Rust-based enterprise ransomware operation offering highly customized encryption modes and targeted domain controller sabotage.",
        mitre_techniques=["T1486", "T1490", "T1059.001", "T1071.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.blackcat"],
    ),
    MalpediaEntry(
        canonical_name="TrickBot",
        family_id="win.trickbot",
        category="trojan",
        aliases=["trickbot", "thetrick", "trickloader"],
        common_actors=["WIZARD SPIDER"],
        description="Advanced modular banking trojan with worm-like propagation capabilities, credential harvesting modules, and Active Directory reconnaissance.",
        mitre_techniques=["T1003.001", "T1021.002", "T1082", "T1071.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.trickbot"],
    ),
    MalpediaEntry(
        canonical_name="SmokeLoader",
        family_id="win.smokeloader",
        category="loader",
        aliases=["smokeloader", "smoke loader", "dloader"],
        common_actors=[],
        description="Modular downloader active since 2011 used to drop secondary payloads; employs heavy anti-analysis and process injection.",
        mitre_techniques=["T1055.012", "T1497.001", "T1105", "T1071.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.smokeloader"],
    ),
    MalpediaEntry(
        canonical_name="DarkComet",
        family_id="win.darkcomet",
        category="rat",
        aliases=["darkcomet", "dark comet", "fynloski"],
        common_actors=[],
        description="Classic Delphi-based Remote Access Tool with extensive surveillance, keystroke logging, and remote execution functionality.",
        mitre_techniques=["T1056.001", "T1071.001", "T1059", "T1082"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.darkcomet"],
    ),
    MalpediaEntry(
        canonical_name="njRAT",
        family_id="win.njrat",
        category="rat",
        aliases=["njrat", "bladabindi", "njw0rm"],
        common_actors=[],
        description="Prolific .NET remote access trojan popular in commodity campaigns with comprehensive keystroke logging, webcam spying, and file access.",
        mitre_techniques=["T1056.001", "T1059.001", "T1082", "T1071.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.njrat"],
    ),
    MalpediaEntry(
        canonical_name="QuasarRAT",
        family_id="win.quasarrat",
        category="rat",
        aliases=["quasarrat", "quasar", "quasar rat", "cine rat"],
        common_actors=[],
        description="Fast and lightweight open-source .NET remote administration tool used by both cybercriminals and state-sponsored APT groups.",
        mitre_techniques=["T1059.001", "T1071.001", "T1555", "T1056.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.quasarrat"],
    ),
    MalpediaEntry(
        canonical_name="LummaC2",
        family_id="win.lummac2",
        category="infostealer",
        aliases=["lummac2", "lumma", "lumma stealer", "lummac2_stealer"],
        common_actors=[],
        description="Fast-evolving C-based information stealer distributed via malvertising and fake software updates to harvest crypto assets and credentials.",
        mitre_techniques=["T1555.003", "T1082", "T1071.001", "T1056"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.lummac2"],
    ),
    MalpediaEntry(
        canonical_name="GuLoader",
        family_id="win.guloader",
        category="loader",
        aliases=["guloader", "cloudey", "vbagent"],
        common_actors=[],
        description="Advanced VB-based downloader that deploys complex anti-analysis techniques to retrieve encrypted shellcode payloads from public cloud storage.",
        mitre_techniques=["T1497.001", "T1055.012", "T1105", "T1027"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.guloader"],
    ),
    MalpediaEntry(
        canonical_name="IcedID",
        family_id="win.icedid",
        category="loader",
        aliases=["icedid", "bokbot"],
        common_actors=["LUNAR SPIDER"],
        description="Modular banking trojan and loader targeting financial institutions and delivering second-stage ransomware.",
        mitre_techniques=["T1566.001", "T1055", "T1071.001", "T1041"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.icedid"],
    ),
    MalpediaEntry(
        canonical_name="Ursnif",
        family_id="win.ursnif",
        category="trojan",
        aliases=["ursnif", "gozi", "isfb", "papras"],
        common_actors=[],
        description="Longstanding banking trojan with web injection and credential theft capabilities, evolved into modular backdoors.",
        mitre_techniques=["T1055", "T1555.003", "T1071.001", "T1056.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.ursnif"],
    ),
    MalpediaEntry(
        canonical_name="Danabot",
        family_id="win.danabot",
        category="trojan",
        aliases=["danabot", "dana bot"],
        common_actors=[],
        description="Delphi-based modular banking trojan and malware distribution platform with automated webinjects and socks proxy support.",
        mitre_techniques=["T1090", "T1055", "T1071.001", "T1555.003"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.danabot"],
    ),
    MalpediaEntry(
        canonical_name="Rhadamanthys",
        family_id="win.rhadamanthys",
        category="infostealer",
        aliases=["rhadamanthys", "rhadamanthys stealer", "rhadamanthys_stealer"],
        common_actors=[],
        description="Sophisticated C++ infostealer with modular plugins, customized virtual machine obfuscation, and credential harvesting.",
        mitre_techniques=["T1027", "T1555.003", "T1082", "T1071.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.rhadamanthys"],
    ),
    MalpediaEntry(
        canonical_name="Stealc",
        family_id="win.stealc",
        category="infostealer",
        aliases=["stealc", "stealc stealer"],
        common_actors=[],
        description="Lightweight C-based infostealer modeled after Vidar and RedLine, targeting browser passwords, cookies, and crypto extensions.",
        mitre_techniques=["T1555.003", "T1082", "T1071.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.stealc"],
    ),
    MalpediaEntry(
        canonical_name="Formbook",
        family_id="win.formbook",
        category="infostealer",
        aliases=["formbook", "xloader", "x-loader"],
        common_actors=[],
        description="Prolific form-grabbing and keylogging infostealer renowned for injecting into Windows processes and extensive hooking.",
        mitre_techniques=["T1056.001", "T1055.002", "T1071.001", "T1555"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.formbook"],
    ),
    MalpediaEntry(
        canonical_name="Lokibot",
        family_id="win.lokibot",
        category="infostealer",
        aliases=["lokibot", "loki", "loki pws", "lokibot_stealer"],
        common_actors=[],
        description="Classic commodity trojan and credential harvester targeting sensitive browser, FTP, and email credentials.",
        mitre_techniques=["T1555.003", "T1071.001", "T1082"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.lokibot"],
    ),
    MalpediaEntry(
        canonical_name="Warzone RAT",
        family_id="win.warzone_rat",
        category="rat",
        aliases=["warzone", "warzonerat", "warzone rat", "ave maria", "avemaria"],
        common_actors=[],
        description="C++ remote access trojan featuring UAC bypass, VNC desktop proxying, and browser credential decryption.",
        mitre_techniques=["T1548.002", "T1056.001", "T1071.001", "T1021.005"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.warzone_rat"],
    ),
    MalpediaEntry(
        canonical_name="Xeno RAT",
        family_id="win.xeno_rat",
        category="rat",
        aliases=["xenorat", "xeno rat", "xeno-rat"],
        common_actors=[],
        description="Modern open-source C# .NET remote access trojan with hidden desktop, audio capture, and reverse proxy functionality.",
        mitre_techniques=["T1059.001", "T1071.001", "T1056.001", "T1090"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.xeno_rat"],
    ),
    MalpediaEntry(
        canonical_name="Mythic",
        family_id="multi.mythic",
        category="c2_framework",
        aliases=["mythic", "apfell", "mythic c2"],
        common_actors=[],
        description="Cross-platform, post-exploit, red-teaming C2 framework supporting custom agents and dynamic communication profiles.",
        mitre_techniques=["T1059", "T1071.001", "T1573", "T1105"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/multi.mythic"],
    ),
    MalpediaEntry(
        canonical_name="Brute Ratel",
        family_id="win.brute_ratel",
        category="c2_framework",
        aliases=["brute ratel", "brc4", "badger", "bruteratel"],
        common_actors=["BlackCat / ALPHV"],
        description="Commercial adversary simulation tool designed to evade modern EDRs using direct syscalls and memory obfuscation.",
        mitre_techniques=["T1055.012", "T1071.001", "T1562.001", "T1059"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.brute_ratel"],
    ),
    MalpediaEntry(
        canonical_name="SystemBC",
        family_id="win.systembc",
        category="trojan",
        aliases=["systembc", "corox", "system bc"],
        common_actors=["FIN12", "Wizard Spider"],
        description="SOCKS5 proxy and backdoor bot used by ransomware affiliates to establish resilient C2 tunnels and conceal traffic.",
        mitre_techniques=["T1090.003", "T1071.001", "T1573"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.systembc"],
    ),
    MalpediaEntry(
        canonical_name="Bumblebee",
        family_id="win.bumblebee",
        category="loader",
        aliases=["bumblebee", "bumble bee", "bumblebee_loader"],
        common_actors=["Conti / TrickBot syndicate"],
        description="High-profile malware loader designed to drop ransomware and Cobalt Strike beacons, utilizing anti-analysis and encrypted payloads.",
        mitre_techniques=["T1497.001", "T1055.012", "T1105", "T1071.001"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.bumblebee"],
    ),
    MalpediaEntry(
        canonical_name="MedusaLocker",
        family_id="win.medusalocker",
        category="ransomware",
        aliases=["medusalocker", "medusa", "medusalocker_ransomware"],
        common_actors=[],
        description="Ransomware strain targeting enterprise networks via RDP compromises and batch script-orchestrated file encryption.",
        mitre_techniques=["T1486", "T1490", "T1059.003"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.medusalocker"],
    ),
    MalpediaEntry(
        canonical_name="Akira",
        family_id="win.akira",
        category="ransomware",
        aliases=["akira", "akira ransomware", "akira_ransomware"],
        common_actors=["Punk Spider"],
        description="Double-extortion ransomware attacking Windows and Linux VMware ESXi environments, utilizing ChaCha20 encryption.",
        mitre_techniques=["T1486", "T1490", "T1021.001", "T1059"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.akira"],
    ),
    MalpediaEntry(
        canonical_name="Amadey",
        family_id="win.amadey",
        category="loader",
        aliases=["amadey", "amadey bot", "amadey_loader"],
        common_actors=[],
        description="Popular downloader and botnet malware used to distribute stealers, keyloggers, and trojans across enterprise endpoints.",
        mitre_techniques=["T1105", "T1071.001", "T1082", "T1059"],
        references=["https://malpedia.caad.fkie.fraunhofer.de/details/win.amadey"],
    ),
]


def _clean_key(text: str) -> str:
    """Normalize a name or alias into a compact alphanumeric lookup key."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


# Build deterministic fast lookup map
_LOOKUP_MAP: dict[str, MalpediaEntry] = {}
for _entry in _MALPEDIA_CATALOG:
    # Direct canonical & family_id
    _LOOKUP_MAP[_clean_key(_entry.canonical_name)] = _entry
    _LOOKUP_MAP[_clean_key(_entry.family_id)] = _entry
    for _alias in _entry.aliases:
        _LOOKUP_MAP[_clean_key(_alias)] = _entry


def normalize_family(name_or_alias: str) -> MalpediaEntry | None:
    """Normalize a raw malware family name, signature, or alias to a Malpedia entry.

    Returns the authoritative MalpediaEntry or None if unmapped.
    """
    if not name_or_alias or not isinstance(name_or_alias, str):
        return None

    cleaned = _clean_key(name_or_alias)
    if not cleaned:
        return None

    # 1. Exact match on normalized key
    if cleaned in _LOOKUP_MAP:
        return _LOOKUP_MAP[cleaned]

    # 2. Substring search for prefix/suffix containment (e.g. "detected_redline_stealer")
    for key, entry in _LOOKUP_MAP.items():
        if len(key) >= 4 and (key in cleaned or cleaned in key):
            return entry

    return None


def get_all_malpedia_families() -> list[MalpediaEntry]:
    """Retrieve full catalog of supported Malpedia entries."""
    return list(_MALPEDIA_CATALOG)


def enrich_verdict_with_malpedia(
    verdict: dict[str, Any] | Any,
    static_sa: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Enrich a verdict dictionary with authoritative Malpedia attribution intelligence."""
    # Convert dataclass or object to dict if needed
    if hasattr(verdict, "to_dict"):
        v_dict = verdict.to_dict()
    elif isinstance(verdict, dict):
        v_dict = dict(verdict)
    else:
        v_dict = {"raw_verdict": str(verdict)}

    # Collect candidate names
    candidates: list[str] = []

    # 1. Extracted config family
    ext_cfg = v_dict.get("extractedConfigs") or v_dict.get("extracted_configs") or {}
    if isinstance(ext_cfg, dict) and ext_cfg.get("family"):
        candidates.append(str(ext_cfg["family"]))

    # 2. Detected signatures
    sigs = v_dict.get("detectedSignatures") or v_dict.get("detected_signatures") or []
    if isinstance(sigs, list):
        for s in sigs:
            if isinstance(s, str):
                candidates.append(s)

    # 3. Tags / static YARA rules
    if static_sa:
        sa_tags = static_sa.get("tags") or []
        for t in sa_tags:
            if isinstance(t, str):
                if t.startswith("malware:"):
                    candidates.append(t.split("malware:", 1)[1])
                else:
                    candidates.append(t)
        sa_rules = static_sa.get("matched_rules") or []
        for r in sa_rules:
            if isinstance(r, dict) and r.get("rule"):
                candidates.append(str(r["rule"]))

    # 4. Detected RAT string
    rat = v_dict.get("detected_rat")
    if rat and isinstance(rat, str):
        candidates.append(rat)

    # Find first matching Malpedia entry
    matched_entry: MalpediaEntry | None = None
    for cand in candidates:
        matched = normalize_family(cand)
        if matched:
            matched_entry = matched
            break

    v_dict["malpedia"] = matched_entry.to_dict() if matched_entry else None
    return v_dict

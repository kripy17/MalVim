"""Wave 38 Tests: Anti-Spoofing Infra Matching, strace -f Detonation Parity & Honest Trace UI."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import socket
import subprocess
import sys
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.analysis.verdict import calculate_verdict  # noqa: E402
from app.hypervisor.virtio_reader import _is_internal_sandbox_infra_event, enrich_event_heuristics  # noqa: E402
from app.telemetry.models import ActorInfo, EventTarget, GuestEvent, is_internal_infra_actor  # noqa: E402


def _load_guest_agent_module():
    agent_path = REPO_ROOT / "guest" / "agent.py"
    spec = importlib.util.spec_from_file_location("malvim_guest_agent_w38", agent_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_infra_actor_rejects_cmdline_spoofing_while_allowing_real_infra() -> None:
    """Malware appending infra tokens in argv must NOT be suppressed as sandbox infrastructure."""
    # Genuine infrastructure actors remain filtered
    assert is_internal_infra_actor("guest.agent", "/usr/local/bin/agent.py") is True
    assert is_internal_infra_actor("/usr/lib/xorg/Xorg", "/usr/lib/xorg/Xorg :0 vt7") is True
    assert is_internal_infra_actor("/usr/bin/openbox", "openbox --config-file /root/.config/openbox/rc.xml") is True
    assert is_internal_infra_actor(
        "/usr/bin/python3",
        "python3 -u /usr/local/bin/agent.py --virtio-port /dev/virtio-ports/malvim.agent",
    ) is True
    assert is_internal_infra_actor("/bin/sh", "/bin/sh /usr/local/bin/agent_launcher.sh") is True

    # Spoofed cmdlines / volatile binaries must NEVER match
    assert is_internal_infra_actor("/tmp/evil", "/tmp/evil --fake /usr/bin/xterm") is False
    assert is_internal_infra_actor("/tmp/evil", "/tmp/evil /usr/local/bin/agent.py") is False
    assert is_internal_infra_actor("/tmp/xterm", "/tmp/xterm -c evil") is False
    assert is_internal_infra_actor("/bin/sh", "/bin/sh -c '/tmp/stealer.sh /usr/bin/xterm'") is False
    assert is_internal_infra_actor("/bin/sh", "/bin/sh /tmp/evil.sh /usr/local/bin/agent.py") is False

    spoofed_ev = GuestEvent(
        session_id="sess_w38_spoof",
        category="file",
        action="write",
        timestamp_ns=1_000_000,
        actor=ActorInfo(pid=4400, ppid=1, exe="/tmp/evil", cmdline="/tmp/evil --fake /usr/bin/xterm"),
        target=EventTarget(type="file", path="/tmp/.c2_beacon"),
        tags=[],
        severity="info",
    )
    assert _is_internal_sandbox_infra_event(spoofed_ev) is False
    enriched = enrich_event_heuristics(spoofed_ev)
    assert enriched.severity == "suspicious"
    assert "T1059" in enriched.tags
    assert "T1564.001" in enriched.tags

    spoof_verdict = calculate_verdict([enriched], network_sinks=[], sample_name="evil")
    assert spoof_verdict.verdict in ("SUSPICIOUS", "MALICIOUS")
    assert spoof_verdict.score >= 25


def test_strace_stream_parser_multi_level_lineage_and_rename() -> None:
    """StraceStreamParser tracks clone/fork lineage, updates execve exe, and parses rename/renameat2."""
    agent_mod = _load_guest_agent_module()
    parser = agent_mod.StraceStreamParser(sample_pid=1999, sample_exe="/tmp/dropper.sh")

    # Parent 1999 clones child 3001 (split across unfinished/resumed lines)
    assert parser.feed("1999  clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|SIGCHLD <unfinished ...>") is None
    assert parser.feed("1999  <... clone resumed>) = 3001") is None

    ev_child_exec = parser.feed('3001  execve("/bin/sh", ["sh", "/tmp/stage2.sh"], 0x7ffd /* 6 vars */) = 0')
    assert ev_child_exec is not None
    assert ev_child_exec["actor"]["pid"] == 3001
    assert ev_child_exec["actor"]["ppid"] == 1999
    assert ev_child_exec["actor"]["exe"] == "/bin/sh"
    assert ev_child_exec["target"]["details"]["syscall"] == "execve"

    # Child 3001 forks grandchild 3002 -> grandchild executes /tmp/encryptor -> writes -> renames -> connects
    assert parser.feed("3001  clone3({flags=CLONE_VM}, 88) = 3002") is None
    ev_grandchild_exec = parser.feed('3002  execve("/tmp/encryptor", ["/tmp/encryptor", "--run"], 0x7ffe) = 0')
    assert ev_grandchild_exec is not None
    assert ev_grandchild_exec["actor"]["pid"] == 3002
    assert ev_grandchild_exec["actor"]["ppid"] == 3001
    assert ev_grandchild_exec["actor"]["exe"] == "/tmp/encryptor"

    ev_ren = parser.feed(
        '3002  renameat2(AT_FDCWD, "/root/Documents/financials.xlsx", AT_FDCWD, "/root/Documents/financials.xlsx.locked", 0) = 0'
    )
    assert ev_ren is not None
    assert ev_ren["category"] == "file"
    assert ev_ren["action"] == "rename"
    assert ev_ren["actor"]["pid"] == 3002
    assert ev_ren["actor"]["ppid"] == 3001
    assert ev_ren["actor"]["exe"] == "/tmp/encryptor"
    assert ev_ren["target"]["path"] == "/root/Documents/financials.xlsx.locked"
    assert ev_ren["target"]["details"]["syscall"] == "renameat2"
    assert ev_ren["target"]["details"]["old_path"] == "/root/Documents/financials.xlsx"
    assert ev_ren["severity"] == "malicious"
    assert {"file:rename", "ransomware", "T1486", "syscall:strace"}.issubset(set(ev_ren["tags"]))

    ev_plain_ren = parser.feed('3002  rename("/var/tmp/a.tmp", "/var/tmp/b.tmp") = 0')
    assert ev_plain_ren is not None
    assert ev_plain_ren["target"]["details"]["syscall"] == "rename"
    assert ev_plain_ren["severity"] == "suspicious"

    ev_conn = parser.feed(
        '3002  connect(3, {sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("198.51.100.77")}, 16) = -1 EINPROGRESS'
    )
    assert ev_conn is not None
    assert ev_conn["actor"]["pid"] == 3002
    assert ev_conn["actor"]["ppid"] == 3001
    assert ev_conn["actor"]["exe"] == "/tmp/encryptor"
    assert ev_conn["target"]["details"]["syscall"] == "connect"


def test_detonate_sample_uses_shared_strace_wrapper_and_fallback(tmp_path: Path) -> None:
    """detonate_sample() wraps with strace -f when present and falls back cleanly when absent."""
    agent_mod = _load_guest_agent_module()
    sock_a, sock_b = socket.socketpair()
    try:
        channel = agent_mod.VirtIOChannel()
        channel._sock = sock_a
        channel._file = sock_a.makefile("w", buffering=1, encoding="utf-8")

        sample = tmp_path / "stage_probe.sh"
        sample.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")

        agent = agent_mod.InGuestAgent(channel=channel, sample_path=sample, auto_detonate=False)

        with patch.object(agent_mod.shutil, "which", return_value="/usr/bin/strace"):
            cmd_strace, exec_part, trace_log, has_strace = agent._build_traced_command(sample)
        assert has_strace is True
        assert trace_log is not None
        assert "/usr/bin/strace -f -qq -s 256" in cmd_strace[2]
        assert "rename,renameat,renameat2" in cmd_strace[2]
        assert exec_part.endswith("stage_probe.sh'") or exec_part.endswith(str(sample))

        with patch.object(agent_mod.shutil, "which", return_value=None):
            cmd_plain, _, trace_none, has_none = agent._build_traced_command(sample)
        assert has_none is False
        assert trace_none is None
        assert "strace" not in cmd_plain[2]

        class _DummyProc:
            pid = 4242
            stdout = None

            def poll(self):
                return 0

        with patch.object(agent_mod.shutil, "which", return_value="/usr/bin/strace"), patch.object(
            subprocess, "Popen", return_value=_DummyProc()
        ) as popen_mock:
            agent.detonate_sample()
        assert popen_mock.called
        spawn_cmd = popen_mock.call_args[0][0]
        assert "/usr/bin/strace -f -qq -s 256" in spawn_cmd[2]
        assert 4242 in agent.tracked_pids
    finally:
        sock_a.close()
        sock_b.close()


def test_virtualized_trace_table_is_honest_and_filters_strace_syscalls() -> None:
    """VirtualizedTraceTable must have no fake 250-row fallback and filter syscall:strace events."""
    trace_src = (
        REPO_ROOT / "frontend" / "src" / "deck" / "right" / "VirtualizedTraceTable.tsx"
    ).read_text(encoding="utf-8")

    assert "198.51.100.42:4444" not in trace_src
    assert "malware.elf" not in trace_src
    assert "length: 250" not in trace_src
    assert "No telemetry events recorded yet" in trace_src
    assert "selectedCategory === 'syscall'" in trace_src
    assert "r.rawPayload?.source === 'strace'" in trace_src
    assert "r.rawPayload.tags.includes('syscall:strace')" in trace_src

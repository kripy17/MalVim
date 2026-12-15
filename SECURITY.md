# Security Policy

## Safety Architecture & Responsible Use

**MalVim (OpenWare)** executes untrusted binaries and URLs inside disposable QEMU/KVM micro-VMs. Maintain strict host hygiene whenever deploying or testing live malware:

- **Default Air-Gap (`restrict=on`)**: Outbound guest internet access is disabled by default. External connections are redirected locally inside the host sandbox to synthetic Ghost C2 responders (`HttpSink`, `HttpsMitmProxy`, `RawC2SinkServer`, `DnsSink`).
- **Admin-Gated Egress**: `network_mode="controlled_egress"` is fail-closed (`403 Forbidden`) unless explicitly enabled via `MALVIM_ALLOW_CONTROLLED_EGRESS=1` and invoked with an **Admin** RBAC credential (logged via `AuditLogger`).
- **Read-Only Golden Images (`0444`)**: Base images (`base_linux.qcow2`, `base_ubuntu.qcow2`, `base_win10.qcow2`) remain read-only; sessions run in ephemeral copy-on-write overlays.
- **Public-Only CA Distribution**: Only the public `MalVim Root CA` certificate (`guest/ca.crt`) is synced into guests for TLS MITM inspection; private CA keys never leave host storage.
- **Disposable Guest Provisioning Credentials**: Micro-VM build and cloud-init scripts (`guest/make_cidata_iso.py`, `guest/build_ubuntu.sh`, `guest/agent_launcher.sh`) configure a throwaway guest root password (`malvim`) exclusively for the ephemeral, copy-on-write VM loopback SSH bridge (`127.0.0.1:{ssh_port}-:22`). These are not host credentials, API tokens, or production secrets; synthetic AWS/SSH/KeePass decoys inside `guest/` and `samples/` exist solely as Honey-Vault traps.
- **RBAC & CSPRNG Runtime Secrets**: Protected endpoints require `X-API-Key`, `Bearer` JWT, or `HttpOnly` cookie auth (`MALVIM_AUTH_ENABLED=true`). When static secrets are omitted in environment configuration, MalVim generates per-host CSPRNG credentials (`0600`) in `~/.malvim/secrets.env`.

> **Disclaimer**: Always operate live malware analysis inside isolated lab hosts or dedicated VMs. Do not point this software at external production targets you do not own or hold authorization to analyze.

---

## Supported Versions

| Branch / Release | Security Updates |
| :--- | :---: |
| `main` (latest) | ✅ Active |

---

## Reporting a Vulnerability

If you discover a security issue (for example: VM escape vector, sandbox credential/CA private key leak, authentication/RBAC bypass, path traversal in bundle/ZIP export, or SSRF in SIEM/URL detonators):

1. **Do NOT open a public GitHub issue** with exploit details.
2. Use **GitHub Private Vulnerability Reporting** (`Security` tab → *Report a vulnerability*) or email **`krish.codekp@gmail.com`** with `[MalVim Security]` in the subject.
3. Include affected files/endpoints, reproduction steps or PoC, and potential impact.

You can expect an initial acknowledgment within **48 hours** and coordinated fix verification prior to public disclosure.

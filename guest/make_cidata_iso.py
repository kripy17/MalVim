#!/usr/bin/env python3
"""MalVim Cloud-Init CIDATA ISO Builder.

Builds an ISO9660 volume labeled 'cidata' containing user-data and meta-data
for automated hands-free Ubuntu 24.04 detonation with root auto-login on tty1
and systemd malvim-agent.service auto-launch.
"""

from __future__ import annotations

import io
import os
from pathlib import Path
import subprocess
import sys

DEFAULT_USER_DATA = """#cloud-config
preserve_hostname: false
manage_etc_hosts: true
ssh_pwauth: true
bootcmd:
  - mkdir -p /etc/systemd/system/getty@tty1.service.d
  - printf "[Service]\\nExecStart=\\nExecStart=-/sbin/agetty --autologin root --noclear %%I 38400 linux\\n" > /etc/systemd/system/getty@tty1.service.d/autologin.conf
  - systemctl daemon-reload
users:
  - name: root
    lock_passwd: false
    plain_text_passwd: malvim
    shell: /bin/bash
chpasswd:
  list: |
    root:malvim
  expire: false
write_files:
  - path: /etc/ssh/sshd_config.d/99-openware.conf
    permissions: '0644'
    content: |
      PermitRootLogin yes
      PasswordAuthentication yes
      KbdInteractiveAuthentication yes
  - path: /root/.hushlogin
    permissions: '0644'
    content: ''
  - path: /root/.aws/credentials
    permissions: '0600'
    content: |
      [default]
      aws_access_key_id = AKIAIOSFODNN7CANARY
      aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY
  - path: /root/.ssh/id_rsa
    permissions: '0600'
    content: |
      -----BEGIN RSA PRIVATE KEY-----
      MIIEowIBAAKCAQEA0CanaryKeyOpenWareDummyKeyForMalwareAnalysisTriage
      AKIAIOSFODNN7CANARYfakekeyformalwareanalysistestingopenwaresandbox
      wJalrXUtnFEMIK7MDENGbPxRfiCYCANARYKEYfakekeyforhoneytokendetection
      -----END RSA PRIVATE KEY-----
      # malvim-canary-key@openware.internal
  - path: /root/.local/share/wallets/wallet.dat
    permissions: '0600'
    content: |
      {"wallet_type": "standard", "seed_version": 17, "addresses": ["bc1qcanarytokenopenwaretestaddress999"]}
  - path: /root/.config/credentials.txt
    permissions: '0600'
    content: |
      URL: https://vpn.corp.internal | User: sec_admin@corp.internal | Pass: Hunter2!CanaryToken
  - path: /root/Desktop/payroll_2026.docx
    permissions: '0644'
    content: |
      CONFIDENTIAL 2026 CORPORATE PAYROLL RECORD - OPENWARE CANARY
  - path: /root/Documents/financials.xlsx
    permissions: '0644'
    content: |
      CONFIDENTIAL AUDITED FINANCIAL STATEMENT 2026 - OPENWARE CANARY
  - path: /root/Documents/sprint_notes_q4.md
    permissions: '0644'
    content: |
      # Q4 Platform Engineering Sprint Notes
      - Upgrade ingress NGINX upstream keepalive pool to 64 connections
      - Audit CI cache hit ratio on build runners
      - Rotate staging TLS certificates before Friday release window
  - path: /root/Downloads/docker-compose.yml
    permissions: '0644'
    content: |
      services:
        web:
          image: nginx:1.25-alpine
          ports:
            - "8080:80"
          restart: unless-stopped
  - path: /root/Desktop/todo_weekly.txt
    permissions: '0644'
    content: |
      1. Review PR #418 (cache invalidation)
      2. Verify backup restore checksums on staging
      3. Update onboarding docs for new dev setup
  - path: /root/.bash_history
    permissions: '0600'
    content: |
      cd ~/Documents
      ls -la
      git status
      docker compose ps
      df -h
      ip addr show
      cat /etc/os-release
      python3 --version
  - path: /root/.config/chromium/Default/Bookmarks
    permissions: '0644'
    content: |
      {"checksum":"a8c1f40e7b11234567890abcdef12345","roots":{"bookmark_bar":{"children":[{"name":"GitHub","type":"url","url":"https://github.com/"},{"name":"MDN Web Docs","type":"url","url":"https://developer.mozilla.org/"}],"name":"Bookmarks bar","type":"folder"}},"version":1}
  - path: /root/.config/chromium/Default/Preferences
    permissions: '0644'
    content: |
      {"browser":{"check_default_browser":false,"has_seen_welcome_page":true},"bookmark_bar":{"show_on_all_tabs":true}}
  - path: /etc/X11/Xwrapper.config
    permissions: '0644'
    content: |
      allowed_users=anybody
      needs_root_rights=yes
  - path: /root/.Xresources
    permissions: '0644'
    content: |
      XTerm*background: #07101c
      XTerm*foreground: #e2e8f0
      XTerm*cursorColor: #22d3ee
      XTerm*faceName: DejaVu Sans Mono
      XTerm*faceSize: 13
      XTerm*internalBorder: 10
      XTerm*scrollBar: false
  - path: /root/.config/openbox/rc.xml
    permissions: '0644'
    content: |
      <?xml version="1.0" encoding="UTF-8"?>
      <openbox_config xmlns="http://openbox.org/3.4/rc">
        <theme>
          <name>Onyx</name>
          <titleLayout>NLIMC</titleLayout>
        </theme>
        <desktops>
          <number>1</number>
          <firstdesk>1</firstdesk>
        </desktops>
        <focus>
          <focusNew>yes</focusNew>
          <followMouse>no</followMouse>
        </focus>
        <applications>
          <application class="*">
            <decor>yes</decor>
          </application>
          <application class="Surf">
            <maximized>yes</maximized>
          </application>
          <application name="surf">
            <maximized>yes</maximized>
          </application>
        </applications>
      </openbox_config>
  - path: /root/.xinitrc
    permissions: '0755'
    content: |
      #!/bin/sh
      export HOME=/root
      export DISPLAY=:0
      [ -f /root/.Xresources ] && xrdb -merge /root/.Xresources 2>/dev/null || true
      if command -v xrandr >/dev/null 2>&1; then
          xrandr -s 1280x800 2>/dev/null || xrandr -s 1024x768 2>/dev/null || true
      fi
      xsetroot -solid "#0b1322" -cursor_name left_ptr 2>/dev/null || true
      openbox &
      OB_PID=$!
      sleep 0.5
      xterm -title "OpenWare Ubuntu Sandbox Console" -geometry 116x32+24+24 -e /bin/sh -l &
      wait $OB_PID
  - path: /etc/systemd/system/getty@tty1.service.d/autologin.conf
    content: |
      [Service]
      ExecStart=
      ExecStart=-/sbin/agetty --autologin root --noclear %I 38400 linux
  - path: /etc/systemd/system/malvim-agent.service
    content: |
      [Unit]
      Description=MalVim Telemetry Agent
      After=network.target
      [Service]
      Type=simple
      KillMode=process
      ExecStart=/bin/bash /usr/local/bin/agent_launcher.sh
      Restart=always
      RestartSec=1
      StartLimitIntervalSec=0
      StandardOutput=journal+console
      StandardError=journal+console
      [Install]
      WantedBy=multi-user.target
  - path: /usr/local/bin/agent_launcher.sh
    permissions: '0755'
    content: |
      #!/bin/bash
      # modprobe 9pnet_virtio 9p virtio_console modules safely under kmod/busybox
      for _m in 9pnet_virtio 9p virtio_console; do
          modprobe "$_m" 2>/dev/null || true
      done
      mkdir -p /mnt/guest 2>/dev/null || true
      for i in $(seq 1 15); do
          if mountpoint -q /mnt/guest 2>/dev/null; then
              break
          fi
          mount -t 9p -o trans=virtio,version=9p2000.L guest_share /mnt/guest 2>/dev/null || true
          if mountpoint -q /mnt/guest 2>/dev/null; then
              break
          fi
          sleep 0.5
      done
      if mountpoint -q /mnt/guest 2>/dev/null; then
          [ -s /mnt/guest/agent.py ] && cp -f /mnt/guest/agent.py /usr/local/bin/agent.py && chmod 0755 /usr/local/bin/agent.py || true
          [ -f /mnt/guest/ca.crt ] && cp -f /mnt/guest/ca.crt /usr/local/share/ca-certificates/malvim-ca.crt && cp -f /mnt/guest/ca.crt /etc/ssl/certs/malvim-ca.pem && update-ca-certificates 2>/dev/null || true
          if [ -s /mnt/guest/agent_launcher.sh ] && ! cmp -s /mnt/guest/agent_launcher.sh /usr/local/bin/agent_launcher.sh 2>/dev/null; then
              cp -f /mnt/guest/agent_launcher.sh /usr/local/bin/agent_launcher.sh.next 2>/dev/null && \
                  chmod 0755 /usr/local/bin/agent_launcher.sh.next 2>/dev/null && \
                  mv -f /usr/local/bin/agent_launcher.sh.next /usr/local/bin/agent_launcher.sh 2>/dev/null || true
          fi
          sync 2>/dev/null || true
          umount /mnt/guest 2>/dev/null || umount -l /mnt/guest 2>/dev/null || true
          rmdir /mnt/guest 2>/dev/null || true
      fi
      if [ -f /usr/local/bin/agent_launcher.sh ] && grep -q "_seed_user_home" /usr/local/bin/agent_launcher.sh 2>/dev/null; then
          exec /bin/sh /usr/local/bin/agent_launcher.sh
      fi
      PORT=""
      for i in $(seq 1 30); do
          for p in /dev/virtio-ports/malvim.agent /dev/virtio-ports/malvim_agent /dev/vport0p1 /dev/vport1p1 /dev/vport2p1; do
              if [ -e "$p" ]; then
                  PORT="$p"
                  break 2
              fi
          done
          sleep 1
      done
      if [ -n "$PORT" ] && [ -f /usr/local/bin/agent.py ]; then
          exec python3 /usr/local/bin/agent.py --virtio-port "$PORT"
      fi
      exit 1
runcmd:
  - for _m in 9pnet_virtio 9p virtio_console; do modprobe "$_m" || true; done
  - mkdir -p /mnt/guest /run/sshd
  - mount -t 9p -o trans=virtio,version=9p2000.L guest_share /mnt/guest || true
  - "[ -s /mnt/guest/agent.py ] && cp -f /mnt/guest/agent.py /usr/local/bin/agent.py && chmod 0755 /usr/local/bin/agent.py || true"
  - "[ -s /mnt/guest/agent_launcher.sh ] && cp -f /mnt/guest/agent_launcher.sh /usr/local/bin/agent_launcher.sh && chmod 0755 /usr/local/bin/agent_launcher.sh || true"
  - "[ -f /mnt/guest/ca.crt ] && cp -f /mnt/guest/ca.crt /usr/local/share/ca-certificates/malvim-ca.crt && cp -f /mnt/guest/ca.crt /etc/ssl/certs/malvim-ca.pem && update-ca-certificates || true"
  - umount /mnt/guest 2>/dev/null || umount -l /mnt/guest 2>/dev/null || true
  - rmdir /mnt/guest 2>/dev/null || true
  - systemctl daemon-reload
  - systemctl restart getty@tty1.service || true
  - systemctl enable --now ssh.socket || systemctl enable --now ssh || true
  - systemctl restart ssh || systemctl restart sshd || true
  - systemctl enable --now malvim-agent.service
  - systemctl is-active --quiet malvim-agent.service || systemctl start malvim-agent.service || true
"""

DEFAULT_META_DATA = """instance-id: eng-workstation-2404
local-hostname: eng-workstation
"""


def _default_dynamic_meta_data() -> bytes:
    """Generate per-build randomized cidata meta-data without static workstation hostnames."""
    import secrets

    suffix = secrets.token_hex(3)
    host = f"eng-{suffix}"
    return f"instance-id: {host}-2404\nlocal-hostname: {host}\n".encode("utf-8")


def build_cidata_iso(
    output_iso: Path | str,
    user_data: str | bytes | None = None,
    meta_data: str | bytes | None = None,
) -> Path:
    """Build a cidata ISO9660 image with user-data and meta-data."""
    output_path = Path(output_iso).resolve()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    ud_bytes = (
        user_data.encode("utf-8")
        if isinstance(user_data, str)
        else (user_data if user_data is not None else DEFAULT_USER_DATA.encode("utf-8"))
    )
    md_bytes = (
        meta_data.encode("utf-8")
        if isinstance(meta_data, str)
        else (meta_data if meta_data is not None else _default_dynamic_meta_data())
    )

    # 1. Try pycdlib if available (pure Python, compliant Joliet + Rock Ridge)
    try:
        import pycdlib  # type: ignore

        iso = pycdlib.PyCdlib()
        iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
        iso.add_fp(
            io.BytesIO(md_bytes),
            len(md_bytes),
            "/META_DATA.;1",
            rr_name="meta-data",
            joliet_path="/meta-data",
        )
        iso.add_fp(
            io.BytesIO(ud_bytes),
            len(ud_bytes),
            "/USER_DATA.;1",
            rr_name="user-data",
            joliet_path="/user-data",
        )
        iso.write(str(output_path))
        iso.close()
        return output_path
    except ImportError:
        pass
    except Exception as exc:
        print(f"pycdlib failed: {exc}, falling back to CLI tools...", file=sys.stderr)

    # 2. Fallback to host CLI tools if pycdlib is not present
    import tempfile

    with tempfile.TemporaryDirectory(prefix="malvim_cidata_") as tmpdir:
        tmp_p = Path(tmpdir)
        (tmp_p / "user-data").write_bytes(ud_bytes)
        (tmp_p / "meta-data").write_bytes(md_bytes)

        for cmd in ("genisoimage", "mkisofs", "xorrisofs"):
            try:
                res = subprocess.run(
                    [
                        cmd,
                        "-output",
                        str(output_path),
                        "-volid",
                        "cidata",
                        "-joliet",
                        "-rock",
                        str(tmp_p / "user-data"),
                        str(tmp_p / "meta-data"),
                    ],
                    capture_output=True,
                    check=False,
                )
                if res.returncode == 0 and output_path.exists():
                    return output_path
            except FileNotFoundError:
                continue

    raise RuntimeError(
        "Failed to generate cidata ISO: pycdlib and iso utilities (genisoimage, mkisofs) are missing."
    )


def main():
    if len(sys.argv) < 2:
        output = Path("guest/images/cidata_ubuntu.iso")
    else:
        output = Path(sys.argv[1])

    user_data = None
    meta_data = None
    if len(sys.argv) >= 3 and Path(sys.argv[2]).exists():
        user_data = Path(sys.argv[2]).read_bytes()
    if len(sys.argv) >= 4 and Path(sys.argv[3]).exists():
        meta_data = Path(sys.argv[3]).read_bytes()

    path = build_cidata_iso(output, user_data=user_data, meta_data=meta_data)
    print(f"[✓] Successfully built cidata ISO at {path}")


if __name__ == "__main__":
    main()

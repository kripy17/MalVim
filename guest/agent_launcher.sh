#!/bin/sh
# ==============================================================================
# MalVim In-Guest Agent Launcher & VirtIO Forwarder
# ==============================================================================
# Mounts host 9p share, loads MalVim Root CA into guest trust store, locates
# the VirtIO serial communication channel, and launches agent.py.
# ==============================================================================

echo "[malvim_agent] Launcher started (PID $$)..."
export HOME=/root

# Dynamic per-boot workstation identity cloaking (unique random hostname & machine-id per VM boot)
if [ ! -f /run/malvim-identity.initialized ]; then
    RAND_HEX=$(od -An -N3 -tx1 /dev/urandom 2>/dev/null | tr -d ' \t\n' | head -c 6)
    if [ "${#RAND_HEX}" -ne 6 ]; then
        RAND_HEX=$(printf '%06x' "$$")
    fi
    HOST_PREFIX="ws"
    if grep -qi "ubuntu" /etc/os-release 2>/dev/null; then
        HOST_PREFIX="eng"
    fi
    TARGET_HOST="${HOST_PREFIX}-${RAND_HEX}"
    printf "%s\n" "$TARGET_HOST" > /etc/hostname 2>/dev/null || true
    hostname "$TARGET_HOST" 2>/dev/null || true
    command -v hostnamectl >/dev/null 2>&1 && hostnamectl set-hostname "$TARGET_HOST" 2>/dev/null || true
    if [ -f /etc/hosts ]; then
        sed -i '/^127\.0\.1\.1[[:space:]]/d' /etc/hosts 2>/dev/null || true
        printf "127.0.1.1\t%s\n" "$TARGET_HOST" >> /etc/hosts 2>/dev/null || true
    else
        printf "127.0.0.1\tlocalhost\n127.0.1.1\t%s\n" "$TARGET_HOST" > /etc/hosts 2>/dev/null || true
    fi

    RAND_MID=$(od -An -N16 -tx1 /dev/urandom 2>/dev/null | tr -d ' \t\n' | head -c 32)
    if [ "${#RAND_MID}" -eq 32 ]; then
        printf "%s\n" "$RAND_MID" > /etc/machine-id 2>/dev/null || true
    fi
    mkdir -p /var/lib/dbus 2>/dev/null || true
    if [ -s /etc/machine-id ]; then
        cp -f /etc/machine-id /var/lib/dbus/machine-id 2>/dev/null || true
    fi
    touch /run/malvim-identity.initialized 2>/dev/null || true
fi

_seed_user_home() {
    _H="$1"
    [ -n "$_H" ] || return 0
    mkdir -p "$_H/Documents" "$_H/Downloads" "$_H/Desktop" "$_H/.config/chromium/Default" 2>/dev/null || true
    if [ ! -s "$_H/Documents/sprint_notes_q4.md" ]; then
        cat << 'ARTEOF' > "$_H/Documents/sprint_notes_q4.md" 2>/dev/null || true
# Q4 Platform Engineering Sprint Notes
- Upgrade ingress NGINX upstream keepalive pool to 64 connections
- Audit CI cache hit ratio on build runners
- Rotate staging TLS certificates before Friday release window
ARTEOF
    fi
    if [ ! -s "$_H/Documents/architecture_overview.txt" ]; then
        cat << 'ARTEOF' > "$_H/Documents/architecture_overview.txt" 2>/dev/null || true
Service topology: api-gateway -> auth-proxy -> postgres-primary (read-replica-2).
Monitoring: Prometheus scrape interval 15s, Alertmanager Slack routing enabled.
ARTEOF
    fi
    if [ ! -s "$_H/Downloads/docker-compose.yml" ]; then
        cat << 'ARTEOF' > "$_H/Downloads/docker-compose.yml" 2>/dev/null || true
services:
  web:
    image: nginx:1.25-alpine
    ports:
      - "8080:80"
    restart: unless-stopped
ARTEOF
    fi
    if [ ! -s "$_H/Downloads/release-v2.4.1-notes.txt" ]; then
        cat << 'ARTEOF' > "$_H/Downloads/release-v2.4.1-notes.txt" 2>/dev/null || true
Release v2.4.1
- Fixed connection pool leak under high TLS concurrency
- Bumped worker_rlimit_nofile to 65536
ARTEOF
    fi
    if [ ! -s "$_H/Desktop/todo_weekly.txt" ]; then
        cat << 'ARTEOF' > "$_H/Desktop/todo_weekly.txt" 2>/dev/null || true
1. Review PR #418 (cache invalidation)
2. Verify backup restore checksums on staging
3. Update onboarding docs for new dev setup
ARTEOF
    fi
    if [ ! -s "$_H/.bash_history" ] || grep -qiE "malvim|openware|agent\.py|guest_share|9pnet" "$_H/.bash_history" 2>/dev/null; then
        cat << 'HISTEOF' > "$_H/.bash_history" 2>/dev/null || true
cd ~/Documents
ls -la
git status
docker compose ps
df -h
ip addr show
cat /etc/os-release
python3 --version
curl -sI https://github.com
HISTEOF
    fi
    if [ ! -s "$_H/.config/chromium/Default/Bookmarks" ]; then
        cat << 'BMEOF' > "$_H/.config/chromium/Default/Bookmarks" 2>/dev/null || true
{
   "checksum": "a8c1f40e7b11234567890abcdef12345",
   "roots": {
      "bookmark_bar": {
         "children": [
            { "name": "GitHub", "type": "url", "url": "https://github.com/" },
            { "name": "MDN Web Docs", "type": "url", "url": "https://developer.mozilla.org/" },
            { "name": "Engineering Wiki", "type": "url", "url": "https://wiki.internal.corp/" }
         ],
         "name": "Bookmarks bar",
         "type": "folder"
      }
   },
   "version": 1
}
BMEOF
    fi
    if [ ! -s "$_H/.config/chromium/Default/Preferences" ]; then
        printf '{"browser":{"check_default_browser":false,"has_seen_welcome_page":true},"bookmark_bar":{"show_on_all_tabs":true}}\n' > "$_H/.config/chromium/Default/Preferences" 2>/dev/null || true
    fi
    # Seed Honey-Vault & Ransomware Canary decoys if absent (keeps Ubuntu/Alpine parity without overwriting tampered files)
    mkdir -p "$_H/.aws" 2>/dev/null || true
    if [ ! -s "$_H/.aws/credentials" ]; then
        cat << 'ARTEOF' > "$_H/.aws/credentials" 2>/dev/null || true
[default]
aws_access_key_id = AKIAIOSFODNN7CANARY
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYCANARYKEY
region = us-east-1
ARTEOF
        chmod 0600 "$_H/.aws/credentials" 2>/dev/null || true
    fi
    if [ ! -s "$_H/Documents/financials.xlsx" ] && [ -z "$(find "$_H/Documents" -maxdepth 1 -name 'financials.xlsx.*' 2>/dev/null)" ]; then
        printf 'PK\x03\x04Canary Corporate Financials 2026 - Confidential\nQ1 Revenue: $4,250,000\nPayroll Batch ID: FIN-2026-Q1\n' > "$_H/Documents/financials.xlsx" 2>/dev/null || true
    fi
    if [ ! -s "$_H/Desktop/payroll_2026.docx" ] && [ -z "$(find "$_H/Desktop" -maxdepth 1 -name 'payroll_2026.docx.*' 2>/dev/null)" ]; then
        printf 'PK\x03\x04Confidential Executive Payroll 2026\nEmployee Count: 142\n' > "$_H/Desktop/payroll_2026.docx" 2>/dev/null || true
    fi
}
_seed_user_home "/root"
[ -d /home/ubuntu ] && _seed_user_home "/home/ubuntu"
if [ ! -s /tmp/chromium_profile/Default/Bookmarks ]; then
    mkdir -p /tmp/chromium_profile/Default 2>/dev/null || true
    cp -f /root/.config/chromium/Default/Bookmarks /tmp/chromium_profile/Default/Bookmarks 2>/dev/null || true
    cp -f /root/.config/chromium/Default/Preferences /tmp/chromium_profile/Default/Preferences 2>/dev/null || true
fi

# Probe necessary kernel modules (BusyBox modprobe loads one module per invocation)
for _m in 9pnet_virtio 9p virtio_console; do
    modprobe "$_m" 2>/dev/null || true
done

# Mount 9p shared folder temporarily to sync agent & Root CA, then unmount for anti-sandbox cloaking
mkdir -p /mnt/guest 2>/dev/null || true
for i in 1 2 3; do
    if grep -q " /mnt/guest " /proc/mounts 2>/dev/null; then
        break
    fi
    mount -t 9p -o trans=virtio,version=9p2000.L guest_share /mnt/guest 2>/dev/null || true
    if grep -q " /mnt/guest " /proc/mounts 2>/dev/null; then
        echo "[malvim_agent] Mounted 9p guest_share transiently at /mnt/guest"
        break
    fi
    sleep 0.2
done

# Stage latest agent & Root CA locally before unmounting 9p host share
if grep -q " /mnt/guest " /proc/mounts 2>/dev/null; then
    if [ -s /mnt/guest/agent.py ]; then
        cp -f /mnt/guest/agent.py /usr/local/bin/agent.py.tmp 2>/dev/null && \
            chmod 0755 /usr/local/bin/agent.py.tmp 2>/dev/null && \
            mv -f /usr/local/bin/agent.py.tmp /usr/local/bin/agent.py 2>/dev/null || true
    fi
    if [ -f /mnt/guest/ca.crt ]; then
        if [ -d /usr/local/share/ca-certificates ]; then
            cp -f /mnt/guest/ca.crt /usr/local/share/ca-certificates/malvim-ca.crt 2>/dev/null || true
            update-ca-certificates 2>/dev/null || true
        fi
        if [ -d /etc/ssl/certs ]; then
            cp -f /mnt/guest/ca.crt /etc/ssl/certs/malvim-ca.pem 2>/dev/null || true
        fi
    fi
    sync 2>/dev/null || true
    umount /mnt/guest 2>/dev/null || umount -l /mnt/guest 2>/dev/null || true
    rmdir /mnt/guest 2>/dev/null || true
fi

# Ensure Direct SSH Bridge (port 22 -> host loopback) is configured and running
if [ -x /usr/sbin/sshd ]; then
    mkdir -p /etc/ssh/sshd_config.d /var/empty /run /run/sshd 2>/dev/null || true
    printf "PermitRootLogin yes\nPasswordAuthentication yes\nKbdInteractiveAuthentication yes\n" > /etc/ssh/sshd_config.d/99-openware.conf 2>/dev/null || true
    if grep -qE '^root:[!*]' /etc/shadow 2>/dev/null; then
        echo "root:malvim" | chpasswd 2>/dev/null || true
    fi
    [ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null 2>&1 || true
    if ! pgrep -x sshd >/dev/null 2>&1; then
        /usr/sbin/sshd >/dev/null 2>&1 || true
    fi
fi

# Ensure guest IPv4 default route exists even under QEMU SLIRP restrict=on so OUTPUT DNAT routes external IPs cleanly
DEF_IF=$(ip -o link show 2>/dev/null | awk -F': ' '$2 != "lo" {print $2; exit}')
[ -z "$DEF_IF" ] && DEF_IF="eth0"
if ip addr show dev "$DEF_IF" 2>/dev/null | grep -q "inet "; then
    ip route replace default via 192.168.100.2 dev "$DEF_IF" 2>/dev/null || ip route replace default via 192.168.100.1 dev "$DEF_IF" 2>/dev/null || true
else
    ip addr add 192.168.100.15/24 dev "$DEF_IF" 2>/dev/null || true
    ip link set "$DEF_IF" up 2>/dev/null || true
    ip route replace default via 192.168.100.2 dev "$DEF_IF" 2>/dev/null || true
fi

# Transparent All-IP C2 Redirection to QEMU Host SLIRP Sinks (192.168.100.2), unless controlled_egress is active
GUEST_NET_MODE="airgapped"
if grep -qw "malvim.net_mode=controlled_egress" /proc/cmdline 2>/dev/null || \
   [ "$(cat /sys/firmware/qemu_fw_cfg/by_name/opt/malvim.net_mode/raw 2>/dev/null)" = "controlled_egress" ]; then
    GUEST_NET_MODE="controlled_egress"
fi
if [ "$GUEST_NET_MODE" = "controlled_egress" ]; then
    echo "[malvim_agent] Network mode: controlled_egress (skipping total external DNAT)"
else
    if [ ! -f /etc/resolv.conf ] || ! grep -qE '^[[:space:]]*nameserver[[:space:]]+[0-9]+\.' /etc/resolv.conf 2>/dev/null || grep -q "127.0.0.53" /etc/resolv.conf 2>/dev/null; then
        printf "nameserver 192.168.100.2\n" > /etc/resolv.conf 2>/dev/null || true
    fi
    for _m in ip_tables iptable_nat nf_nat xt_tcpudp xt_multiport xt_REDIRECT nft_compat nft_nat; do
        modprobe "$_m" 2>/dev/null || true
    done
    if command -v iptables >/dev/null 2>&1 && ! iptables -t nat -S OUTPUT 2>/dev/null | grep -q "192.168.100.2:4444"; then
        iptables -t nat -A OUTPUT -d 127.0.0.0/8 -j RETURN 2>/dev/null || true
        iptables -t nat -A OUTPUT -d 192.168.100.0/24 -j RETURN 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 80 -j DNAT --to-destination 192.168.100.2:80 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 8080 -j DNAT --to-destination 192.168.100.2:80 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 443 -j DNAT --to-destination 192.168.100.2:443 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 8443 -j DNAT --to-destination 192.168.100.2:443 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 25 -j DNAT --to-destination 192.168.100.2:25 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 587 -j DNAT --to-destination 192.168.100.2:25 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 21 -j DNAT --to-destination 192.168.100.2:21 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 6667 -j DNAT --to-destination 192.168.100.2:6667 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 445 -j DNAT --to-destination 192.168.100.2:445 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 23 -j DNAT --to-destination 192.168.100.2:23 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 2323 -j DNAT --to-destination 192.168.100.2:23 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 48101 -j DNAT --to-destination 192.168.100.2:48101 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp --dport 53 -j DNAT --to-destination 192.168.100.2:5353 2>/dev/null || true
        iptables -t nat -A OUTPUT -p tcp ! -d 192.168.100.0/24 -j DNAT --to-destination 192.168.100.2:4444 2>/dev/null || true
    fi
fi

# Allow virtual memory overcommit so Chromium V8 CodeRange mmaps cleanly inside 512 MB microVMs
sysctl -w vm.overcommit_memory=1 >/dev/null 2>&1 || true

# Seed X11 + Openbox desktop configuration if missing (supports both Alpine & Ubuntu)
mkdir -p /etc/X11 /root/.config/openbox 2>/dev/null || true
if [ ! -s /etc/X11/Xwrapper.config ] || ! grep -q "needs_root_rights=yes" /etc/X11/Xwrapper.config 2>/dev/null; then
    printf "allowed_users=anybody\nneeds_root_rights=yes\n" > /etc/X11/Xwrapper.config 2>/dev/null || true
fi
if [ ! -s /root/.Xresources ] || ! grep -q "faceSize: 13" /root/.Xresources 2>/dev/null; then
    cat << 'XRESEOF' > /root/.Xresources 2>/dev/null || true
XTerm*background: #07101c
XTerm*foreground: #e2e8f0
XTerm*cursorColor: #22d3ee
XTerm*faceName: DejaVu Sans Mono
XTerm*faceSize: 13
XTerm*internalBorder: 10
XTerm*scrollBar: false
XRESEOF
fi
if [ ! -s /root/.config/openbox/rc.xml ] || ! grep -q 'application class="Surf"' /root/.config/openbox/rc.xml 2>/dev/null; then
    cat << 'OBEOF' > /root/.config/openbox/rc.xml 2>/dev/null || true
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
OBEOF
fi
if [ ! -s /root/.config/openbox/menu.xml ]; then
    cat << 'OBMENU' > /root/.config/openbox/menu.xml 2>/dev/null || true
<?xml version="1.0" encoding="UTF-8"?>
<openbox_menu xmlns="http://openbox.org/3.4/menu">
  <menu id="root-menu" label="Workstation">
    <item label="Terminal Shell"><action name="Execute"><command>xterm -geometry 116x32 -e /bin/sh -l</command></action></item>
    <item label="Live Detonation Log"><action name="Execute"><command>xterm -title "Detonation Stream" -geometry 116x32 -e sh -c "touch /tmp/.malvim_exec.log; tail -n +1 -f /tmp/.malvim_exec.log"</command></action></item>
    <item label="Process Monitor (top)"><action name="Execute"><command>xterm -title "Processes" -geometry 116x32 -e top</command></action></item>
    <separator />
    <item label="Reconfigure Desktop"><action name="Reconfigure" /></item>
  </menu>
</openbox_menu>
OBMENU
fi
if [ ! -s /root/.xinitrc ] || ! grep -q "116x32" /root/.xinitrc 2>/dev/null; then
    cat << 'XINITEOF' > /root/.xinitrc 2>/dev/null || true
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
TERM_TITLE="OpenWare Alpine Sandbox Console"
if grep -qi "ubuntu" /etc/os-release 2>/dev/null; then
    TERM_TITLE="OpenWare Ubuntu Sandbox Console"
fi
xterm -title "$TERM_TITLE" -geometry 116x32+24+24 -e /bin/sh -l &
wait $OB_PID
XINITEOF
    chmod 0755 /root/.xinitrc 2>/dev/null || true
fi

# Start X11 + Openbox GUI Desktop on DISPLAY=:0 (VT1) cleanly in background if provisioned
if { [ -x /usr/bin/Xorg ] || [ -x /usr/lib/xorg/Xorg ]; } && [ ! -S /tmp/.X11-unix/X0 ]; then
    mkdir -p /dev/shm /run/dbus /tmp/.X11-unix 2>/dev/null || true
    chmod 1777 /tmp/.X11-unix 2>/dev/null || true
    mountpoint -q /dev/shm 2>/dev/null || mount -t tmpfs tmpfs /dev/shm 2>/dev/null || true
    for _m in bochs simpledrm evdev uhci_hcd ehci_pci xhci_pci usbhid hid_generic; do
        modprobe "$_m" 2>/dev/null || true
    done
    if command -v udevd >/dev/null 2>&1 && ! pgrep -x udevd >/dev/null 2>&1; then
        udevd --daemon 2>/dev/null || true
        udevadm trigger --type=subsystems --action=add 2>/dev/null || true
        udevadm trigger --type=devices --action=add 2>/dev/null || true
        udevadm settle --timeout=2 2>/dev/null || true
    fi
    if [ ! -f /run/malvim-x11.pid ] || ! kill -0 "$(cat /run/malvim-x11.pid 2>/dev/null)" 2>/dev/null; then
        X_VT="vt1"
        if grep -qi "ubuntu" /etc/os-release 2>/dev/null || command -v systemctl >/dev/null 2>&1; then
            # On systemd/Ubuntu, run Xorg on VT7 so cloud-init's getty@tty1 never collides with VT1
            X_VT="vt7"
            command -v chvt >/dev/null 2>&1 && chvt 7 >/dev/null 2>&1 || true
        fi
        dbus-uuidgen --ensure 2>/dev/null || true
        pgrep -x dbus-daemon >/dev/null 2>&1 || dbus-daemon --system --fork 2>/dev/null || true
        XORG_BIN="/usr/bin/Xorg"
        [ -x "$XORG_BIN" ] || XORG_BIN="/usr/lib/xorg/Xorg"
        nohup sh -c "HOME=/root DISPLAY=:0 exec xinit /root/.xinitrc -- $XORG_BIN :0 $X_VT -nolisten tcp -noreset" >/tmp/xorg_boot.log 2>&1 &
        echo $! > /run/malvim-x11.pid
    fi
fi

# Locate the VirtIO channel with retry loop
PORT=""
for i in $(seq 1 30); do
    for p in /dev/virtio-ports/malvim.agent /dev/virtio-ports/malvim_agent /dev/vport0p1 /dev/vport1p1 /dev/vport2p1; do
        if [ -e "$p" ]; then
            PORT="$p"
            break 2
        fi
    done
    echo "[malvim_agent] Waiting for virtio port ($i/30)..."
    sleep 1
done

if [ -z "$PORT" ]; then
    echo "[malvim_agent] Error: Virtio port not found after 30s timeout!" >&2
    exit 1
fi

echo "[malvim_agent] Virtio port found: $PORT"

# Ensure 9p share stays unmounted before launching local agent binary
if grep -q " /mnt/guest " /proc/mounts 2>/dev/null; then
    umount /mnt/guest 2>/dev/null || umount -l /mnt/guest 2>/dev/null || true
    rmdir /mnt/guest 2>/dev/null || true
fi

# Launch local agent with python3 (no host 9p path exposure in ps aux)
AGENT_SCRIPT=""
if [ -f /usr/local/bin/agent.py ]; then
    AGENT_SCRIPT="/usr/local/bin/agent.py"
fi

if [ -n "$AGENT_SCRIPT" ] && command -v python3 >/dev/null 2>&1; then
    echo "[malvim_agent] Executing: python3 $AGENT_SCRIPT --virtio-port $PORT"
    exec python3 "$AGENT_SCRIPT" --virtio-port "$PORT"
fi

# Fallback: simple shell pipe to virtio port
echo "[malvim_agent] Warning: Running shell fallback pipe"
echo '{"type":"agent:status","data":{"status":"active","runtime":"bash_fallback"}}' > "$PORT" 2>/dev/null || true
tail -f /dev/null

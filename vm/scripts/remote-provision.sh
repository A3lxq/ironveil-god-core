#!/usr/bin/env bash
# remote-provision.sh — runs INSIDE the guest (invoked by provision.sh
# over SSH as ctfbuilder, with sudo). Native build: compiles the same
# ironcored.c this box's own Docker build compiles, no Docker anywhere
# -- a direct translation of docker/entrypoint.sh. Idempotent.
#
# Flags are STATIC (same convention as every other VM on this
# platform): derived once from a fixed release secret at provisioning
# time, baked into this image -- not per-deployment-secret like the
# Docker build. Reuses the box's own real flags/generate_flags.py
# verbatim (scp'd in by provision.sh), so there's exactly one place
# the HMAC formula lives, not two.
set -euo pipefail

: "${RELEASE_SECRET:?RELEASE_SECRET must be passed in (never hardcode it here -- this script is public)}"
export CTF_SECRET="$RELEASE_SECRET"
SVC_PASSWORD="Stack-Smash-Sorry!3"  # fixed/narrative -- same value the overflow backdoor leaks (matches the Docker build exactly)

flag() { python3 /tmp/generate_flags.py "$1"; }

echo "[*] Initializing Ironveil Systems Core relay service..."

echo "== apt-get update (tolerates the occasional transient mirror hiccup already handled by provision.sh) =="
sudo apt-get update -qq

echo "== Compiling ironcored =="
# -fno-stack-protector / -no-pie: same deliberate, disclosed tradeoff
# as the Docker build -- see README "A deliberate, disclosed realism
# tradeoff". ASLR itself is left enabled; the exploit targets a fixed
# non-PIE function address, not a stack/heap address.
sudo gcc -O0 -fno-stack-protector -no-pie -o /opt/ironcored /tmp/ironcored.c -lssl -lcrypto
sudo strip /opt/ironcored

echo "== Binary-patching flag 2 into the compiled ironcored =="
sudo python3 - "$(flag 2)" <<'PYEOF'
import sys
real_flag = sys.argv[1].encode()
assert len(real_flag) == 15, f"flag must be exactly 15 bytes, got {len(real_flag)}"
placeholder = b"HLC{XXXXXXXXXX}"
with open("/opt/ironcored", "rb") as f:
    data = f.read()
assert placeholder in data, "placeholder not found in binary -- build changed?"
data = data.replace(placeholder, real_flag)
with open("/opt/ironcored", "wb") as f:
    f.write(data)
PYEOF
sudo chmod 755 /opt/ironcored

echo "== svc_ironveil account (also the SSH foothold) =="
sudo id -u svc_ironveil >/dev/null 2>&1 || sudo useradd -m -s /bin/bash svc_ironveil
echo "svc_ironveil:${SVC_PASSWORD}" | sudo chpasswd

echo "== svc_ironveil's home: SSH foothold flag (flag 8) =="
HOME_DIR="/home/svc_ironveil"
flag 8 | sudo tee "$HOME_DIR/user.txt" >/dev/null

sudo tee "$HOME_DIR/notes.txt" >/dev/null <<'EOF'
To-do before the audit closes:
- IT gave me passwordless sudo on 'find' years ago so I can clean up
  rotated Core relay logs without bugging ops for root. Never got
  around to asking for anything narrower. Flagging it again -- same
  ticket as last quarter.
EOF
sudo chown -R svc_ironveil:svc_ironveil "$HOME_DIR"
sudo chmod 600 "$HOME_DIR/user.txt"
sudo chmod 644 "$HOME_DIR/notes.txt"

echo "== A root-only log, reachable via the 'find' GTFOBins trick (flag 9) =="
sudo mkdir -p /var/log
sudo tee /var/log/ironveil_core_audit.log >/dev/null <<EOF
[ops] ironcored's CORE-AUTH signature scheme is raw SHA-256(secret||msg),
[ops] NOT HMAC -- forgeable via length extension with zero key exposure.
[ops] DEBUG-UNLOCK's forged signature re-enables a debug command
[ops] (DEBUG-DUMP) that should never have shipped in a production build.
[ops] DEBUG-DUMP's own bounds-check-free copy into a 64-byte stack
[ops] buffer let that forged access escalate straight to code execution.
[ops] svc_ironveil password unchanged since provisioning.

Flag 9: $(flag 9)
EOF
sudo chown root:root /var/log/ironveil_core_audit.log
sudo chmod 600 /var/log/ironveil_core_audit.log

echo "== sudoers: svc_ironveil may run 'find' as root, no password =="
echo "svc_ironveil ALL=(ALL) NOPASSWD: /usr/bin/find" | sudo tee /etc/sudoers.d/svc_ironveil >/dev/null
sudo chmod 440 /etc/sudoers.d/svc_ironveil

echo "== Final root flag (flag 10) =="
sudo mkdir -p /root
flag 10 | sudo tee /root/root.txt >/dev/null
sudo chmod 600 /root/root.txt

echo "== systemd unit for ironcored =="
sudo tee /etc/systemd/system/ironcored.service >/dev/null <<EOF
[Unit]
Description=Ironveil Core secure-comms command relay daemon
After=network.target

[Service]
Environment=CTF_SECRET=${RELEASE_SECRET}
ExecStart=/opt/ironcored
Restart=always
User=root

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable ironcored
sudo systemctl restart ironcored

echo "== Enabling SSH password auth for svc_ironveil only (everyone else stays key-only) =="
sudo tee /etc/ssh/sshd_config.d/90-svc-ironveil-password-auth.conf >/dev/null <<'EOF'
Match User svc_ironveil
    PasswordAuthentication yes
EOF
sudo chmod 644 /etc/ssh/sshd_config.d/90-svc-ironveil-password-auth.conf
sudo sshd -t

# Same sshd socket-activation gotcha confirmed elsewhere on this
# platform: kill any stray listener before restarting, or roughly half
# of new connections can be served by a stale process running an old
# sshd_config.
sudo pkill -9 -f 'sshd: /usr/sbin/sshd -D \[listener\]' 2>/dev/null || true
sleep 1
sudo systemctl restart ssh
sudo systemctl enable ssh

echo "Done."

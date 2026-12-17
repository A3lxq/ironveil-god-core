#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

SVC_PASSWORD="Stack-Smash-Sorry!3"  # fixed/narrative -- same value the overflow backdoor leaks

echo "[*] Initializing Ironveil Systems Core relay service..."

# --- Binary-patch flag 2 into the compiled ironcored, now that --------
# --- CTF_SECRET is actually known (it wasn't at image-build time) -----
python3 - "$(flag 2)" <<'PYEOF'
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
chmod 755 /opt/ironcored

# --- Linux account (also the SSH foothold -- credential leaked by the --
# --- overflow backdoor, not guessed) -----------------------------------
if ! id svc_ironveil &>/dev/null; then
    useradd -m -s /bin/bash svc_ironveil
fi
echo "svc_ironveil:${SVC_PASSWORD}" | chpasswd

mkdir -p /run/sshd

# --- svc_ironveil's home: SSH foothold flag --------------------------
HOME_DIR="/home/svc_ironveil"
echo "$(flag 8)" > "$HOME_DIR/user.txt"

cat << 'EOF' > "$HOME_DIR/notes.txt"
To-do before the audit closes:
- IT gave me passwordless sudo on 'find' years ago so I can clean up
  rotated Core relay logs without bugging ops for root. Never got
  around to asking for anything narrower. Flagging it again -- same
  ticket as last quarter.
EOF
chown -R svc_ironveil:svc_ironveil "$HOME_DIR"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

# --- A root-only log, reachable via the 'find' GTFOBins trick before --
# --- going for full root (flag 9) --------------------------------------
mkdir -p /var/log
cat << EOF > /var/log/ironveil_core_audit.log
[ops] ironcored's CORE-AUTH signature scheme is raw SHA-256(secret||msg),
[ops] NOT HMAC -- forgeable via length extension with zero key exposure.
[ops] DEBUG-UNLOCK's forged signature re-enables a debug command
[ops] (DEBUG-DUMP) that should never have shipped in a production build.
[ops] DEBUG-DUMP's own bounds-check-free copy into a 64-byte stack
[ops] buffer let that forged access escalate straight to code execution.
[ops] svc_ironveil password unchanged since provisioning.

Flag 9: $(flag 9)
EOF
chown root:root /var/log/ironveil_core_audit.log
chmod 600 /var/log/ironveil_core_audit.log

# --- sudoers: svc_ironveil may run 'find' as root, no password -------
cat << 'EOF' > /etc/sudoers.d/svc_ironveil
svc_ironveil ALL=(ALL) NOPASSWD: /usr/bin/find
EOF
chmod 440 /etc/sudoers.d/svc_ironveil

# --- Final root flag ---------------------------------------------------
mkdir -p /root
echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

ssh-keygen -A
service ssh start
exec /opt/ironcored

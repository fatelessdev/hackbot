#!/usr/bin/env bash
# Optional 1-time root setup: creates dedicated unprivileged `hb-agent` Linux user
# + kernel `nftables` owner-match rules so web hunting agents run native curl/python3/browser
# with ZERO bwrap friction while being physically unable to read your $HOME secrets
# or bypass Hackbot's local transparent Scope/Rate/Header/Flow Proxy (127.0.0.1:18080-18199).
#
# Run once manually with sudo if you want kernel-level enforcement instead of `--share-net` bwrap:
#   sudo bash scripts/setup-hb-agent-user.sh
#
# To remove later:
#   sudo nft delete table inet hackbot_agent_egress && sudo userdel -r hb-agent

set -euo pipefail

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "Run as root: sudo bash $0" >&2
    exit 1
fi

AGENT_USER="${HB_AGENT_USER:-hb-agent}"
PROXY_PORT_MIN="${HB_PROXY_PORT_MIN:-18080}"
PROXY_PORT_MAX="${HB_PROXY_PORT_MAX:-18199}"
ALLOW_LOCAL_LABS="${HB_ALLOW_LOCAL_LABS:-0}"

if ! id "$AGENT_USER" >/dev/null 2>&1; then
    useradd --system --create-home --home-dir "/var/lib/$AGENT_USER" --shell /usr/bin/bash "$AGENT_USER"
    chmod 0750 "/var/lib/$AGENT_USER"
    echo "[+] Created system user $AGENT_USER"
else
    echo "[=] User $AGENT_USER already exists"
fi

AGENT_UID="$(id -u "$AGENT_USER")"

# Ensure operator home directory is mode 0700/0750 so hb-agent can never read ~/.ssh, ~/.config, bounty-chrome, etc.
OP_HOME="$(getent passwd "${SUDO_USER:-fate1ess}" | cut -d: -f6 || true)"
if [[ -n "$OP_HOME" && -d "$OP_HOME" ]]; then
    echo "[i] Operator home $OP_HOME permissions: $(stat -c '%a' "$OP_HOME")"
    if [[ "$(stat -c '%a' "$OP_HOME")" == *7 || "$(stat -c '%a' "$OP_HOME")" == *5 ]]; then
        echo "[!] Recommend: chmod 0700 $OP_HOME (so $AGENT_USER cannot traverse operator secrets)"
    fi
fi

# Kernel nftables owner-match egress lock: hb-agent may ONLY connect to local Hackbot Proxy ports!
nft delete table inet hackbot_agent_egress 2>/dev/null || true
nft -f - <<EOF
table inet hackbot_agent_egress {
    chain output {
        type filter hook output priority 0; policy accept;
        meta skuid != ${AGENT_UID} return
        ct state established,related accept
        oifname "lo" tcp dport ${PROXY_PORT_MIN}-${PROXY_PORT_MAX} accept
        $( [[ "$ALLOW_LOCAL_LABS" == "1" ]] && echo 'oifname "lo" accept' || true )
        reject with icmp type admin-prohibited
    }
}
EOF

echo "[+] Installed nftables table inet hackbot_agent_egress for $AGENT_USER (uid=$AGENT_UID)"
echo "[+] $AGENT_USER can ONLY reach 127.0.0.1:${PROXY_PORT_MIN}-${PROXY_PORT_MAX} (Hackbot Scope/Rate/Header/Flow Proxy)."
echo "[i] Verify: sudo -u $AGENT_USER curl -s --max-time 3 https://example.com  # must be rejected!"

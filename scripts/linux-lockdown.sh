#!/usr/bin/env bash
# TetherGuard Linux Lockdown Script
# Applies DNS lockdown rules (nftables), disables DoH in browsers, and registers the systemd service.

set -e

DRY_RUN=0
REVERT=0

usage() {
    echo "Usage: $0 [--dry-run] [--revert]"
    exit 1
}

for arg in "$@"; do
    case $arg in
        --dry-run)
            DRY_RUN=1
            ;;
        --revert)
            REVERT=1
            ;;
        *)
            usage
            ;;
    esac
done

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root"
  exit 1
fi

apply_nftables() {
    echo "[*] Configuring nftables..."
    if [ $DRY_RUN -eq 1 ]; then
        echo " (Dry-run: skipping nftables apply)"
        return
    fi
    
    cat <<EOF > /etc/nftables.conf.tetherguard
table inet tetherguard {
    chain output {
        type filter hook output priority filter; policy accept;
        
        # Allow guard-agent (assuming UID 1000 for simplicity if running as a specific user, 
        # or root. If running as root, we can't easily match UID. 
        # Let's match cgroup or simply allow all loopback and block external 53)
        oifname "lo" accept
        
        # Block outbound 53 and 853 if not going to loopback
        udp dport 53 drop
        tcp dport 53 drop
        tcp dport 853 drop
    }
}
EOF
    nft -f /etc/nftables.conf.tetherguard || echo "Warning: failed to apply nftables rules. Make sure nftables is installed."
}

revert_nftables() {
    echo "[*] Reverting nftables..."
    if [ $DRY_RUN -eq 1 ]; then
        echo " (Dry-run: skipping nftables revert)"
        return
    fi
    nft delete table inet tetherguard 2>/dev/null || true
    rm -f /etc/nftables.conf.tetherguard
}

apply_browser_policies() {
    echo "[*] Applying browser policies (disabling DoH)..."
    if [ $DRY_RUN -eq 1 ]; then
        echo " (Dry-run: skipping browser policies)"
        return
    fi
    
    # Chrome / Chromium
    mkdir -p /etc/opt/chrome/policies/managed
    cat <<EOF > /etc/opt/chrome/policies/managed/tetherguard.json
{
    "DnsOverHttpsMode": "off"
}
EOF
    mkdir -p /etc/chromium/policies/managed
    cp /etc/opt/chrome/policies/managed/tetherguard.json /etc/chromium/policies/managed/tetherguard.json

    # Firefox
    mkdir -p /etc/firefox/policies
    cat <<EOF > /etc/firefox/policies/policies.json
{
    "policies": {
        "DNSOverHTTPS": {
            "Enabled": false,
            "Locked": true
        }
    }
}
EOF
}

revert_browser_policies() {
    echo "[*] Reverting browser policies..."
    if [ $DRY_RUN -eq 1 ]; then
        echo " (Dry-run: skipping browser policy revert)"
        return
    fi
    rm -f /etc/opt/chrome/policies/managed/tetherguard.json
    rm -f /etc/chromium/policies/managed/tetherguard.json
    rm -f /etc/firefox/policies/policies.json
}

apply_systemd_service() {
    echo "[*] Ensuring systemd agent service (tetherguard-agent.service)..."
    if [ $DRY_RUN -eq 1 ]; then
        echo " (Dry-run: would ensure /etc/systemd/system/tetherguard-agent.service is enabled)"
        return
    fi

    UNIT_PATH="/etc/systemd/system/tetherguard-agent.service"
    AGENT_BIN="/usr/local/bin/guard-agent"
    if [ ! -f "$UNIT_PATH" ]; then
        if [ -x "$AGENT_BIN" ]; then
            cat <<EOF > "$UNIT_PATH"
[Unit]
Description=TetherGuard Parental Control Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${AGENT_BIN} --service-daemon
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
        else
            echo "Note: ${AGENT_BIN} not found yet; run guard-agent once (or with --install) to auto-install persistence."
            return
        fi
    fi

    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
        systemctl enable --now tetherguard-agent.service || true
    fi
}

revert_systemd_service() {
    echo "[*] Removing systemd agent service..."
    if [ $DRY_RUN -eq 1 ]; then
        echo " (Dry-run: skipping systemd service revert)"
        return
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now tetherguard-agent.service 2>/dev/null || true
    fi
    rm -f /etc/systemd/system/tetherguard-agent.service
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || true
    fi
}

if [ $REVERT -eq 1 ]; then
    revert_nftables
    revert_browser_policies
    revert_systemd_service
    echo "[*] Revert complete."
else
    apply_nftables
    apply_browser_policies
    apply_systemd_service
    echo "[*] Lockdown complete."
fi

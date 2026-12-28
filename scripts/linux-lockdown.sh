#!/usr/bin/env bash
# TetherGuard Linux Lockdown Script
# Applies DNS lockdown rules (nftables), full Chrome/Chromium/Edge/Firefox browser policies,
# and registers the systemd service. Supports --dry-run, --revert, --verify, and --allowed-extensions.

set -euo pipefail

DRY_RUN=0
REVERT=0
VERIFY=0
BLOCK_ALL_DOWNLOADS=0
SKIP_SERVICE=0
ALLOWED_EXTENSIONS=""
UPSTREAM_DNS_IPS="94.140.14.15,94.140.15.16,1.1.1.3,1.0.0.3"

usage() {
    cat <<EOF
Usage: $0 [--dry-run] [--revert] [--verify] [--skip-service] [--block-all-downloads] [--allowed-extensions id1,id2] [--upstream-dns-ips ip1,ip2]
EOF
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --revert)
            REVERT=1
            shift
            ;;
        --verify)
            VERIFY=1
            shift
            ;;
        --skip-service)
            SKIP_SERVICE=1
            shift
            ;;
        --block-all-downloads)
            BLOCK_ALL_DOWNLOADS=1
            shift
            ;;
        --allowed-extensions)
            [ $# -ge 2 ] || usage
            ALLOWED_EXTENSIONS="$2"
            shift 2
            ;;
        --upstream-dns-ips)
            [ $# -ge 2 ] || usage
            UPSTREAM_DNS_IPS="$2"
            shift 2
            ;;
        *)
            usage
            ;;
    esac
done

if [ "$DRY_RUN" -eq 0 ] && [ "$VERIFY" -eq 0 ] && [ "$EUID" -ne 0 ]; then
    echo "Please run as root (or pass --dry-run / --verify)."
    exit 1
fi

is_valid_ext_id() {
    local val="$1"
    [[ "$val" =~ ^[A-Za-z0-9._@-]+$ ]] && [[ "$val" != -* ]] && [ "${#val}" -le 128 ]
}

is_valid_ip() {
    local val="$1"
    [[ "$val" =~ ^[0-9A-Fa-f:.]+$ ]] && [[ "$val" != -* ]] && [ "${#val}" -le 45 ]
}

is_upstream_ip() {
    local needle="${1,,}"
    IFS=',' read -r -a up_arr <<< "$UPSTREAM_DNS_IPS"
    for up in "${up_arr[@]}"; do
        up="${up#"${up%%[![:space:]]*}"}"
        up="${up%"${up##*[![:space:]]}"}"
        [ "${up,,}" = "$needle" ] && return 0
    done
    return 1
}

build_chromium_policy_json() {
    local is_edge="$1"
    local dl_restriction=1
    if [ "$BLOCK_ALL_DOWNLOADS" -eq 1 ]; then
        dl_restriction=3
    fi

    local private_key="IncognitoModeAvailability"
    if [ "$is_edge" = "1" ]; then
        private_key="InPrivateModeAvailability"
    fi

    local allowlist_json=""
    if [ -n "$ALLOWED_EXTENSIONS" ]; then
        local first=1
        allowlist_json='    "ExtensionInstallAllowlist": ['
        IFS=',' read -r -a ext_arr <<< "$ALLOWED_EXTENSIONS"
        for ext in "${ext_arr[@]}"; do
            ext="${ext#"${ext%%[![:space:]]*}"}"
            ext="${ext%"${ext##*[![:space:]]}"}"
            [ -z "$ext" ] && continue
            if ! is_valid_ext_id "$ext"; then
                echo "Warning: skipping invalid extension ID '${ext}'" >&2
                continue
            fi
            if [ $first -eq 0 ]; then
                allowlist_json="${allowlist_json}, "
            fi
            allowlist_json="${allowlist_json}\"${ext}\""
            first=0
        done
        allowlist_json="${allowlist_json}],"
    fi

    cat <<EOF
{
    "DnsOverHttpsMode": "off",
    "BuiltInDnsClientEnabled": false,
    "QuicAllowed": false,
    "${private_key}": 1,
    "BrowserGuestModeEnabled": false,
    "BrowserAddPersonEnabled": false,
    "ForceGoogleSafeSearch": true,
    "ForceYouTubeRestrict": 2,
    "DownloadRestrictions": ${dl_restriction},
    "DeveloperToolsAvailability": 2,
    "ProxyMode": "direct",
${allowlist_json}
    "ExtensionInstallBlocklist": ["*"]
}
EOF
}

build_firefox_policy_json() {
    local ext_entries='            "*": { "installation_mode": "blocked" }'
    if [ -n "$ALLOWED_EXTENSIONS" ]; then
        IFS=',' read -r -a ext_arr <<< "$ALLOWED_EXTENSIONS"
        for ext in "${ext_arr[@]}"; do
            ext="${ext#"${ext%%[![:space:]]*}"}"
            ext="${ext%"${ext##*[![:space:]]}"}"
            [ -z "$ext" ] && continue
            if ! is_valid_ext_id "$ext"; then
                echo "Warning: skipping invalid extension ID '${ext}'" >&2
                continue
            fi
            ext_entries="${ext_entries},
            \"${ext}\": { \"installation_mode\": \"allowed\" }"
        done
    fi

    cat <<EOF
{
    "policies": {
        "DNSOverHTTPS": {
            "Enabled": false,
            "Locked": true
        },
        "DisablePrivateBrowsing": true,
        "BlockAboutConfig": true,
        "ExtensionSettings": {
${ext_entries}
        }
    }
}
EOF
}

apply_nftables() {
    echo "[*] Configuring nftables (exempting loopback and configured upstream DNS IPs)..."
    if [ "$DRY_RUN" -eq 1 ]; then
        echo " (Dry-run: would write /etc/nftables.conf.tetherguard allowing lo and [${UPSTREAM_DNS_IPS}], blocking external 53/853)"
        return
    fi

    local upstream_rules=""
    IFS=',' read -r -a ip_arr <<< "$UPSTREAM_DNS_IPS"
    for ip in "${ip_arr[@]}"; do
        ip="${ip#"${ip%%[![:space:]]*}"}"
        ip="${ip%"${ip##*[![:space:]]}"}"
        [ -z "$ip" ] && continue
        if ! is_valid_ip "$ip"; then
            echo "Warning: skipping invalid upstream DNS IP '${ip}'" >&2
            continue
        fi
        if [[ "$ip" == *:* ]]; then
            upstream_rules="${upstream_rules}        ip6 daddr ${ip} udp dport { 53, 853 } accept
        ip6 daddr ${ip} tcp dport { 53, 443, 853 } accept
"
        else
            upstream_rules="${upstream_rules}        ip daddr ${ip} udp dport { 53, 853 } accept
        ip daddr ${ip} tcp dport { 53, 443, 853 } accept
"
        fi
    done

    local bypass_rules=""
    local known_doh_ips=(
        "8.8.8.8" "8.8.4.4" "1.1.1.1" "1.0.0.1"
        "9.9.9.9" "149.112.112.112" "208.67.222.222" "208.67.220.220"
        "2001:4860:4860::8888" "2001:4860:4860::8844"
        "2606:4700:4700::1111" "2606:4700:4700::1001"
        "2620:fe::fe" "2620:fe::9"
    )
    for bip in "${known_doh_ips[@]}"; do
        if is_upstream_ip "$bip"; then
            continue
        fi
        if [[ "$bip" == *:* ]]; then
            bypass_rules="${bypass_rules}        ip6 daddr ${bip} tcp dport { 53, 443, 853 } drop
        ip6 daddr ${bip} udp dport { 53, 443, 853 } drop
"
        else
            bypass_rules="${bypass_rules}        ip daddr ${bip} tcp dport { 53, 443, 853 } drop
        ip daddr ${bip} udp dport { 53, 443, 853 } drop
"
        fi
    done

    cat <<EOF > /etc/nftables.conf.tetherguard
table inet tetherguard {
    chain output {
        type filter hook output priority filter; policy accept;

        oifname "lo" accept
${upstream_rules}
        # Block known third-party public DoH/DoT bypass resolvers
${bypass_rules}
        # Block direct external DNS / DoT / DoQ (UDP/TCP 53 and 853)
        udp dport 53 drop
        tcp dport 53 drop
        tcp dport 853 drop
        udp dport 853 drop
    }
}
EOF
    chmod 600 /etc/nftables.conf.tetherguard
    if [ -f /etc/nftables.conf ] && ! grep -qF '/etc/nftables.conf.tetherguard' /etc/nftables.conf; then
        echo 'include "/etc/nftables.conf.tetherguard"' >> /etc/nftables.conf
    fi
    nft delete table inet tetherguard 2>/dev/null || true
    nft -f /etc/nftables.conf.tetherguard || echo "Warning: failed to apply nftables rules. Make sure nftables is installed."
}

revert_nftables() {
    echo "[*] Reverting nftables..."
    if [ "$DRY_RUN" -eq 1 ]; then
        echo " (Dry-run: skipping nftables revert)"
        return
    fi
    nft delete table inet tetherguard 2>/dev/null || true
    if [ -f /etc/nftables.conf ]; then
        sed -i '\|/etc/nftables.conf.tetherguard|d' /etc/nftables.conf || true
    fi
    rm -f /etc/nftables.conf.tetherguard
}

apply_browser_policies() {
    echo "[*] Applying managed browser policies (Chrome, Chromium, Edge, Firefox)..."
    if [ "$DRY_RUN" -eq 1 ]; then
        echo " (Dry-run: would write Chrome, Chromium, Edge, and Firefox managed policy files)"
        build_chromium_policy_json 0
        build_firefox_policy_json
        return
    fi

    mkdir -p /etc/opt/chrome/policies/managed /etc/chromium/policies/managed /etc/opt/edge/policies/managed /etc/firefox/policies
    build_chromium_policy_json 0 > /etc/opt/chrome/policies/managed/tetherguard.json
    cp /etc/opt/chrome/policies/managed/tetherguard.json /etc/chromium/policies/managed/tetherguard.json
    build_chromium_policy_json 1 > /etc/opt/edge/policies/managed/tetherguard.json
    build_firefox_policy_json > /etc/firefox/policies/policies.json
    chmod 644 \
        /etc/opt/chrome/policies/managed/tetherguard.json \
        /etc/chromium/policies/managed/tetherguard.json \
        /etc/opt/edge/policies/managed/tetherguard.json \
        /etc/firefox/policies/policies.json
}

revert_browser_policies() {
    echo "[*] Reverting browser policies..."
    if [ "$DRY_RUN" -eq 1 ]; then
        echo " (Dry-run: skipping browser policy revert)"
        return
    fi
    rm -f /etc/opt/chrome/policies/managed/tetherguard.json
    rm -f /etc/chromium/policies/managed/tetherguard.json
    rm -f /etc/opt/edge/policies/managed/tetherguard.json
    rm -f /etc/firefox/policies/policies.json
}

apply_systemd_service() {
    echo "[*] Ensuring systemd agent service (tetherguard-agent.service)..."
    if [ "$DRY_RUN" -eq 1 ]; then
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
    if [ "$DRY_RUN" -eq 1 ]; then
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

verify_lockdown() {
    local failures=0
    for f in \
        /etc/nftables.conf.tetherguard \
        /etc/opt/chrome/policies/managed/tetherguard.json \
        /etc/chromium/policies/managed/tetherguard.json \
        /etc/opt/edge/policies/managed/tetherguard.json \
        /etc/firefox/policies/policies.json
    do
        if [ -f "$f" ]; then
            echo "[PASS] $f"
        else
            echo "[FAIL] Missing $f"
            failures=$((failures + 1))
        fi
    done

    if command -v nft >/dev/null 2>&1 && nft list table inet tetherguard >/dev/null 2>&1; then
        echo "[PASS] nftables table inet tetherguard loaded"
    else
        echo "[FAIL] nftables table inet tetherguard not loaded"
        failures=$((failures + 1))
    fi

    if [ "$failures" -gt 0 ]; then
        echo "Verification failed with ${failures} issue(s)."
        exit 1
    fi
    echo "All Linux lockdown compliance checks passed."
}

if [ "$VERIFY" -eq 1 ]; then
    verify_lockdown
elif [ "$REVERT" -eq 1 ]; then
    revert_nftables
    revert_browser_policies
    if [ "$SKIP_SERVICE" -eq 0 ]; then
        revert_systemd_service
    fi
    echo "[*] Revert complete."
else
    apply_nftables
    apply_browser_policies
    if [ "$SKIP_SERVICE" -eq 0 ]; then
        apply_systemd_service
    fi
    echo "[*] Lockdown complete."
fi

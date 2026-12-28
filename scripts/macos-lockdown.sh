#!/usr/bin/env bash
# TetherGuard macOS Lockdown Script
# Handles PF DNS lockdown anchor, LaunchDaemon plist, and Apple .mobileconfig browser policy profile
# generation (Chrome, Edge, Firefox). Supports --dry-run, --revert, --verify, and --allowed-extensions.

set -euo pipefail

DRY_RUN=0
REVERT=0
VERIFY=0
BLOCK_ALL_DOWNLOADS=0
SKIP_SERVICE=0
ALLOWED_EXTENSIONS=""
UPSTREAM_DNS_IPS="94.140.14.15,94.140.15.16,1.1.1.3,1.0.0.3"
PROFILE_PATH="/Library/Application Support/TetherGuard/TetherGuard-BrowserLockdown.mobileconfig"
AGENT_USER="_tetherguard"

usage() {
    cat <<EOF
Usage: $0 [--dry-run] [--revert] [--verify] [--skip-service] [--block-all-downloads] [--allowed-extensions id1,id2] [--upstream-dns-ips ip1,ip2] [--profile-output path]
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
        --profile-output)
            [ $# -ge 2 ] || usage
            PROFILE_PATH="$2"
            shift 2
            ;;
        *)
            usage
            ;;
    esac
done

echo "TetherGuard macOS Lockdown Script"

if [ "$DRY_RUN" -eq 0 ] && [ "$VERIFY" -eq 0 ] && [ "$EUID" -ne 0 ]; then
    echo "Please run as root (sudo), or pass --dry-run / --verify."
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
    local needle
    needle="$(echo "$1" | tr '[:upper:]' '[:lower:]')"
    IFS=',' read -r -a up_arr <<< "$UPSTREAM_DNS_IPS"
    for up in "${up_arr[@]}"; do
        up="${up#"${up%%[![:space:]]*}"}"
        up="${up%"${up##*[![:space:]]}"}"
        local up_l
        up_l="$(echo "$up" | tr '[:upper:]' '[:lower:]')"
        [ "$up_l" = "$needle" ] && return 0
    done
    return 1
}

build_mobileconfig_xml() {
    local dl_restriction=1
    if [ "$BLOCK_ALL_DOWNLOADS" -eq 1 ]; then
        dl_restriction=3
    fi

    local ext_allow_xml=""
    local ff_ext_xml="                        <key>*</key>
                        <dict>
                            <key>installation_mode</key>
                            <string>blocked</string>
                        </dict>"

    if [ -n "$ALLOWED_EXTENSIONS" ]; then
        ext_allow_xml="                        <key>ExtensionInstallAllowlist</key>
                        <array>"
        IFS=',' read -r -a ext_arr <<< "$ALLOWED_EXTENSIONS"
        for ext in "${ext_arr[@]}"; do
            ext="${ext#"${ext%%[![:space:]]*}"}"
            ext="${ext%"${ext##*[![:space:]]}"}"
            [ -z "$ext" ] && continue
            if ! is_valid_ext_id "$ext"; then
                echo "Warning: skipping invalid extension ID '${ext}'" >&2
                continue
            fi
            ext_allow_xml="${ext_allow_xml}
                            <string>${ext}</string>"
            ff_ext_xml="${ff_ext_xml}
                        <key>${ext}</key>
                        <dict>
                            <key>installation_mode</key>
                            <string>allowed</string>
                        </dict>"
        done
        ext_allow_xml="${ext_allow_xml}
                        </array>"
    fi

    cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>PayloadContent</key>
    <array>
        <dict>
            <key>PayloadType</key>
            <string>com.apple.ManagedClient.preferences</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PayloadIdentifier</key>
            <string>com.tetherguard.browser.chrome</string>
            <key>PayloadUUID</key>
            <string>7F42B6E1-0A1D-4C2E-9F1A-000000000001</string>
            <key>PayloadDisplayName</key>
            <string>TetherGuard Chrome Lockdown</string>
            <key>PayloadContent</key>
            <dict>
                <key>com.google.Chrome</key>
                <dict>
                    <key>Forced</key>
                    <array>
                        <dict>
                            <key>mcx_preference_settings</key>
                            <dict>
                                <key>DnsOverHttpsMode</key>
                                <string>off</string>
                                <key>BuiltInDnsClientEnabled</key>
                                <false/>
                                <key>QuicAllowed</key>
                                <false/>
                                <key>IncognitoModeAvailability</key>
                                <integer>1</integer>
                                <key>BrowserGuestModeEnabled</key>
                                <false/>
                                <key>BrowserAddPersonEnabled</key>
                                <false/>
                                <key>ForceGoogleSafeSearch</key>
                                <true/>
                                <key>ForceYouTubeRestrict</key>
                                <integer>2</integer>
                                <key>DownloadRestrictions</key>
                                <integer>${dl_restriction}</integer>
                                <key>DeveloperToolsAvailability</key>
                                <integer>2</integer>
                                <key>ProxyMode</key>
                                <string>direct</string>
                                <key>ExtensionInstallBlocklist</key>
                                <array>
                                    <string>*</string>
                                </array>
${ext_allow_xml}
                            </dict>
                        </dict>
                    </array>
                </dict>
            </dict>
        </dict>
        <dict>
            <key>PayloadType</key>
            <string>com.apple.ManagedClient.preferences</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PayloadIdentifier</key>
            <string>com.tetherguard.browser.edge</string>
            <key>PayloadUUID</key>
            <string>7F42B6E1-0A1D-4C2E-9F1A-000000000002</string>
            <key>PayloadDisplayName</key>
            <string>TetherGuard Edge Lockdown</string>
            <key>PayloadContent</key>
            <dict>
                <key>com.microsoft.Edge</key>
                <dict>
                    <key>Forced</key>
                    <array>
                        <dict>
                            <key>mcx_preference_settings</key>
                            <dict>
                                <key>DnsOverHttpsMode</key>
                                <string>off</string>
                                <key>BuiltInDnsClientEnabled</key>
                                <false/>
                                <key>QuicAllowed</key>
                                <false/>
                                <key>InPrivateModeAvailability</key>
                                <integer>1</integer>
                                <key>BrowserGuestModeEnabled</key>
                                <false/>
                                <key>BrowserAddPersonEnabled</key>
                                <false/>
                                <key>ForceGoogleSafeSearch</key>
                                <true/>
                                <key>ForceYouTubeRestrict</key>
                                <integer>2</integer>
                                <key>DownloadRestrictions</key>
                                <integer>${dl_restriction}</integer>
                                <key>DeveloperToolsAvailability</key>
                                <integer>2</integer>
                                <key>ProxyMode</key>
                                <string>direct</string>
                                <key>ExtensionInstallBlocklist</key>
                                <array>
                                    <string>*</string>
                                </array>
${ext_allow_xml}
                            </dict>
                        </dict>
                    </array>
                </dict>
            </dict>
        </dict>
        <dict>
            <key>PayloadType</key>
            <string>com.apple.ManagedClient.preferences</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PayloadIdentifier</key>
            <string>com.tetherguard.browser.firefox</string>
            <key>PayloadUUID</key>
            <string>7F42B6E1-0A1D-4C2E-9F1A-000000000003</string>
            <key>PayloadDisplayName</key>
            <string>TetherGuard Firefox Lockdown</string>
            <key>PayloadContent</key>
            <dict>
                <key>org.mozilla.firefox</key>
                <dict>
                    <key>Forced</key>
                    <array>
                        <dict>
                            <key>mcx_preference_settings</key>
                            <dict>
                                <key>EnterprisePoliciesEnabled</key>
                                <true/>
                                <key>DNSOverHTTPS</key>
                                <dict>
                                    <key>Enabled</key>
                                    <false/>
                                    <key>Locked</key>
                                    <true/>
                                </dict>
                                <key>DisablePrivateBrowsing</key>
                                <true/>
                                <key>BlockAboutConfig</key>
                                <true/>
                                <key>ExtensionSettings</key>
                                <dict>
${ff_ext_xml}
                                </dict>
                            </dict>
                        </dict>
                    </array>
                </dict>
            </dict>
        </dict>
    </array>
    <key>PayloadDisplayName</key>
    <string>TetherGuard Browser Lockdown</string>
    <key>PayloadIdentifier</key>
    <string>com.tetherguard.browser.lockdown</string>
    <key>PayloadOrganization</key>
    <string>TetherGuard</string>
    <key>PayloadRemovalDisallowed</key>
    <false/>
    <key>PayloadScope</key>
    <string>User</string>
    <key>PayloadType</key>
    <string>Configuration</string>
    <key>PayloadUUID</key>
    <string>7F42B6E1-0A1D-4C2E-9F1A-000000000000</string>
    <key>PayloadVersion</key>
    <integer>1</integer>
</dict>
</plist>
EOF
}

if [ "$VERIFY" -eq 1 ]; then
    failures=0
    check_files=(/etc/pf.anchors/com.tetherguard "$PROFILE_PATH")
    if [ "$SKIP_SERVICE" -eq 0 ]; then
        check_files+=(/Library/LaunchDaemons/com.tetherguard.agent.plist)
    fi
    for f in "${check_files[@]}"; do
        if [ -f "$f" ]; then
            echo "[PASS] $f"
        else
            echo "[FAIL] Missing $f"
            failures=$((failures + 1))
        fi
    done
    if [ "$failures" -gt 0 ]; then
        echo "Verification failed with ${failures} issue(s)."
        exit 1
    fi
    echo "All macOS lockdown compliance checks passed."
    exit 0
fi

if [ "$REVERT" -eq 1 ]; then
    echo "Reverting macOS lockdown..."
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[DRY RUN] Would remove PF anchor /etc/pf.anchors/com.tetherguard and reload pfctl."
        if [ "$SKIP_SERVICE" -eq 0 ]; then
            echo "[DRY RUN] Would remove /Library/LaunchDaemons/com.tetherguard.agent.plist."
        fi
        echo "[DRY RUN] Would remove ${PROFILE_PATH}."
    else
        rm -f /etc/pf.anchors/com.tetherguard
        sed -i '' '/com.tetherguard/d' /etc/pf.conf || true
        pfctl -f /etc/pf.conf || true

        if [ "$SKIP_SERVICE" -eq 0 ]; then
            launchctl bootout system /Library/LaunchDaemons/com.tetherguard.agent.plist 2>/dev/null || true
            rm -f /Library/LaunchDaemons/com.tetherguard.agent.plist
        fi
        rm -f "$PROFILE_PATH"

        echo "Lockdown reverted. If you installed the .mobileconfig in System Settings > Profiles, remove it there."
    fi
    exit 0
fi

echo "Applying macOS lockdown..."

if [ "$DRY_RUN" -eq 1 ]; then
    echo "[DRY RUN] Would ensure service user ${AGENT_USER}."
    echo "[DRY RUN] Would write PF anchor /etc/pf.anchors/com.tetherguard (exempting lo0, [${UPSTREAM_DNS_IPS}], and user ${AGENT_USER})."
    echo "[DRY RUN] Would add anchor to /etc/pf.conf and reload pfctl."
    if [ "$SKIP_SERVICE" -eq 0 ]; then
        echo "[DRY RUN] Would create /Library/LaunchDaemons/com.tetherguard.agent.plist."
    fi
    echo "[DRY RUN] Would generate Apple Configuration Profile at ${PROFILE_PATH}."
    build_mobileconfig_xml >/dev/null
    exit 0
fi

# Create agent user if not exists
if ! id -u "$AGENT_USER" >/dev/null 2>&1; then
    MAXID=$(dscl . -list /Users UniqueID | awk '{print $2}' | sort -n | tail -1)
    NEXTID=$((MAXID + 1))
    dscl . -create "/Users/$AGENT_USER"
    dscl . -create "/Users/$AGENT_USER" UserShell /usr/bin/false
    dscl . -create "/Users/$AGENT_USER" UniqueID "$NEXTID"
    dscl . -create "/Users/$AGENT_USER" PrimaryGroupID 20
    dscl . -create "/Users/$AGENT_USER" RealName "TetherGuard Agent"
fi

# PF Firewall Rules (strictly exempting loopback, configured upstream DNS IPs, and guard-agent)
UPSTREAM_PF_RULES=""
IFS=',' read -r -a ip_arr <<< "$UPSTREAM_DNS_IPS"
for ip in "${ip_arr[@]}"; do
    ip="${ip#"${ip%%[![:space:]]*}"}"
    ip="${ip%"${ip##*[![:space:]]}"}"
    [ -z "$ip" ] && continue
    if ! is_valid_ip "$ip"; then
        echo "Warning: skipping invalid upstream DNS IP '${ip}'" >&2
        continue
    fi
    UPSTREAM_PF_RULES="${UPSTREAM_PF_RULES}pass out quick proto {tcp, udp} to ${ip} port {53, 443, 853}
"
done

BYPASS_PF_RULES=""
KNOWN_DOH_IPS=(
    "8.8.8.8" "8.8.4.4" "1.1.1.1" "1.0.0.1"
    "9.9.9.9" "149.112.112.112" "208.67.222.222" "208.67.220.220"
    "2001:4860:4860::8888" "2001:4860:4860::8844"
    "2606:4700:4700::1111" "2606:4700:4700::1001"
    "2620:fe::fe" "2620:fe::9"
)
for bip in "${KNOWN_DOH_IPS[@]}"; do
    if is_upstream_ip "$bip"; then
        continue
    fi
    BYPASS_PF_RULES="${BYPASS_PF_RULES}block drop out quick proto {tcp, udp} to ${bip} port {53, 443, 853}
"
done

cat <<EOF > /etc/pf.anchors/com.tetherguard
# Allow loopback (embedded guard-agent DNS proxy on 127.0.0.1:53)
pass quick on lo0 all
# Allow configured upstream family DNS & failsafe resolvers
${UPSTREAM_PF_RULES}# Allow guard-agent service user and root daemon DNS
pass out quick proto {tcp, udp} to any port {53, 853} user $AGENT_USER
pass out quick proto {tcp, udp} to any port {53, 853} user root
# Block known third-party public DoH/DoT bypass resolvers
${BYPASS_PF_RULES}# Block direct external DNS / DoT / DoQ bypasses for all other processes
block drop out proto {tcp, udp} to any port {53, 853}
EOF
chmod 600 /etc/pf.anchors/com.tetherguard

if ! grep -q "com.tetherguard" /etc/pf.conf; then
    echo 'anchor "com.tetherguard"' >> /etc/pf.conf
    echo 'load anchor "com.tetherguard" from "/etc/pf.anchors/com.tetherguard"' >> /etc/pf.conf
fi

pfctl -e || true
pfctl -f /etc/pf.conf

# LaunchDaemon
if [ "$SKIP_SERVICE" -eq 0 ]; then
    cat <<EOF > /Library/LaunchDaemons/com.tetherguard.agent.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.tetherguard.agent</string>
    <key>ProgramArguments</key>
    <array>
        <string>/Library/Application Support/TetherGuard/guard-agent</string>
        <string>--service-daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>UserName</key>
    <string>root</string>
</dict>
</plist>
EOF

    launchctl bootstrap system /Library/LaunchDaemons/com.tetherguard.agent.plist || true
fi

# Generate Apple Configuration Profile (.mobileconfig) for Chrome, Edge, and Firefox
mkdir -p "$(dirname "$PROFILE_PATH")"
build_mobileconfig_xml > "$PROFILE_PATH"
chmod 644 "$PROFILE_PATH"

echo "Lockdown applied successfully."
echo "Install '${PROFILE_PATH}' in System Settings > Privacy & Security > Profiles for each kid account (or via MDM)."

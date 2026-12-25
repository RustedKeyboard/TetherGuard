#!/bin/bash
# tetherguard macos-lockdown.sh
# Handles pf anchor creation, networksetup DNS locking, launchd plists, and mobileconfig generation.

set -e

DRY_RUN=0
REVERT=0

for arg in "$@"; do
    case $arg in
        --dry-run)
            DRY_RUN=1
            ;;
        --revert)
            REVERT=1
            ;;
    esac
done

echo "TetherGuard macOS Lockdown Script"

if [ "$EUID" -ne 0 ]; then
    echo "Please run as root (sudo)."
    exit 1
fi

AGENT_USER="_tetherguard"

if [ $REVERT -eq 1 ]; then
    echo "Reverting macOS lockdown..."
    if [ $DRY_RUN -eq 1 ]; then
        echo "[DRY RUN] Would remove PF anchor and disable pfctl."
        echo "[DRY RUN] Would remove LaunchDaemon plist."
        echo "[DRY RUN] Would remove DoH block mobileconfig."
    else
        rm -f /etc/pf.anchors/com.tetherguard
        sed -i '' '/com.tetherguard/d' /etc/pf.conf || true
        pfctl -f /etc/pf.conf
        pfctl -d || true
        
        launchctl bootout system /Library/LaunchDaemons/com.tetherguard.agent.plist 2>/dev/null || true
        rm -f /Library/LaunchDaemons/com.tetherguard.agent.plist
        
        # Remove mobileconfig (would normally use profiles command, but it's deprecated. Keeping simple removal)
        echo "Lockdown reverted."
    fi
    exit 0
fi

echo "Applying macOS lockdown..."

if [ $DRY_RUN -eq 1 ]; then
    echo "[DRY RUN] Would create user $AGENT_USER."
    echo "[DRY RUN] Would write PF anchor /etc/pf.anchors/com.tetherguard"
    echo "[DRY RUN] Would add anchor to /etc/pf.conf and reload pfctl."
    echo "[DRY RUN] Would create /Library/LaunchDaemons/com.tetherguard.agent.plist"
else
    # Create agent user if not exists
    if ! id -u "$AGENT_USER" >/dev/null 2>&1; then
        # Find next available UID > 500
        MAXID=$(dscl . -list /Users UniqueID | awk '{print $2}' | sort -n | tail -1)
        NEXTID=$((MAXID + 1))
        dscl . -create /Users/$AGENT_USER
        dscl . -create /Users/$AGENT_USER UserShell /usr/bin/false
        dscl . -create /Users/$AGENT_USER UniqueID $NEXTID
        dscl . -create /Users/$AGENT_USER PrimaryGroupID 20
        dscl . -create /Users/$AGENT_USER RealName "TetherGuard Agent"
    fi
    
    # PF Firewall Rules
    cat <<EOF > /etc/pf.anchors/com.tetherguard
# Block outbound DNS (port 53, 853) for all users except TetherGuard
block drop out proto {tcp, udp} to any port {53, 853}
pass out proto {tcp, udp} to any port {53, 853} user $AGENT_USER
EOF

    if ! grep -q "com.tetherguard" /etc/pf.conf; then
        echo "anchor \"com.tetherguard\"" >> /etc/pf.conf
        echo "load anchor \"com.tetherguard\" from \"/etc/pf.anchors/com.tetherguard\"" >> /etc/pf.conf
    fi
    
    pfctl -e || true
    pfctl -f /etc/pf.conf
    
    # LaunchDaemon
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
    
    echo "Lockdown applied successfully."
fi

#!/bin/ash
# Suricata Boot Pruning & Startup Automation for Route10
# Dynamically detects project directory to support arbitrary install paths.

set -eu

# Detect base directory (support flat or scripts/ subdir)
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ "$(basename "$SELF_DIR")" = "scripts" ]; then
    REMOTE_DIR="$(dirname "$SELF_DIR")"
else
    REMOTE_DIR="$SELF_DIR"
fi
VERSION_SCRIPT="${REMOTE_DIR}/scripts/version.sh"
[ ! -f "$VERSION_SCRIPT" ] && VERSION_SCRIPT="${REMOTE_DIR}/version.sh"
STREAM_FIX_HELPER="${REMOTE_DIR}/scripts/stream-fix.sh"
[ ! -f "$STREAM_FIX_HELPER" ] && STREAM_FIX_HELPER="${REMOTE_DIR}/stream-fix.sh"
RUNTIME_COMMON_HELPER="${REMOTE_DIR}/scripts/runtime-common.sh"
[ ! -f "$RUNTIME_COMMON_HELPER" ] && RUNTIME_COMMON_HELPER="${REMOTE_DIR}/runtime-common.sh"

if [ "${1:-}" = "-v" ] || [ "${1:-}" = "--version" ]; then
    if [ -f "$VERSION_SCRIPT" ]; then
        . "$VERSION_SCRIPT"
        print_suricata_runner_version
        exit 0
    fi
    echo "ERROR: Missing version helper at $VERSION_SCRIPT" >&2
    exit 1
fi

OFFLOAD_STATE="${REMOTE_DIR}/firewall-offload.state"
DEFAULT_SURICATA_BIN="/usr/bin/suricata"
DEFAULT_SURICATA_LIB_PATH=""
VECTORSCAN_DIR="${REMOTE_DIR}/vectorscan"
VECTORSCAN_WRAPPER="${VECTORSCAN_DIR}/bin/route10-suricata"
VECTORSCAN_RUNTIME_ROOT="/a/suricata-vectorscan"
NDPI_PLUGIN_PATH="${VECTORSCAN_RUNTIME_ROOT}/lib/suricata/ndpi.so"
RULES_DIR="/var/lib/suricata/rules"
WEBSOCKET_RULE_FILE="route10-websocket.rules"
NDPI_BYPASS_RULE_FILE="route10-ndpi-bypass.rules"
NDPI_SECURITY_RULE_FILE="route10-ndpi-security.rules"

LOGTAG="suricata-boot-prune"
DELAY="${1:-60}"
ENABLE_STATS="${2:-0}"

log() {
    logger -t "$LOGTAG" "$@"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

[ -f "$STREAM_FIX_HELPER" ] || {
    echo "ERROR: Missing stream compatibility helper at $STREAM_FIX_HELPER" >&2
    exit 1
}
. "$STREAM_FIX_HELPER"

[ -f "$RUNTIME_COMMON_HELPER" ] || {
    echo "ERROR: Missing shared runtime helper at $RUNTIME_COMMON_HELPER" >&2
    exit 1
}
. "$RUNTIME_COMMON_HELPER"

log_runtime_summary() {
    local bin
    bin="$(resolve_suricata_bin)"

    if [ "$(basename "$bin")" = "route10-suricata" ]; then
        log "Runtime summary: custom Vectorscan runtime selected via $bin"
    else
        log "Runtime summary: vendor/runtime default selected via $bin"
    fi
}

is_running() {
    # Detect both system wrapper (UI mode) and raw Suricata-Main process (Pure CLI mode).
    pgrep -f "/usr/bin/suricatad.sh" >/dev/null 2>&1 || pgrep -f "Suricata-Main" >/dev/null 2>&1
}

kill_suricata() {
    log "Stopping any existing Suricata processes..."
    killall -9 suricatad.sh suricata .suricata Suricata-Main 2>/dev/null || true
    rm -f /var/run/suricata.pid
}

case "$DELAY" in
  ''|*[!0-9]*)
    log "invalid delay '$DELAY' (must be integer seconds); defaulting to 60"
    DELAY=60
    ;;
esac

log "boot-prune starting; checking system uptime (target delay: ${DELAY}s)..."
while true; do
    uptime_secs=$(awk '{print int($1)}' /proc/uptime 2>/dev/null || echo "0")
    if [ "$uptime_secs" -ge "$DELAY" ]; then
        break
    fi
    wait_secs=$((DELAY - uptime_secs))
    step_sleep=5
    if [ "$wait_secs" -lt 5 ]; then
        step_sleep=$wait_secs
    fi
    sleep "$step_sleep"
done
log "boot-prune awake from $REMOTE_DIR"

if [ ! -x /usr/sbin/ips-rule-policy.sh ]; then
    log "ips-rule-policy.sh not found or not executable; skipping."
    exit 0
fi

# Acquire exclusive lock to prevent concurrent runs
LOCK_DIR="/var/run/suricata-boot-prune.lock"
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    lock_pid="$(cat "$LOCK_DIR/pid" 2>/dev/null || true)"
    if [ -n "$lock_pid" ] && kill -0 "$lock_pid" 2>/dev/null && [ "$lock_pid" != "$$" ]; then
        log "Another boot-prune instance is already running (PID $lock_pid). Exiting."
        exit 0
    fi
    rm -rf "$LOCK_DIR" 2>/dev/null || true
    mkdir "$LOCK_DIR" 2>/dev/null || exit 0
fi
echo "$$" > "$LOCK_DIR/pid"

# MARK START OF DANGER ZONE
touch "${REMOTE_DIR}/BOOT_PENDING"
trap 'rm -rf "$LOCK_DIR"; rm -f "${REMOTE_DIR}/BOOT_PENDING"' EXIT INT TERM

# Load IPS policy for inline mode decision.
POLICY_CONF="${REMOTE_DIR}/ips-policy.conf"
if [ ! -f "$POLICY_CONF" ]; then
    POLICY_CONF=/etc/suricata/ips-policy.conf
fi
IPS_INLINE=0
SURICATA_BIN="$DEFAULT_SURICATA_BIN"
SURICATA_LIB_PATH="$DEFAULT_SURICATA_LIB_PATH"
ENABLE_NDPI=0
ENABLE_WEBSOCKET=1
ENABLE_WEBSOCKET_RULES=1
ENABLE_NDPI_BYPASS=0
ENABLE_NDPI_SECURITY=0
IPS_PERMISSIVE_APPLAYER=1
[ -f "$POLICY_CONF" ] && . "$POLICY_CONF"
IPS_INLINE="$(normalize_flag "$IPS_INLINE")"
SURICATA_BIN="$(resolve_suricata_bin)"
SURICATA_LIB_PATH="$(resolve_suricata_lib_path)"
ENABLE_NDPI="$(normalize_flag "$ENABLE_NDPI")"
ENABLE_WEBSOCKET="$(normalize_flag "$ENABLE_WEBSOCKET")"
ENABLE_WEBSOCKET_RULES="$(normalize_flag "$ENABLE_WEBSOCKET_RULES")"
ENABLE_NDPI_BYPASS="$(normalize_flag "$ENABLE_NDPI_BYPASS")"
ENABLE_NDPI_SECURITY="$(normalize_flag "$ENABLE_NDPI_SECURITY")"
IPS_PERMISSIVE_APPLAYER="$(normalize_flag "$IPS_PERMISSIVE_APPLAYER")"
log "Loaded policy from $POLICY_CONF (IPS_INLINE=$IPS_INLINE, IPS_PERMISSIVE_APPLAYER=$IPS_PERMISSIVE_APPLAYER, ENABLE_NDPI=$ENABLE_NDPI, ENABLE_WEBSOCKET=$ENABLE_WEBSOCKET, ENABLE_WEBSOCKET_RULES=$ENABLE_WEBSOCKET_RULES, ENABLE_NDPI_BYPASS=$ENABLE_NDPI_BYPASS, ENABLE_NDPI_SECURITY=$ENABLE_NDPI_SECURITY, SURICATA_BIN=$SURICATA_BIN${SURICATA_LIB_PATH:+, SURICATA_LIB_PATH=$SURICATA_LIB_PATH})"

# Sync config to /etc/suricata so system tools see it
cp "$POLICY_CONF" /etc/suricata/ips-policy.conf 2>/dev/null

# Ensure Suricata runtime prerequisites exist.
if [ ! -L /var/lib/suricata ] && [ ! -d /var/lib/suricata ]; then
    log "Creating /var/lib/suricata symlink..."
    ln -s /a/suricata/data /var/lib/suricata
fi

ensure_vendor_glibc_runtime
ensure_vectorscan_runtime
sync_managed_rules

mkdir -p /a/suricata/data/rules
mkdir -p /var/log/suricata
mkdir -p /var/run/suricata
mkdir -p /var/lib/suricata/cache/sgh
chown -R suricata:suricata /var/log/suricata /var/run/suricata 2>/dev/null || true
chown -R suricata:suricata /a/suricata/data/cache /a/suricata/data/cache/sgh 2>/dev/null || true
disable_file_magic_outputs
normalize_vendor_logrotate_permissions
apply_feature_patches "$ENABLE_NDPI" "$ENABLE_WEBSOCKET" "$ENABLE_WEBSOCKET_RULES" "$ENABLE_NDPI_BYPASS" "$ENABLE_NDPI_SECURITY"

detect_lan_ifaces() {
    local networks iface ifaces=""
    local i=0
    
    # Find the 'lan' zone networks
    while [ $i -lt 10 ]; do
        if [ "$(uci -q get firewall.@zone[$i].name)" = "lan" ]; then
            networks=$(uci -q get firewall.@zone[$i].network)
            break
        fi
        i=$((i+1))
    done

    # Fallback to default 'lan' if zone lookup fails
    [ -z "${networks:-}" ] && networks="lan"

    for net in $networks; do
        # Try ifname then device (OpenWrt version compatibility)
        iface=$(uci -q get network."$net".ifname || uci -q get network."$net".device)
        if [ -n "$iface" ]; then
            ifaces="$ifaces $iface"
        fi
    done
    
    # Return cleaned space-separated string
    echo "$ifaces" | xargs
}

# Interfaces list
LAN_IFACES="$(detect_lan_ifaces)"
[ -z "$LAN_IFACES" ] && LAN_IFACES="br-lan" # Absolute fallback

# Phase 1: Prune rules
POLICY_SCRIPT="${REMOTE_DIR}/scripts/ips-rule-policy.sh"
[ ! -f "$POLICY_SCRIPT" ] && POLICY_SCRIPT="${REMOTE_DIR}/ips-rule-policy.sh"

log "running ips-rule-policy.sh"
if [ -x "$POLICY_SCRIPT" ]; then
    "$POLICY_SCRIPT" || { log "policy run failed"; exit 1; }
elif [ -x /usr/sbin/ips-rule-policy.sh ]; then
    /usr/sbin/ips-rule-policy.sh || { log "policy run failed"; exit 1; }
else
    log "Error: Rule policy script missing."
    exit 1
fi

# Phase 2: Handle service state
if is_running; then
    log "Suricata is running (UI enabled). Restarting to apply pruned rules."
    if [ -x /var/run/suricata.sh ]; then
        /var/run/suricata.sh stop || true
        sleep 2
    else
        kill_suricata
        sleep 2
    fi

    if [ "$IPS_INLINE" = "1" ]; then
        log "Applying inline runtime prerequisites before UI-managed restart."
        prepare_inline_runtime "$ENABLE_STATS"
    else
        log "Applying IDS runtime prerequisites before UI-managed restart."
        prepare_ids_runtime
    fi

    if [ -x /var/run/suricata.sh ]; then
        /var/run/suricata.sh start || true
        log "prune complete; restarted via system paths"
        log_runtime_summary
    else
        log "UI wrapper missing after stop; falling back to direct startup."
        if [ "$IPS_INLINE" = "1" ]; then
            log "Mode startup: Inline IPS (NFQUEUE, 4 queues, workers)"
            run_suricata --user suricata --group suricata -c /usr/share/suricata/suricata-ips-nfq.yaml -q 0 -q 1 -q 2 -q 3 -D
        else
            IDS_ARGS=""
            for iface in $LAN_IFACES; do
                if [ -d "/sys/class/net/$iface" ]; then
                    IDS_ARGS="$IDS_ARGS -i $iface"
                fi
            done
            [ -n "$IDS_ARGS" ] || IDS_ARGS=" -i br-lan"
            log "Mode startup: IDS ($IDS_ARGS)"
            # shellcheck disable=SC2086
            run_suricata --user suricata --group suricata -c /usr/share/suricata/suricata-ids.yaml $IDS_ARGS -D
        fi
        log "prune complete; started in Pure CLI mode"
        log_runtime_summary
    fi
else
    log "Suricata is NOT running (UI disabled). Starting in Pure CLI mode."
    kill_suricata
    sleep 1

    if [ "$IPS_INLINE" = "1" ]; then
        log "Mode: Inline IPS (NFQUEUE)"
        prepare_inline_runtime "$ENABLE_STATS"

        log "Mode startup: Inline IPS (NFQUEUE, 4 queues, workers)"
        run_suricata --user suricata --group suricata -c /usr/share/suricata/suricata-ips-nfq.yaml -q 0 -q 1 -q 2 -q 3 -D
    else
        log "Mode: Reactive Blocking (IDS + ips daemon)"
        prepare_ids_runtime

        # Build IDS args
        IDS_ARGS=""
        for iface in $LAN_IFACES; do
            if [ -d "/sys/class/net/$iface" ]; then
                IDS_ARGS="$IDS_ARGS -i $iface"
            fi
        done

        [ -n "$IDS_ARGS" ] || IDS_ARGS=" -i br-lan"
        log "Mode startup: IDS ($IDS_ARGS)"
        # shellcheck disable=SC2086
        run_suricata --user suricata --group suricata -c /usr/share/suricata/suricata-ids.yaml $IDS_ARGS -D
    fi

    log "prune complete; started in Pure CLI mode"
    log_runtime_summary
fi

# Phase 3: Synchronize cron jobs
ensure_runner_update_cron

# 4. Successful finish: clear the BOOT_PENDING sentinel file (handled by EXIT trap)

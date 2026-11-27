#!/bin/ash
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ "$(basename "$SELF_DIR")" = "scripts" ]; then
    REMOTE_DIR="$(dirname "$SELF_DIR")"
else
    REMOTE_DIR="$SELF_DIR"
fi

LOGTAG="suricata-post-update"
ENABLE_STATS="${1:-0}"
OFFLOAD_STATE="${REMOTE_DIR}/firewall-offload.state"
DEFAULT_SURICATA_BIN="/usr/bin/suricata"
DEFAULT_SURICATA_LIB_PATH=""
VECTORSCAN_DIR="${REMOTE_DIR}/vectorscan"
VECTORSCAN_WRAPPER="${VECTORSCAN_DIR}/bin/route10-suricata"
VECTORSCAN_RUNTIME_ROOT="/a/suricata-vectorscan"
STREAM_FIX_HELPER="${REMOTE_DIR}/scripts/stream-fix.sh"
[ ! -f "$STREAM_FIX_HELPER" ] && STREAM_FIX_HELPER="${REMOTE_DIR}/stream-fix.sh"
RUNTIME_COMMON_HELPER="${REMOTE_DIR}/scripts/runtime-common.sh"
[ ! -f "$RUNTIME_COMMON_HELPER" ] && RUNTIME_COMMON_HELPER="${REMOTE_DIR}/runtime-common.sh"
NDPI_PLUGIN_PATH="${VECTORSCAN_RUNTIME_ROOT}/lib/suricata/ndpi.so"
RULES_DIR="/var/lib/suricata/rules"
WEBSOCKET_RULE_FILE="route10-websocket.rules"
NDPI_BYPASS_RULE_FILE="route10-ndpi-bypass.rules"
NDPI_SECURITY_RULE_FILE="route10-ndpi-security.rules"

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

is_running() {
    ps -w | grep -E 'Suricata-Main|/usr/bin/.suricata' | grep -v grep >/dev/null 2>&1
}

cleanup_suricata_runtime() {
    rm -f /var/run/suricata.pid
}

ensure_runtime_prereqs() {
    mkdir -p /var/lib/suricata/rules
    if [ ! -L /var/lib/suricata ] || [ "$(readlink -f /var/lib/suricata 2>/dev/null)" != "/a/suricata/data" ]; then
        ln -sf /a/suricata/data/rules/suricata.rules /var/lib/suricata/rules/suricata.rules
    fi
    mkdir -p /var/lib/suricata/cache/sgh
    mkdir -p /var/log/suricata
    chown -R suricata:suricata /a/suricata/data/cache /a/suricata/data/cache/sgh /var/log/suricata 2>/dev/null || true

    # Avoid libmagic crash by disabling files logger in both runtime configs.
    disable_file_magic_outputs
}

POLICY_CONF="${REMOTE_DIR}/ips-policy.conf"
[ -f "$POLICY_CONF" ] || POLICY_CONF=/etc/suricata/ips-policy.conf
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

log "post-update prune starting"
ensure_vendor_glibc_runtime
ensure_vectorscan_runtime
sync_managed_rules
ensure_runtime_prereqs
apply_feature_patches "$ENABLE_NDPI" "$ENABLE_WEBSOCKET" "$ENABLE_WEBSOCKET_RULES" "$ENABLE_NDPI_BYPASS" "$ENABLE_NDPI_SECURITY"

was_running=0
if is_running; then
    was_running=1
    if [ -x /var/run/suricata.sh ]; then
        log "stopping via /var/run/suricata.sh"
        /var/run/suricata.sh stop || true
    else
        log "stopping via killall"
        killall suricatad.sh Suricata-Main suricata 2>/dev/null || true
    fi
    sleep 2
    cleanup_suricata_runtime
fi

log "running ips-rule-policy.sh"
/usr/sbin/ips-rule-policy.sh || { log "policy run failed"; exit 1; }

if [ "$was_running" -eq 1 ]; then
    if [ "$IPS_INLINE" = "1" ]; then
        log "Applying inline runtime prerequisites before restart."
        prepare_inline_runtime "$ENABLE_STATS"
    else
        log "Applying IDS runtime prerequisites before restart."
        prepare_ids_runtime
    fi

    if [ -x /var/run/suricata.sh ]; then
        log "starting via /var/run/suricata.sh"
        /var/run/suricata.sh start || true
    else
        cleanup_suricata_runtime
        if [ "$IPS_INLINE" = "1" ]; then
            log "starting via /usr/bin/suricata in NFQUEUE inline mode (4 queues, workers)"
            run_suricata --user suricata --group suricata -c /usr/share/suricata/suricata-ips-nfq.yaml -q 0 -q 1 -q 2 -q 3 -D
        else
            log "starting via /usr/bin/suricata in IDS mode"
            run_suricata --user suricata --group suricata -c /usr/share/suricata/suricata-ids.yaml --af-packet=br-lan -D
        fi
    fi
fi

log "post-update prune complete"

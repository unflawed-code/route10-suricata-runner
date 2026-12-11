#!/bin/ash
# Shared Suricata runtime helpers for Route10 setup, boot, and post-update work.
#
# Sourced by setup.sh, scripts/start.sh, scripts/boot-prune.sh, and
# scripts/post-update-prune.sh after they have defined log(), REMOTE_DIR, and
# the runtime constants those functions use
# (VECTORSCAN_DIR, VECTORSCAN_WRAPPER, VECTORSCAN_RUNTIME_ROOT, VECTORSCAN_WRAPPER,
# NDPI_PLUGIN_PATH, RULES_DIR, rule filenames, OFFLOAD_STATE, and the
# DEFAULT_SURICATA_* values). apply_performance_patches() also expects
# apply_stream_stability_patches() from scripts/stream-fix.sh to be sourced.

normalize_flag() {
    printf '%s' "${1:-0}" | tr -d ' \n\r\t'
}

normalize_text() {
    printf '%s' "${1:-}" | tr -d '\r'
}

resolve_suricata_bin() {
    local candidate
    if [ -x "$VECTORSCAN_WRAPPER" ]; then
        candidate="$VECTORSCAN_WRAPPER"
    else
        candidate="$DEFAULT_SURICATA_BIN"
    fi
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then
        printf '%s' "$candidate"
    else
        printf '%s' "$DEFAULT_SURICATA_BIN"
    fi
}

resolve_suricata_lib_path() {
    if [ -x "$VECTORSCAN_WRAPPER" ]; then
        printf '%s' "${VECTORSCAN_DIR}/lib:/.deb/lib"
    else
        normalize_text "${SURICATA_LIB_PATH:-$DEFAULT_SURICATA_LIB_PATH}"
    fi
}

run_suricata() {
    local bin lib_path
    bin="$(resolve_suricata_bin)"
    lib_path="$(resolve_suricata_lib_path)"

    if [ "$(basename "$bin")" = "route10-suricata" ]; then
        log "Starting Suricata via wrapper SURICATA_BIN=$bin"
        LD_LIBRARY_PATH= "$bin" "$@"
    elif [ -n "$lib_path" ]; then
        log "Starting Suricata with SURICATA_BIN=$bin and SURICATA_LIB_PATH=$lib_path"
        LD_LIBRARY_PATH="$lib_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$bin" "$@"
    else
        log "Starting Suricata with SURICATA_BIN=$bin"
        "$bin" "$@"
    fi
}

ensure_vendor_glibc_runtime() {
    local loader="/.deb/lib/ld-linux-aarch64.so.1"
    [ -x "$loader" ] && return 0

    # In Pure CLI mode, the vendor service (suricatad.sh) never runs, so the
    # vendor glibc archive (/usr/lib/suricata-runtime.tar.xz) is never unpacked
    # into /.deb/lib/.  Trigger the vendor wrapper to unpack it now.
    log "Vendor glibc loader missing at $loader; triggering vendor unpack..."
    /usr/bin/suricata -V >/dev/null 2>&1 || true

    if [ -x "$loader" ]; then
        log "Vendor glibc runtime restored successfully."
    else
        log "WARNING: Vendor glibc unpack did not restore $loader. Custom Vectorscan binary may fail to start."
    fi
}

ensure_vectorscan_runtime() {
    link_latest_lib() {
        local lib_dir="$1"
        local glob="$2"
        local direct_link="$3"
        local major_link="$4"
        local real_name=""

        real_name="$(basename "$(ls -1 ${lib_dir}/${glob} 2>/dev/null | sort | tail -n 1)")"
        [ -n "${real_name:-}" ] || return 0
        [ -f "${lib_dir}/${real_name}" ] || return 0

        if [ -n "$major_link" ]; then
            ln -sf "$real_name" "${lib_dir}/${major_link}"
            ln -sf "$major_link" "${lib_dir}/${direct_link}"
        else
            ln -sf "$real_name" "${lib_dir}/${direct_link}"
        fi
    }

    local runtime_dir lib_dir ndpi_real ndpi_major
    runtime_dir="$VECTORSCAN_DIR"
    [ -d "$runtime_dir" ] || return 0

    lib_dir="${runtime_dir}/lib"
    [ -d "$lib_dir" ] || return 0

    link_latest_lib "$lib_dir" 'libhs.so.5.*' 'libhs.so' 'libhs.so.5'
    link_latest_lib "$lib_dir" 'libhs_runtime.so.5.*' 'libhs_runtime.so' 'libhs_runtime.so.5'
    if [ -f "${lib_dir}/libstdc++.so.6.0.30" ]; then
        ln -sf libstdc++.so.6.0.30 "${lib_dir}/libstdc++.so.6"
    fi
    ndpi_real="$(basename "$(ls -1 "${lib_dir}"/libndpi.so.* 2>/dev/null | sort | tail -n 1)")"
    if [ -n "${ndpi_real:-}" ] && [ -f "${lib_dir}/${ndpi_real}" ]; then
        ndpi_major="$(printf '%s' "$ndpi_real" | sed -n 's/^libndpi\.so\.\([0-9][0-9]*\)\..*/\1/p')"
        if [ -n "${ndpi_major:-}" ]; then
            ln -sf "$ndpi_real" "${lib_dir}/libndpi.so.${ndpi_major}"
            ln -sf "libndpi.so.${ndpi_major}" "${lib_dir}/libndpi.so"
        else
            ln -sf "$ndpi_real" "${lib_dir}/libndpi.so"
        fi
    fi
}

sync_managed_rules() {
    local src_dir="${REMOTE_DIR}/rules"
    local rule_file

    [ -d "$src_dir" ] || return 0
    mkdir -p "$RULES_DIR"

    for rule_file in "$WEBSOCKET_RULE_FILE" "$NDPI_BYPASS_RULE_FILE" "$NDPI_SECURITY_RULE_FILE"; do
        if [ -f "${src_dir}/${rule_file}" ]; then
            cp -f "${src_dir}/${rule_file}" "${RULES_DIR}/${rule_file}"
        fi
    done
    chown -R suricata:suricata "$RULES_DIR" 2>/dev/null || true
}

ensure_rule_file_entry() {
    local yaml="$1"
    local rule_file="$2"
    local enabled="$3"
    local escaped_rule
    escaped_rule="$(printf '%s' "$rule_file" | sed 's/[.[\*^$()+?{}|/]/\\&/g')"

    if [ "$enabled" = "1" ]; then
        if ! grep -Fqx "  - ${rule_file}" "$yaml" 2>/dev/null; then
            sed -i "/^[[:space:]]*-[[:space:]]*suricata\\.rules$/a\\  - ${rule_file}" "$yaml"
        fi
    else
        sed -i "\|^[[:space:]]*-[[:space:]]*${escaped_rule}$|d" "$yaml"
    fi
}

ensure_plugin_entry() {
    local yaml="$1"
    local plugin_path="$2"
    local enabled="$3"
    local escaped_plugin
    escaped_plugin="$(printf '%s' "$plugin_path" | sed 's/[.[\*^$()+?{}|/]/\\&/g')"

    if [ "$enabled" = "1" ]; then
        if ! grep -Fqx "  - ${plugin_path}" "$yaml" 2>/dev/null; then
            sed -i "/^plugins:/a\\  - ${plugin_path}" "$yaml"
        fi
    else
        sed -i "\|^[[:space:]]*-[[:space:]]*${escaped_plugin}$|d" "$yaml"
    fi
}

ensure_websocket_parser() {
    local yaml="$1"
    local enabled="$2"
    sed -i '/^    websocket:/,/^    [a-z0-9-]\+:/ {/^[[:space:]]*enabled:[[:space:]]*\(yes\|no\)$/d; /^[[:space:]]*#enabled:[[:space:]]*yes$/d;}' "$yaml"
    if [ "$enabled" = "1" ]; then
        sed -i '/^    websocket:/a\      enabled: yes' "$yaml"
    else
        sed -i '/^    websocket:/a\      #enabled: yes' "$yaml"
    fi
}

ensure_telnet_detection() {
    local yaml="$1"
    sed -i '/^    telnet:/,/^    [a-z0-9-]\+:/ {/^[[:space:]]*enabled:[[:space:]]*\(yes\|no\)$/d; /^[[:space:]]*detection-enabled:[[:space:]]*\(yes\|no\)$/d; /^[[:space:]]*#enabled:[[:space:]]*yes$/d; /^[[:space:]]*#detection-enabled:[[:space:]]*yes$/d;}' "$yaml"
    sed -i '/^    telnet:/a\      detection-enabled: yes\n      enabled: yes' "$yaml"
}

apply_feature_patches() {
    local yaml enable_ndpi enable_websocket enable_ws_rules enable_ndpi_bypass enable_ndpi_security
    enable_ndpi="$1"
    enable_websocket="$2"
    enable_ws_rules="$3"
    enable_ndpi_bypass="$4"
    enable_ndpi_security="$5"

    for yaml in /usr/share/suricata/suricata-ids.yaml /usr/share/suricata/suricata-ips-nfq.yaml; do
        [ -f "$yaml" ] || continue

        if [ "$enable_ndpi" = "1" ] && [ -f "$NDPI_PLUGIN_PATH" ]; then
            ensure_plugin_entry "$yaml" "$NDPI_PLUGIN_PATH" 1
        else
            ensure_plugin_entry "$yaml" "$NDPI_PLUGIN_PATH" 0
            [ "$enable_ndpi" = "1" ] && log "WARNING: ENABLE_NDPI=1 but plugin missing at $NDPI_PLUGIN_PATH"
        fi

        ensure_websocket_parser "$yaml" "$enable_websocket"
        ensure_telnet_detection "$yaml"
        # Managed Rules - only load nDPI rules if nDPI plugin is enabled
        local actual_ndpi_bypass="$enable_ndpi_bypass"
        local actual_ndpi_security="$enable_ndpi_security"
        if [ "$enable_ndpi" = "0" ]; then
            actual_ndpi_bypass="0"
            actual_ndpi_security="0"
        fi

        ensure_rule_file_entry "$yaml" "$WEBSOCKET_RULE_FILE" "$enable_ws_rules"
        ensure_rule_file_entry "$yaml" "$NDPI_BYPASS_RULE_FILE" "$actual_ndpi_bypass"
        ensure_rule_file_entry "$yaml" "$NDPI_SECURITY_RULE_FILE" "$actual_ndpi_security"
    done
}

get_firewall_default() {
    uci -q get "firewall.@defaults[0].$1" 2>/dev/null || echo "0"
}

set_firewall_default() {
    uci set "firewall.@defaults[0].$1=$2"
}

save_offload_state() {
    {
        echo "FLOW_OFFLOADING=$(get_firewall_default flow_offloading)"
        echo "FLOW_OFFLOADING_HW=$(get_firewall_default flow_offloading_hw)"
    } > "$OFFLOAD_STATE"
}

load_offload_state() {
    FLOW_OFFLOADING=""
    FLOW_OFFLOADING_HW=""
    [ -f "$OFFLOAD_STATE" ] && . "$OFFLOAD_STATE"
}

reload_firewall_if_needed() {
    if [ "$1" = "1" ]; then
        log "Reloading firewall to apply flow offloading change..."
        /etc/init.d/firewall reload
        sleep 2
    fi
}

ensure_inline_offload_state() {
    local current_sw current_hw changed
    current_sw="$(get_firewall_default flow_offloading)"
    current_hw="$(get_firewall_default flow_offloading_hw)"
    changed=0

    if [ "$current_sw" = "1" ] || [ "$current_hw" = "1" ]; then
        if [ ! -f "$OFFLOAD_STATE" ]; then
            save_offload_state
            log "Saved existing firewall offload settings to $OFFLOAD_STATE"
        fi
        [ "$current_sw" = "1" ] && set_firewall_default flow_offloading 0 && changed=1
        [ "$current_hw" = "1" ] && set_firewall_default flow_offloading_hw 0 && changed=1
        if [ "$changed" = "1" ]; then
            log "Disabling firewall flow offloading for inline IPS mode"
            uci commit firewall
        fi
    fi

    reload_firewall_if_needed "$changed"
}

restore_offload_state() {
    local current_sw current_hw target_sw target_hw changed
    [ -f "$OFFLOAD_STATE" ] || return 0

    load_offload_state
    target_sw="${FLOW_OFFLOADING:-0}"
    target_hw="${FLOW_OFFLOADING_HW:-0}"
    current_sw="$(get_firewall_default flow_offloading)"
    current_hw="$(get_firewall_default flow_offloading_hw)"
    changed=0

    if [ "$current_sw" != "$target_sw" ]; then
        set_firewall_default flow_offloading "$target_sw"
        changed=1
    fi
    if [ "$current_hw" != "$target_hw" ]; then
        set_firewall_default flow_offloading_hw "$target_hw"
        changed=1
    fi

    if [ "$changed" = "1" ]; then
        log "Restoring firewall flow offloading settings from $OFFLOAD_STATE"
        uci commit firewall
    fi

    reload_firewall_if_needed "$changed"
    rm -f "$OFFLOAD_STATE"
}

# In inline mode nothing consumes the eve datagram socket, so every event sent
# there is formatted and then dropped (plus a startup warning). Point the
# alert-only eve output at a real file instead, and disable the socket copy.
retarget_alert_output() {
    local yaml="$1"
    [ -f "$yaml" ] || return 0
    grep -q '/var/run/ips\.sock' "$yaml" || return 0

    awk '
    { line[NR] = $0 }
    END {
        n = NR; i = 1
        while (i <= n) {
            if (line[i] ~ /^  - eve-log:/) {
                j = i + 1
                while (j <= n && line[j] !~ /^  - /) j++
                is_sock = 0; is_syslog = 0
                for (k = i; k < j; k++) {
                    if (line[k] ~ /\/var\/run\/ips\.sock/) is_sock = 1
                    if (line[k] ~ /^[[:space:]]*filetype:[[:space:]]*syslog[[:space:]]*$/) is_syslog = 1
                }
                for (k = i; k < j; k++) {
                    if (is_sock && line[k] ~ /^[[:space:]]*enabled:[[:space:]]*yes[[:space:]]*$/) {
                        sub(/enabled:[[:space:]]*yes/, "enabled: no", line[k])
                    }
                    if (is_syslog) {
                        if (line[k] ~ /^[[:space:]]*filetype:[[:space:]]*syslog[[:space:]]*$/) {
                            sub(/syslog/, "regular", line[k])
                        } else if (line[k] ~ /^[[:space:]]*identity:/) {
                            sub(/identity:.*/, "filename: eve.json", line[k])
                        }
                    }
                }
                i = j
                continue
            }
            i++
        }
        for (k = 1; k <= n; k++) print line[k]
    }' "$yaml" > "${yaml}.tmp" && mv "${yaml}.tmp" "$yaml"
}

# Some firmware ships /etc/logrotate.d/suricata as 0664. logrotate refuses to
# read a config that group or others can write, so the vendor's own rotation is
# silently skipped. / is tmpfs, so this is re-applied on every boot.
normalize_vendor_logrotate_permissions() {
    local vendor_policy="/etc/logrotate.d/suricata"
    local mode
    [ -f "$vendor_policy" ] || return 0
    mode=$((0$(stat -c '%a' "$vendor_policy" 2>/dev/null || echo 0)))
    if [ $((mode & 022)) -ne 0 ]; then
        if chmod 644 "$vendor_policy" 2>/dev/null; then
            log "Normalized permissions on $vendor_policy (logrotate ignores group/other-writable configs)"
        fi
    fi
}

disable_file_magic_outputs() {
    rewrite_section_enabled() {
        local yaml="$1"
        local section="$2"
        local tmp="${yaml}.tmp"
        awk -v section="$section" '
            BEGIN { in_section = 0; changed = 0 }
            $0 ~ "^[[:space:]]*-[[:space:]]*" section ":" {
                in_section = 1
                changed = 0
                print
                next
            }
            in_section && $0 ~ "^[[:space:]]*-[[:space:]]*" {
                in_section = 0
            }
            in_section && !changed && $0 ~ "^[[:space:]]*enabled:[[:space:]]*yes" {
                sub(/enabled:[[:space:]]*yes/, "enabled: no")
                changed = 1
            }
            { print }
        ' "$yaml" > "$tmp" && mv "$tmp" "$yaml"
    }

    local yaml
    for yaml in /usr/share/suricata/suricata-ids.yaml /usr/share/suricata/suricata-ips-nfq.yaml; do
        [ -f "$yaml" ] || continue

        if grep -q '^[[:space:]]*-[[:space:]]*files:' "$yaml"; then
            sed -i 's/^[[:space:]]*-[[:space:]]*files:/#        - files:/' "$yaml"
        fi
        if grep -q '^[[:space:]]*force-magic:' "$yaml"; then
            sed -i 's/^[[:space:]]*force-magic:/#            force-magic:/' "$yaml"
        fi
        rewrite_section_enabled "$yaml" "file-store"
        rewrite_section_enabled "$yaml" "tcp-data"
        rewrite_section_enabled "$yaml" "http-body-data"
        rewrite_section_enabled "$yaml" "pcap-log"

        # Only the inline config has no reader for the eve datagram socket.
        if [ "$yaml" = "/usr/share/suricata/suricata-ips-nfq.yaml" ]; then
            retarget_alert_output "$yaml"
        fi
    done
}

cleanup_nfq_rules() {
    local chain="IPS_NFQ"
    while iptables -t mangle -D FORWARD -j "$chain" 2>/dev/null; do :; done
    iptables -t mangle -F "$chain" 2>/dev/null || true
    iptables -t mangle -X "$chain" 2>/dev/null || true

    if command -v ip6tables >/dev/null 2>&1; then
        while ip6tables -t mangle -D FORWARD -j "$chain" 2>/dev/null; do :; done
        ip6tables -t mangle -F "$chain" 2>/dev/null || true
        ip6tables -t mangle -X "$chain" 2>/dev/null || true
    fi
}

stop_reactive_blocking() {
    killall -9 ips 2>/dev/null || true
    iptables -D forwarding_rule -j ips 2>/dev/null || true
}

ensure_reactive_blocking() {
    if ! pgrep -f "/usr/sbin/ips -n 1 -b 1" >/dev/null; then
        log "Starting ips daemon..."
        /usr/sbin/ips -n 1 -b 1 -i 0 &
        sleep 1
    fi

    iptables -N ips 2>/dev/null || true
    if ! iptables -S forwarding_rule | grep -q " -j ips"; then
        log "Connecting ips firewall chain..."
        iptables -A forwarding_rule -j ips
    fi
}

apply_nfq_rules() {
    local chain="IPS_NFQ"
    local queue_balance="0:3"
    local bypass_mark="0x8000/0x8000"

    iptables -t mangle -N "$chain" 2>/dev/null || true
    iptables -t mangle -F "$chain"
    iptables -t mangle -C FORWARD -j "$chain" 2>/dev/null || iptables -t mangle -I FORWARD 1 -j "$chain"
    iptables -t mangle -A "$chain" -m mark --mark "$bypass_mark" -j ACCEPT
    iptables -t mangle -A "$chain" -j NFQUEUE --queue-balance "$queue_balance" --queue-bypass

    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -t mangle -N "$chain" 2>/dev/null || true
        ip6tables -t mangle -F "$chain"
        ip6tables -t mangle -C FORWARD -j "$chain" 2>/dev/null || ip6tables -t mangle -I FORWARD 1 -j "$chain"
        ip6tables -t mangle -A "$chain" -m mark --mark "$bypass_mark" -j ACCEPT
        ip6tables -t mangle -A "$chain" -j NFQUEUE --queue-balance "$queue_balance" --queue-bypass
    fi
}

apply_performance_patches() {
    local yaml
    local enable_stats="$1"
    for yaml in /usr/share/suricata/suricata-ips-nfq.yaml /usr/share/suricata/suricata-ids.yaml; do
        [ -f "$yaml" ] || continue

        # Enable fast.log for immediate visibility
        sed -i '/- fast:/ {n;s/enabled: no/enabled: yes/}' "$yaml"

        # Opt 2: Enable worker runmode (best for NFQ multi-queue)
        sed -i 's/^#runmode: autofp/runmode: workers/' "$yaml"
        sed -i 's/^#runmode: workers/runmode: workers/' "$yaml"

        # Opt 2: Enable CPU affinity
        sed -i 's/^\(  \)set-cpu-affinity: no/\1set-cpu-affinity: yes/' "$yaml"

        # Opt 3: Increase max-pending-packets from 1024 to 10000
        sed -i 's/^#max-pending-packets: 1024/max-pending-packets: 10000/' "$yaml"

        # Use the high detect profile for the inline path
        sed -i '/^detect:/,/^[a-z]/ s/^\([[:space:]]*\)profile:[[:space:]]*medium/\1profile: high/' "$yaml"
        sed -i '/^detect:/,/^[a-z]/ s/^\([[:space:]]*\)profile:[[:space:]]*high/\1profile: high/' "$yaml"

        # Enable NFQ batchcount, keep fail-open disabled
        sed -i 's/^[[:space:]]*batchcount:[[:space:]]*20/  batchcount: 20/' "$yaml"
        sed -i 's/^#[[:space:]]*batchcount:[[:space:]]*20/  batchcount: 20/' "$yaml"
        sed -i 's/^[[:space:]]*fail-open:[[:space:]]*yes/#  fail-open: yes/' "$yaml"

        # Opt 4: TLS encryption-handling bypass
        sed -i '/^    tls:/,/^    [a-z]/ s/^\(      \)#encryption-handling: track-only/\1encryption-handling: bypass/' "$yaml"

        # Opt 4: SSH encryption-handling bypass
        sed -i '/^    ssh:/,/^    [a-z]/ s/^\(      \)# encryption-handling: track-only/\1encryption-handling: bypass/' "$yaml"

        # Opt 2.1: Balanced CPU affinity (Cores 0-3 for 4 workers)
        if ! grep -q "worker-cpu-set:" "$yaml"; then
            sed -i '/management-cpu-set:/a \    - worker-cpu-set:\n        cpu: [ 0, 1, 2, 3 ]\n        mode: exclusive' "$yaml"
        fi

        apply_stream_stability_patches "$yaml" "$IPS_PERMISSIVE_APPLAYER"

        # Opt 6: Stats logging toggle
        if [ "$enable_stats" = "1" ]; then
            if ! grep -q "#AUTOGEN_STATS" "$yaml"; then
                sed -i '/^outputs:/a \  #AUTOGEN_STATS\n  - stats:\n      enabled: yes\n      filename: stats.log\n      interval: 15\n  #END_AUTOGEN_STATS' "$yaml"
            fi
        else
            sed -i '/#AUTOGEN_STATS/,/#END_AUTOGEN_STATS/d' "$yaml"
        fi

        log "Applied performance patches to $yaml"
    done
}

prepare_inline_runtime() {
    local enable_stats="$1"
    ensure_inline_offload_state
    stop_reactive_blocking
    cleanup_nfq_rules
    apply_nfq_rules
    apply_performance_patches "$enable_stats"
}

prepare_ids_runtime() {
    ensure_inline_offload_state
    cleanup_nfq_rules
    ensure_reactive_blocking
}

# --- Cron scheduling ---------------------------------------------------------
#
# These defaults mirror the documented values in ips-policy.conf. Keeping them
# here means the installer, the boot wrapper, and the boot pruner cannot drift
# apart. Callers must have defined log() and REMOTE_DIR before calling the
# ensure_* helpers; CRON_FILE may be preset, otherwise /etc/crontabs/root is used.

CRON_DEFAULT_SURICATA_UPDATE="${CRON_DEFAULT_SURICATA_UPDATE:-30 3 * * *}"
CRON_DEFAULT_POST_UPDATE_PRUNE="${CRON_DEFAULT_POST_UPDATE_PRUNE:-32 3 * * *}"
CRON_DEFAULT_RUNNER_UPDATE="${CRON_DEFAULT_RUNNER_UPDATE:-30 4 * * *}"

cron_file_path() {
    printf '%s' "${CRON_FILE:-/etc/crontabs/root}"
}

# Resolve a policy key: explicit environment override, then ips-policy.conf,
# then the supplied default. Keys are literals from this file, so the eval
# indirection never sees untrusted input.
cron_policy_value() {
    local key="$1"
    local default_value="$2"
    local override=""
    local policy_conf="${REMOTE_DIR}/ips-policy.conf"
    local value

    eval "override=\"\${${key}:-}\""
    if [ -n "$override" ]; then
        printf '%s' "$override"
        return 0
    fi

    [ -f "$policy_conf" ] || policy_conf="/etc/suricata/ips-policy.conf"
    [ -f "$policy_conf" ] || {
        printf '%s' "$default_value"
        return 0
    }

    value="$(sed -n "s/^${key}=//p" "$policy_conf" | tail -n 1 | tr -d '\r')"
    value="$(printf '%s' "$value" | sed "s/^[[:space:]]*//;s/[[:space:]]*$//")"
    value="${value#\"}"
    value="${value%\"}"
    value="${value#\'}"
    value="${value%\'}"

    if [ -n "$value" ]; then
        printf '%s' "$value"
    else
        printf '%s' "$default_value"
    fi
}

is_valid_cron_schedule() {
    [ -n "${1:-}" ] || return 1
    printf '%s\n' "$1" | awk '
        function isnum(v) { return v ~ /^[0-9]+$/ }
        function check_token(tok, min, max,    base, step, pair) {
            base = tok
            step = ""
            if (index(tok, "/")) {
                split(tok, pair, "/")
                if (length(pair[1]) == 0 || length(pair[2]) == 0) return 0
                base = pair[1]
                step = pair[2]
                if (!isnum(step) || step < 1) return 0
            }
            if (base == "*") return 1
            if (index(base, "-")) {
                split(base, pair, "-")
                if (length(pair[1]) == 0 || length(pair[2]) == 0) return 0
                if (!isnum(pair[1]) || !isnum(pair[2])) return 0
                if (pair[1] < min || pair[1] > max || pair[2] < min || pair[2] > max) return 0
                return (pair[1] <= pair[2])
            }
            if (isnum(base)) return (base >= min && base <= max)
            return 0
        }
        function check_field(field, min, max,    i, n, parts) {
            n = split(field, parts, ",")
            if (n < 1) return 0
            for (i = 1; i <= n; i++) {
                if (!check_token(parts[i], min, max)) return 0
            }
            return 1
        }
        NF != 5 { exit 1 }
        !check_field($1, 0, 59) { exit 1 }
        !check_field($2, 0, 23) { exit 1 }
        !check_field($3, 1, 31) { exit 1 }
        !check_field($4, 1, 12) { exit 1 }
        !check_field($5, 0, 7)  { exit 1 }
        { exit 0 }
    ' >/dev/null 2>&1
}

cron_or_default() {
    local candidate="$1"
    local fallback="$2"
    local label="$3"
    if is_valid_cron_schedule "$candidate"; then
        printf '%s' "$candidate"
    else
        [ -n "$candidate" ] && log "Invalid ${label} cron '$candidate'; using '$fallback'."
        printf '%s' "$fallback"
    fi
}

ensure_suricata_update_cron() {
    local cron_file update_cron prune_cron target_update target_prune prune_script
    local update_default="$CRON_DEFAULT_SURICATA_UPDATE"
    local prune_default="$CRON_DEFAULT_POST_UPDATE_PRUNE"

    prune_script="${POST_UPDATE_PRUNE_SCRIPT:-}"
    if [ -z "$prune_script" ]; then
        prune_script="${REMOTE_DIR}/scripts/post-update-prune.sh"
        [ -f "$prune_script" ] || prune_script="${REMOTE_DIR}/post-update-prune.sh"
    fi

    cron_file="$(cron_file_path)"
    update_cron="$(cron_or_default "$(cron_policy_value "SURICATA_UPDATE_CRON" "$update_default")" "$update_default" "SURICATA_UPDATE_CRON")"
    prune_cron="$(cron_or_default "$(cron_policy_value "POST_UPDATE_PRUNE_CRON" "$prune_default")" "$prune_default" "POST_UPDATE_PRUNE_CRON")"
    target_update="${update_cron} /usr/bin/suricata-update --fail --no-test"
    target_prune="${prune_cron} ${prune_script}"
    [ -d "$(dirname "$cron_file")" ] || mkdir -p "$(dirname "$cron_file")"
    [ -f "$cron_file" ] || touch "$cron_file"

    awk -v target_update="$target_update" -v target_prune="$target_prune" '
        BEGIN { wrote_update = 0; wrote_prune = 0 }
        $0 == target_update {
            if (!wrote_update) {
                print target_update
                wrote_update = 1
            }
            next
        }
        index($0, "suricata-update") {
            if (!wrote_update) {
                print target_update
                wrote_update = 1
            }
            next
        }
        $0 == target_prune {
            if (!wrote_prune) {
                print target_prune
                wrote_prune = 1
            }
            next
        }
        index($0, "post-update-prune.sh") {
            if (!wrote_prune) {
                print target_prune
                wrote_prune = 1
            }
            next
        }
        { print }
        END {
            if (!wrote_update) print target_update
            if (!wrote_prune) print target_prune
        }
    ' "$cron_file" > "${cron_file}.tmp"

    if ! cmp -s "$cron_file" "${cron_file}.tmp" 2>/dev/null; then
        mv "${cron_file}.tmp" "$cron_file"
        log "Canonicalized Suricata cron (update: $update_cron, prune: $prune_cron)"
        /etc/init.d/cron restart >/dev/null 2>&1 || true
    else
        rm -f "${cron_file}.tmp"
    fi
}

ensure_runner_update_cron() {
    local cron_file auto_update runner_update_cron target_cron
    local runner_default="$CRON_DEFAULT_RUNNER_UPDATE"

    cron_file="$(cron_file_path)"
    auto_update="$(normalize_flag "$(cron_policy_value "ENABLE_AUTO_UPDATE" "0")")"
    runner_update_cron="$(cron_or_default "$(cron_policy_value "RUNNER_UPDATE_CRON" "$runner_default")" "$runner_default" "RUNNER_UPDATE_CRON")"
    target_cron="${runner_update_cron} /bin/ash ${REMOTE_DIR}/runner.sh update"
    [ -d "$(dirname "$cron_file")" ] || mkdir -p "$(dirname "$cron_file")"
    [ -f "$cron_file" ] || touch "$cron_file"

    if [ "$auto_update" = "1" ]; then
        if ! grep -Fqx "$target_cron" "$cron_file" 2>/dev/null; then
            log "Enabling automated runner updates in cron ($runner_update_cron)..."
            (grep -Fv "runner.sh update" "$cron_file" 2>/dev/null || true; echo "$target_cron") > "${cron_file}.tmp"
            mv "${cron_file}.tmp" "$cron_file"
            /etc/init.d/cron restart >/dev/null 2>&1 || true
        fi
    else
        if grep -Fq "runner.sh update" "$cron_file" 2>/dev/null; then
            log "Disabling automated runner updates in cron..."
            grep -Fv "runner.sh update" "$cron_file" > "${cron_file}.tmp"
            mv "${cron_file}.tmp" "$cron_file"
            /etc/init.d/cron restart >/dev/null 2>&1 || true
        fi
    fi
}

cleanup_legacy_logrotate_cron() {
    local cron_file
    cron_file="$(cron_file_path)"
    [ -f "$cron_file" ] || return 0

    awk '
        index($0, "/etc/logrotate.d/route10-suricata-runner") { next }
        index($0, "logrotate.route10-suricata.state") { next }
        { print }
    ' "$cron_file" > "${cron_file}.tmp"

    if ! cmp -s "$cron_file" "${cron_file}.tmp" 2>/dev/null; then
        mv "${cron_file}.tmp" "$cron_file"
        /etc/init.d/cron restart >/dev/null 2>&1 || true
        log "Removed legacy 4-hour Route10 Suricata Runner logrotate cron entry."
    else
        rm -f "${cron_file}.tmp"
    fi
}

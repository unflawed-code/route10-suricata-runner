#!/bin/ash

# Wrap the entire script in a block to ensure it is fully loaded into memory.
# This makes self-overwriting safe.
{
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ "$(basename "$SELF_DIR")" = "scripts" ]; then
    REMOTE_DIR="$(dirname "$SELF_DIR")"
else
    REMOTE_DIR="$SELF_DIR"
fi

VERSION_SCRIPT="${REMOTE_DIR}/scripts/version.sh"
[ ! -f "$VERSION_SCRIPT" ] && VERSION_SCRIPT="${REMOTE_DIR}/version.sh"
POLICY_CONF="${REMOTE_DIR}/ips-policy.conf"
[ ! -f "$POLICY_CONF" ] && POLICY_CONF="/etc/suricata/ips-policy.conf"
TRUST_CONF="${REMOTE_DIR}/conf/trust.conf"
LOG_FILE="/var/log/suricata-runner-update.log"
GITHUB_REPO="unflawed-code/route10-suricata-runner"
REPO_NAME="${GITHUB_REPO##*/}"
LATEST_RELEASE_URL="https://api.github.com/repos/${GITHUB_REPO}/releases/latest"
ALL_RELEASES_URL="https://api.github.com/repos/${GITHUB_REPO}/releases"
RELEASE_DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/releases/download"
WEB_LATEST_URL="https://github.com/${GITHUB_REPO}/releases/latest"
SELF_SHELL="/bin/ash"
[ -x "$SELF_SHELL" ] || SELF_SHELL="/bin/sh"
ORIGINAL_ARGS="$*"

# Emergency tracking state for trap
UPDATE_SUCCESS=0
UPDATE_TMP_DIR=""
UPDATE_BACKUP_DIR=""

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] updater: $*" | tee -a "$LOG_FILE" >&2
}

# Source local version
if [ -f "$VERSION_SCRIPT" ]; then
    . "$VERSION_SCRIPT"
else
    log "ERROR: Missing version script at $VERSION_SCRIPT"
    exit 1
fi

# === TRUST POLICY ===
# conf/trust.conf is preserved across updates (see perform_update), so a
# compromised release cannot rewrite the anchor that validates it. It is not
# part of ips-policy.conf on purpose: merge_policy_conf lets a release supply
# defaults, which would let a bad release rotate the key on devices that never
# set one.
if [ -f "$TRUST_CONF" ]; then
    . "$TRUST_CONF"
fi
PINNED_SHA256="${RUNNER_UPDATE_PINNED_SHA256:-}"
ALLOW_UNVERIFIED="${RUNNER_UPDATE_ALLOW_UNVERIFIED:-0}"
case "$ALLOW_UNVERIFIED" in
    1) ;;
    *) ALLOW_UNVERIFIED=0 ;;
esac
if [ -n "$PINNED_SHA256" ]; then
    case "$PINNED_SHA256" in
        *[!0-9a-fA-F]*)
            log "WARNING: ignoring malformed RUNNER_UPDATE_PINNED_SHA256"
            PINNED_SHA256=""
            ;;
        *)
            if [ "${#PINNED_SHA256}" -ne 64 ]; then
                log "WARNING: ignoring RUNNER_UPDATE_PINNED_SHA256 (expected 64 hex characters)"
                PINNED_SHA256=""
            fi
            ;;
    esac
fi

UPDATE_VERIFY_LIB="${REMOTE_DIR}/lib/update-verify.sh"
if [ ! -f "$UPDATE_VERIFY_LIB" ]; then
    log "ERROR: update verification library missing at $UPDATE_VERIFY_LIB (incomplete install of $REMOTE_DIR; restore lib/ and conf/ from a release tarball)"
    exit 1
fi
. "$UPDATE_VERIFY_LIB"

if [ ! -f "${REMOTE_DIR}/lib/vendor/route10-signature.sh" ]; then
    log "ERROR: vendored signature verifier missing at ${REMOTE_DIR}/lib/vendor/route10-signature.sh"
    exit 1
fi

get_policy_value() {
    local key="$1"
    [ -f "$POLICY_CONF" ] || return 0
    sed -n "s/^${key}=//p" "$POLICY_CONF" | tail -n 1 | tr -d ' \n\r\t'
}

# Download $1 to $2. TLS verification is always on: never pass
# --no-check-certificate, or a network attacker can substitute any payload.
download() {
    local url="$1"
    local dest="$2"

    case "$url" in
        https://*) ;;
        *)
            log "ERROR: refusing non-https URL: $url"
            return 1
            ;;
    esac

    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 --retry 2 --connect-timeout 20 -o "$dest" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$dest" "$url"
    else
        log "ERROR: Neither curl nor wget is available."
        return 1
    fi
}

fetch_url() {
    local url="$1"
    if command -v wget >/dev/null 2>&1; then
        wget -qO- "$url"
    elif command -v curl >/dev/null 2>&1; then
        curl -fsSL --proto '=https' --tlsv1.2 "$url"
    else
        return 1
    fi
}

extract_first_tag() {
    tr '{' '\n' | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
}

get_latest_version_tag() {
    local tag=""
    local enable_beta
    enable_beta=$(get_policy_value "ENABLE_BETA_UPDATES")

    # Method 1: GitHub API (Primary)
    if [ "$enable_beta" = "1" ]; then
        tag=$(fetch_url "$ALL_RELEASES_URL" | extract_first_tag || true)
    else
        tag=$(fetch_url "$LATEST_RELEASE_URL" | extract_first_tag || true)
    fi

    # Method 2: Fallback to Redirect (No API rate limits, Stable ONLY)
    if [ -z "$tag" ] && [ "$enable_beta" != "1" ]; then
        if command -v curl >/dev/null 2>&1; then
            tag=$(curl -sIL --proto '=https' --tlsv1.2 "$WEB_LATEST_URL" | grep -i "^location:" | sed -n 's|.*/tag\(s\)\?/\([^[:space:]\r]*\).*|\2|p' | tail -n 1)
        elif command -v wget >/dev/null 2>&1; then
            tag=$(wget -S --spider "$WEB_LATEST_URL" 2>&1 | grep -i "Location:" | sed -n 's|.*/tag\(s\)\?/\([^[:space:]\r]*\).*|\2|p' | tail -n 1)
        fi
    fi

    if [ -z "$tag" ]; then
        log "ERROR: Could not fetch latest version tag from GitHub."
        return 1
    fi
    tag=$(echo "$tag" | tr -d '\r')

    # The tag is interpolated into URLs and paths; never trust it blindly.
    if ! update_is_safe_tag "$tag"; then
        log "ERROR: refusing unsafe release tag: $tag"
        return 1
    fi

    echo "$tag"
}

get_prerelease_info() {
    local ver="$1"
    local pri=3
    local val=0

    if echo "$ver" | grep -q "-"; then
        if echo "$ver" | grep -iq "rc"; then
            pri=2
            val=$(echo "$ver" | sed -n 's/.*[Rr][Cc]//p' | tr -dc '0-9')
        elif echo "$ver" | grep -iq "beta"; then
            pri=1
            val=$(echo "$ver" | sed -n 's/.*[Bb][Ee][Tt][Aa]//p' | tr -dc '0-9')
        else
            pri=0
            val=$(echo "$ver" | sed 's/.*-//' | tr -dc '0-9')
        fi
    fi
    echo "${pri} ${val:-0}"
}

version_gt() {
    # Strip everything after '-' to handle rc/beta versions correctly in integer comparisons
    local v1=$(echo "$1" | sed 's/^v//' | cut -d- -f1 | tr -d '\r')
    local v2=$(echo "$2" | sed 's/^v//' | cut -d- -f1 | tr -d '\r')

    local i=1
    while [ $i -le 3 ]; do
        local p1=$(echo "$v1" | cut -d. -f$i); [ -z "$p1" ] && p1=0
        local p2=$(echo "$v2" | cut -d. -f$i); [ -z "$p2" ] && p2=0
        if [ "$p1" -gt "$p2" ]; then return 0; fi
        if [ "$p1" -lt "$p2" ]; then return 1; fi
        i=$((i+1))
    done

    # Compare pre-release priority and value
    local info1=$(get_prerelease_info "$1")
    local info2=$(get_prerelease_info "$2")

    local pri1=$(echo "$info1" | cut -d' ' -f1)
    local val1=$(echo "$info1" | cut -d' ' -f2)
    local pri2=$(echo "$info2" | cut -d' ' -f1)
    local val2=$(echo "$info2" | cut -d' ' -f2)

    if [ "$pri1" -gt "$pri2" ]; then return 0; fi
    if [ "$pri1" -lt "$pri2" ]; then return 1; fi
    if [ "$val1" -gt "$val2" ]; then return 0; fi

    return 1
}

perform_rollback() {
    local backup_dir="$1"
    log "CRITICAL: Update failed. Initiating rollback..."
    [ -d "$backup_dir" ] || { log "ERROR: Rollback failed - Backup directory missing."; return 1; }

    rm -rf "${REMOTE_DIR:?}/"*
    cp -rf "${backup_dir}/"* "$REMOTE_DIR/"
    log "Restoring original system state..."
    /bin/ash "${REMOTE_DIR}/setup.sh" || log "ERROR: Rollback setup also failed."
    log "Rollback completed. Staying on version v$SURICATA_RUNNER_VERSION."
}

cleanup_trap() {
    if [ "$UPDATE_SUCCESS" -eq 0 ] && [ -n "$UPDATE_BACKUP_DIR" ]; then
        perform_rollback "$UPDATE_BACKUP_DIR"
    fi
    if [ -n "$UPDATE_TMP_DIR" ]; then
        rm -rf "$UPDATE_TMP_DIR" "$UPDATE_BACKUP_DIR"
    fi
}

ensure_script_permissions() {
    local target_dir="$1"
    [ -d "$target_dir" ] || return 0

    find "$target_dir" -type f -name '*.sh' | while IFS= read -r script; do
        [ -f "$script" ] || continue
        if [ ! -x "$script" ]; then
            chmod 700 "$script"
            log "Repaired execute permission on $script"
        fi
    done
}

# merge_policy_conf <new_conf_path> <user_backup_path>
# Strategy: { ...newConf, ...userConf } — the new conf defines all keys
# (including freshly added ones + updated comments), then every KEY=VALUE
# from the user backup is applied on top so the user's settings win.
merge_policy_conf() {
    local new_conf="$1"
    local user_bak="$2"
    [ -f "$new_conf" ] || return 0
    [ -f "$user_bak" ] || return 0

    local merged="${new_conf}.merged"
    cp "$new_conf" "$merged"

    grep -v '^[[:space:]]*#' "$user_bak" | grep '=' | while IFS='=' read -r key value; do
        key=$(echo "$key" | tr -d ' \n\r\t')
        [ -z "$key" ] && continue
        if grep -q "^${key}=" "$merged"; then
            sed -i "s|^${key}=.*|${key}=${value}|" "$merged"
        else
            echo "${key}=${value}" >> "$merged"
        fi
    done

    mv "$merged" "$new_conf"
    # Sync back to REMOTE_DIR copy if the live conf lives elsewhere
    [ "$new_conf" != "${REMOTE_DIR}/ips-policy.conf" ] && \
        cp -f "$new_conf" "${REMOTE_DIR}/ips-policy.conf"
    log "ips-policy.conf merged: new defaults preserved, user values applied on top."
}

# Print the trust anchor to $2, or fail with an actionable message. conf/ is
# preserved across updates, so a device will not gain a key from a release:
# without this the failure would read as "public key missing" on every update.
write_trust_anchor() {
    local out="$1"
    local pem="${RUNNER_UPDATE_PUBKEY:-}"

    if [ -n "$pem" ]; then
        printf '%s\n' "$pem" > "$out"
        return 0
    fi
    if [ -s "${REMOTE_DIR}/conf/release-pub.pem" ]; then
        cp -f "${REMOTE_DIR}/conf/release-pub.pem" "$out"
        return 0
    fi

    log "ERROR: no release public key configured; add RUNNER_UPDATE_PUBKEY to ${TRUST_CONF} (or install ${REMOTE_DIR}/conf/release-pub.pem) and retry: refusing update"
    return 1
}

perform_update() {
    local tag="$1"
    local asset="${REPO_NAME}-${tag}.tar.gz"
    local release_url="${RELEASE_DOWNLOAD_URL}/${tag}"
    local archive digest="" verify_out="" extracted_root
    local conf_keep="" user_conf_bak

    UPDATE_TMP_DIR="/tmp/suricata-runner-update"
    UPDATE_BACKUP_DIR=""

    log "Initiating update to version $tag..."
    rm -rf "$UPDATE_TMP_DIR"
    mkdir -p "$UPDATE_TMP_DIR"
    archive="${UPDATE_TMP_DIR}/${asset}"

    # Set trap for emergency rollback on sudden crash
    trap cleanup_trap EXIT

    # Fetch the attested release asset, not GitHub's auto-generated
    # /archive/refs/tags tarball (which is not covered by the provenance).
    log "Downloading ${release_url}/${asset}..."
    download "${release_url}/${asset}" "$archive" || {
        log "ERROR: download failed: ${asset}"
        return 1
    }
    download "${release_url}/SHA256SUMS" "${UPDATE_TMP_DIR}/SHA256SUMS" || {
        log "ERROR: download failed: SHA256SUMS"
        return 1
    }

    if ! digest=$(update_verify_checksum "$archive" "${UPDATE_TMP_DIR}/SHA256SUMS" "$asset"); then
        log "ERROR: checksum verification failed: ${digest}"
        return 1
    fi
    log "Checksum verified (sha256 ${digest})"

    if [ -n "$PINNED_SHA256" ]; then
        if [ "$PINNED_SHA256" != "$digest" ]; then
            log "ERROR: pinned digest mismatch (expected ${PINNED_SHA256}, got ${digest}); refusing update"
            return 1
        fi
        log "Pinned digest matched"
    fi

    # The release signature is the only check the repository cannot forge: the
    # signing key never exists in the repo. Deliberately not bypassable by
    # RUNNER_UPDATE_ALLOW_UNVERIFIED.
    write_trust_anchor "${UPDATE_TMP_DIR}/release-pub.pem" || return 1
    download "${release_url}/${asset}.sig" "${UPDATE_TMP_DIR}/${asset}.sig" || {
        log "ERROR: download failed: ${asset}.sig (release signature); refusing update"
        return 1
    }
    if ! verify_out=$(update_verify_signature "$archive" "${UPDATE_TMP_DIR}/${asset}.sig" "${UPDATE_TMP_DIR}/release-pub.pem"); then
        log "ERROR: release signature verification failed: ${verify_out}"
        return 1
    fi
    log "Release signature verified (${asset})"

    if [ "$ALLOW_UNVERIFIED" = "1" ]; then
        log "WARNING: RUNNER_UPDATE_ALLOW_UNVERIFIED=1; skipping provenance verification"
    else
        download "${release_url}/${asset}.intoto.jsonl" "${UPDATE_TMP_DIR}/${asset}.intoto.jsonl" || {
            log "ERROR: download failed: ${asset}.intoto.jsonl (provenance)"
            return 1
        }
        if ! verify_out=$(update_verify_provenance "${UPDATE_TMP_DIR}/${asset}.intoto.jsonl" "$asset" "$digest" "$GITHUB_REPO"); then
            log "ERROR: provenance verification failed: ${verify_out}"
            return 1
        fi
        log "Provenance verified for ${asset}"
    fi

    log "Extracting verified archive..."
    if ! verify_out=$(update_safe_extract "$archive" "${UPDATE_TMP_DIR}/extract"); then
        log "ERROR: extraction refused: ${verify_out}"
        return 1
    fi

    extracted_root="${UPDATE_TMP_DIR}/extract/${REPO_NAME}-${tag}"
    if [ ! -d "$extracted_root" ]; then
        log "ERROR: expected archive root ${REPO_NAME}-${tag} not found"
        return 1
    fi
    if [ ! -f "${extracted_root}/setup.sh" ]; then
        log "ERROR: update payload has no setup.sh"
        return 1
    fi

    # Only back up once the artifact is known-good, so a bad download can never
    # trigger a rollback that rewrites the live tree.
    log "Creating safety backup of current version..."
    UPDATE_BACKUP_DIR="/tmp/suricata-runner-backup"
    rm -rf "$UPDATE_BACKUP_DIR"
    mkdir -p "$UPDATE_BACKUP_DIR"
    if ! cp -rf "${REMOTE_DIR}/"* "$UPDATE_BACKUP_DIR/"; then
        log "ERROR: backup failed; aborting before applying any change"
        return 1
    fi

    # --- Self-Update Check ---
    # Detect if the updater itself has changed in the downloaded version.
    # If so, replace the current script and restart using 'exec' so
    # the new logic is used for the application phase.
    local new_updater="${extracted_root}/scripts/updater.sh"
    [ ! -f "$new_updater" ] && new_updater="${extracted_root}/updater.sh"

    if [ -f "$new_updater" ] && ! cmp -s "$0" "$new_updater" 2>/dev/null; then
        log "New updater logic detected. Self-updating before proceeding..."
        cp -f "$new_updater" "$0"
        chmod 700 "$0"
        log "Restarting updater to use the latest application logic..."
        if [ -n "$ORIGINAL_ARGS" ]; then
            exec "$SELF_SHELL" "$0" $ORIGINAL_ARGS
        else
            exec "$SELF_SHELL" "$0"
        fi
    fi

    log "Applying update files..."

    # --- Stage 1: Preserve device-local state the release must not overwrite ---
    user_conf_bak="${UPDATE_TMP_DIR}/ips-policy.conf.user"
    cp "$POLICY_CONF" "$user_conf_bak" 2>/dev/null || true
    if [ -d "${REMOTE_DIR}/conf" ]; then
        conf_keep="${UPDATE_TMP_DIR}/conf.keep"
        cp -rf "${REMOTE_DIR}/conf" "$conf_keep" || {
            log "ERROR: could not preserve ${REMOTE_DIR}/conf; aborting"
            return 1
        }
    fi

    # --- Stage 2: Apply the update (overwrites repo files) ---
    # Since rules/ are gitignored, they aren't in the update archive and stay untouched.
    cp -rf "${extracted_root}/"* "$REMOTE_DIR/"

    # --- Stage 2.1: Restore preserved local state ---
    if [ -n "$conf_keep" ]; then
        rm -rf "${REMOTE_DIR}/conf"
        cp -rf "$conf_keep" "${REMOTE_DIR}/conf"
        log "Preserved local ${REMOTE_DIR}/conf (trust anchor)."
    fi

    # --- Stage 2.5: Force version in scripts/version.sh to match the tag name ---
    # This prevents version mismatch if the repo version was not bumped prior to tagging.
    local clean_version="${tag#v}"
    if [ -f "$VERSION_SCRIPT" ]; then
        sed -i "s|^SURICATA_RUNNER_VERSION=.*|SURICATA_RUNNER_VERSION=\"$clean_version\"|" "$VERSION_SCRIPT"
        log "Forced local version string in scripts/version.sh to '$clean_version' to match tag."
    fi

    # --- Stage 3: Merge ips-policy.conf (new keys kept, user values win) ---
    merge_policy_conf "$POLICY_CONF" "$user_conf_bak"

    # --- Stage 4: Ensure all shipped shell entry points remain executable ---
    ensure_script_permissions "$REMOTE_DIR"

    log "Running setup and validating update..."
    if /bin/ash "${REMOTE_DIR}/setup.sh"; then
        log "Update to $tag verified and completed successfully (sha256 ${digest})."
        UPDATE_SUCCESS=1
        return 0
    else
        return 1
    fi
}

# Auto-update is only as good as the cron entry that runs it, and a missing
# entry fails silently: the device just never checks again. The runner installs
# the entry as "runner.sh update".
warn_if_auto_update_unscheduled() {
    local cron_file
    [ "$(get_policy_value "ENABLE_AUTO_UPDATE")" = "1" ] || return 0
    cron_file="${CRON_FILE:-/etc/crontabs/root}"
    if [ ! -f "$cron_file" ] || ! grep -qF "runner.sh update" "$cron_file" 2>/dev/null; then
        log "WARNING: auto-update is enabled but no cron entry runs runner.sh update; run setup.sh to install it"
    fi
}

# Reports the three things that fail silently: which version is installed,
# whether anything actually runs this script, and whether a key exists to
# verify a release with. Exits non-zero when one of them is wrong.
report_status() {
    local status=0
    local cron_file

    echo "version: v$SURICATA_RUNNER_VERSION"

    if [ "$(get_policy_value "ENABLE_AUTO_UPDATE")" = "1" ]; then
        cron_file="${CRON_FILE:-/etc/crontabs/root}"
        if [ -f "$cron_file" ] && grep -qF "runner.sh update" "$cron_file" 2>/dev/null; then
            echo "auto-update: enabled; cron entry present"
        else
            echo "auto-update: enabled; NO CRON ENTRY (run setup.sh)"
            status=1
        fi
    else
        echo "auto-update: disabled"
    fi

    if [ -n "${RUNNER_UPDATE_PUBKEY:-}" ]; then
        if printf '%s\n' "$RUNNER_UPDATE_PUBKEY" | openssl pkey -pubin -noout >/dev/null 2>&1; then
            echo "trust anchor: present and parses"
        else
            echo "trust anchor: present but NOT a valid public key"
            status=1
        fi
    else
        echo "trust anchor: MISSING (add RUNNER_UPDATE_PUBKEY to ${TRUST_CONF})"
        status=1
    fi

    echo "last log: $(tail -n 1 "$LOG_FILE" 2>/dev/null || echo 'none')"
    return "$status"
}

check_and_update() {
    local force="${1:-0}"
    local latest_tag
    warn_if_auto_update_unscheduled
    latest_tag=$(get_latest_version_tag) || return 1

    if version_gt "$latest_tag" "$SURICATA_RUNNER_VERSION" || [ "$force" = "1" ]; then
        [ "$force" = "1" ] && log "Force update requested." || log "New version available: $latest_tag"
        perform_update "$latest_tag"
    else
        log "No updates found."
    fi
}

cmd="${1:-check}"
case "$cmd" in
    check) check_and_update 0 ;;
    force) check_and_update 1 ;;
    status) report_status ;;
    *) echo "Usage: $0 {check|force|status}"; exit 1 ;;
esac

} # End of buffered block

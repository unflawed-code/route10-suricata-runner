#!/bin/ash
set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(dirname "$SELF_DIR")"

assert_contains() {
    local file="$1"
    local pattern="$2"
    local label="$3"

    if grep -Fq "$pattern" "$file"; then
        echo "PASS: $label"
    else
        echo "FAIL: $label"
        exit 1
    fi
}

assert_not_contains() {
    local file="$1"
    local pattern="$2"
    local label="$3"

    if grep -Fq "$pattern" "$file"; then
        echo "FAIL: $label"
        exit 1
    else
        echo "PASS: $label"
    fi
}

assert_contains "${ROOT_DIR}/scripts/boot-prune.sh" '. "$STREAM_FIX_HELPER"' "boot-prune sources shared stream fix helper"
assert_contains "${ROOT_DIR}/scripts/boot-prune.sh" '. "$RUNTIME_COMMON_HELPER"' "boot-prune sources shared runtime helper"
assert_contains "${ROOT_DIR}/scripts/post-update-prune.sh" '. "$RUNTIME_COMMON_HELPER"' "post-update-prune sources shared runtime helper"
assert_contains "${ROOT_DIR}/setup.sh" '. "$RUNTIME_COMMON_HELPER"' "setup sources shared runtime helper"
assert_contains "${ROOT_DIR}/scripts/start.sh" '. "$RUNTIME_COMMON_HELPER"' "start sources shared runtime helper"
# The boot wrapper must repair the crontab before its fast-path exits, otherwise
# a boot where Suricata or boot-prune is already running never restores cron
after_cron_repair="$(grep -n 'ensure_suricata_update_cron' "${ROOT_DIR}/scripts/start.sh" | head -n 1 | cut -d: -f1)"
after_fast_path="$(grep -n 'pgrep -f "Suricata-Main"' "${ROOT_DIR}/scripts/start.sh" | head -n 1 | cut -d: -f1)"
if [ -n "$after_cron_repair" ] && [ -n "$after_fast_path" ] && [ "$after_cron_repair" -lt "$after_fast_path" ]; then
    echo "PASS: start repairs cron before the fast-path exits"
else
    echo "FAIL: start repairs cron before the fast-path exits"
    exit 1
fi
assert_contains "${ROOT_DIR}/scripts/runtime-common.sh" 'ensure_runner_update_cron() {' "cron helpers live in the shared runtime helper"
assert_not_contains "${ROOT_DIR}/setup.sh" 'ensure_runner_update_cron() {' "setup does not redefine cron helpers"
assert_not_contains "${ROOT_DIR}/scripts/start.sh" 'ensure_suricata_update_cron() {' "start does not redefine cron helpers"
assert_not_contains "${ROOT_DIR}/scripts/boot-prune.sh" 'ensure_runner_update_cron() {' "boot-prune does not redefine cron helpers"
[ -f "${ROOT_DIR}/scripts/runtime-common.sh" ] || { echo "FAIL: shared runtime helper is missing"; exit 1; }
assert_contains "${ROOT_DIR}/runner.sh" 'run_setup() {' "runner defines the setup command"
assert_contains "${ROOT_DIR}/runner.sh" 'run_setup "$@"' "runner dispatches the setup command"
assert_contains "${ROOT_DIR}/scripts/post-update-prune.sh" '. "$STREAM_FIX_HELPER"' "post-update-prune sources shared stream fix helper"
assert_not_contains "${ROOT_DIR}/scripts/stream-fix.sh" 'oob-limit-policy: ignore' "stream-fix avoids invalid oob-limit-policy value"
assert_contains "${ROOT_DIR}/scripts/boot-prune.sh" 'prepare_inline_runtime "$ENABLE_STATS"' "boot-prune prepares inline runtime before start"
assert_contains "${ROOT_DIR}/scripts/post-update-prune.sh" 'prepare_inline_runtime "$ENABLE_STATS"' "post-update-prune prepares inline runtime before restart"
assert_contains "${ROOT_DIR}/scripts/post-update-prune.sh" 'ENABLE_NDPI_SECURITY' "post-update-prune loads ENABLE_NDPI_SECURITY"
assert_contains "${ROOT_DIR}/scripts/post-update-prune.sh" 'route10-ndpi-security.rules' "post-update-prune manages ndpi security rules"
# Documentation is untracked in some checkouts, so only assert on the local doc
# when it is present instead of passing vacuously on a missing file.
if [ -f "${ROOT_DIR}/INLINE_IPS_STABILITY_FIX.md" ]; then
    assert_not_contains "${ROOT_DIR}/INLINE_IPS_STABILITY_FIX.md" 'single NFQUEUE thread' "inline stability doc no longer claims a single queue rollout"
fi

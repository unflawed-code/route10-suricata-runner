#!/bin/ash
# Hermetic checks for the update verification library. Needs no network: it
# builds its own archives, checksums and key pair, then exercises the same
# helpers scripts/updater.sh runs on the router.

set -eu

SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(dirname "$SELF_DIR")"

PASS=0
FAIL=0

ok() {
    PASS=$((PASS + 1))
    echo "PASS: $1"
}

no() {
    FAIL=$((FAIL + 1))
    echo "FAIL: $1"
}

# expect_fail <label> <command...>
expect_fail() {
    local label="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        no "$label"
    else
        ok "$label"
    fi
}

expect_ok() {
    local label="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        ok "$label"
    else
        no "$label"
    fi
}

command -v openssl >/dev/null 2>&1 || { echo "FAIL: openssl is required" >&2; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "FAIL: tar is required" >&2; exit 1; }

# update-verify.sh locates the vendored verifier through REMOTE_DIR.
REMOTE_DIR="$ROOT_DIR"
export REMOTE_DIR
. "$ROOT_DIR/lib/update-verify.sh"

WORK="$(mktemp -d 2>/dev/null || echo "/tmp/r10-verify-test.$$")"
mkdir -p "$WORK"
trap 'rm -rf "$WORK"' EXIT INT TERM

# --- Tag validation ---
expect_ok "accepts a plain version tag" update_is_safe_tag v3.4.2
expect_ok "accepts a prerelease tag" update_is_safe_tag v3.4.2-rc1
expect_fail "rejects a tag without the v prefix" update_is_safe_tag 3.4.2
expect_fail "rejects a tag with shell metacharacters" update_is_safe_tag 'v1.2.3;reboot'
expect_fail "rejects an empty tag" update_is_safe_tag ""

# --- Checksums ---
ASSET="route10-suricata-runner-v9.9.9.tar.gz"
printf 'release payload\n' > "$WORK/$ASSET"
( cd "$WORK" && sha256sum "$ASSET" > SHA256SUMS )

digest="$(update_verify_checksum "$WORK/$ASSET" "$WORK/SHA256SUMS" "$ASSET" 2>/dev/null || true)"
[ -n "$digest" ] && ok "checksum verifies and returns the digest" || no "checksum verifies and returns the digest"

printf 'tampered payload\n' > "$WORK/$ASSET"
expect_fail "tampered artifact fails the checksum" update_verify_checksum "$WORK/$ASSET" "$WORK/SHA256SUMS" "$ASSET"

printf 'release payload\n' > "$WORK/$ASSET"
printf 'deadbeef  other-asset.tar.gz\n' > "$WORK/SHA256SUMS"
expect_fail "artifact missing from SHA256SUMS is refused" update_verify_checksum "$WORK/$ASSET" "$WORK/SHA256SUMS" "$ASSET"

( cd "$WORK" && sha256sum "$ASSET" > SHA256SUMS )

# --- Detached signature ---
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/signing-key.pem" >/dev/null 2>&1
openssl pkey -in "$WORK/signing-key.pem" -pubout -out "$WORK/release-pub.pem" >/dev/null 2>&1
openssl dgst -sha256 -sign "$WORK/signing-key.pem" -out "$WORK/$ASSET.sig" "$WORK/$ASSET"

expect_ok "valid signature verifies" update_verify_signature "$WORK/$ASSET" "$WORK/$ASSET.sig" "$WORK/release-pub.pem"

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$WORK/other-key.pem" >/dev/null 2>&1
openssl pkey -in "$WORK/other-key.pem" -pubout -out "$WORK/other-pub.pem" >/dev/null 2>&1
expect_fail "signature from another key is refused" update_verify_signature "$WORK/$ASSET" "$WORK/$ASSET.sig" "$WORK/other-pub.pem"

cp "$WORK/$ASSET" "$WORK/$ASSET.orig"
printf 'modified after signing\n' >> "$WORK/$ASSET"
expect_fail "artifact modified after signing is refused" update_verify_signature "$WORK/$ASSET" "$WORK/$ASSET.sig" "$WORK/release-pub.pem"
mv "$WORK/$ASSET.orig" "$WORK/$ASSET"

: > "$WORK/empty.sig"
expect_fail "missing signature is refused" update_verify_signature "$WORK/$ASSET" "$WORK/empty.sig" "$WORK/release-pub.pem"
expect_fail "missing artifact is refused" update_verify_signature "$WORK/absent.tar.gz" "$WORK/$ASSET.sig" "$WORK/release-pub.pem"

# --- Safe extraction ---
mkdir -p "$WORK/good/pkg"
printf '#!/bin/ash\n' > "$WORK/good/pkg/setup.sh"
( cd "$WORK/good" && tar -czf "$WORK/good.tar.gz" pkg )
expect_ok "clean archive extracts" update_safe_extract "$WORK/good.tar.gz" "$WORK/dest-good"
[ -f "$WORK/dest-good/pkg/setup.sh" ] && ok "extracted files are present" || no "extracted files are present"

printf 'outside\n' > "$WORK/outside.txt"
if tar -czf "$WORK/traversal.tar.gz" -C "$WORK" --transform 's|^outside.txt$|../outside.txt|' outside.txt 2>/dev/null; then
    expect_fail "parent-directory path is refused" update_safe_extract "$WORK/traversal.tar.gz" "$WORK/dest-traversal"
else
    echo "SKIP: tar lacks --transform; parent-directory case not covered"
fi

mkdir -p "$WORK/link-src"
ln -s /etc/passwd "$WORK/link-src/passwd" 2>/dev/null || true
if [ -L "$WORK/link-src/passwd" ]; then
    ( cd "$WORK/link-src" && tar -czf "$WORK/symlink.tar.gz" passwd )
    expect_fail "archive with symlinks is refused" update_safe_extract "$WORK/symlink.tar.gz" "$WORK/dest-symlink"
else
    echo "SKIP: cannot create symlinks here; symlink case not covered"
fi

printf 'not a tar.gz\n' > "$WORK/broken.tar.gz"
expect_fail "non-tar payload is refused" update_safe_extract "$WORK/broken.tar.gz" "$WORK/dest-broken"

echo
echo "Passed: $PASS  Failed: $FAIL"
[ "$FAIL" -eq 0 ]

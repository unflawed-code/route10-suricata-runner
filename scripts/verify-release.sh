#!/bin/sh
# Verify a published release the way an auditor would: checksum, the detached
# signature against the same conf/trust.conf anchor the routers use, the SLSA
# provenance (slsa-verifier) and the Sigstore bundle (cosign, which also checks
# the Rekor inclusion proof).
#
#   ./scripts/verify-release.sh v3.5.1
#
# Needs gh and openssl, plus the slsa-verifier and cosign binaries. Point at
# local copies with:
#
#   SLSA_VERIFIER=/path/to/slsa-verifier COSIGN=/path/to/cosign \
#     ./scripts/verify-release.sh v3.5.1

set -eu

REPO="${GITHUB_REPO:-unflawed-code/route10-suricata-runner}"
OIDC_ISSUER="https://token.actions.githubusercontent.com"

die() {
    echo "ERROR: $*" >&2
    exit 1
}

say() {
    printf '%s\n' "$*"
}

tag="${1:-}"
[ -n "$tag" ] || {
    echo "Usage: $0 <tag>   (e.g. v3.5.1)" >&2
    exit 1
}
case "$tag" in
    v*) ;;
    *) die "expected a release tag starting with 'v', got: $tag" ;;
esac

root="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$root/conf/trust.conf" ] || die "missing $root/conf/trust.conf (run from the repository)"
[ -f "$root/lib/vendor/route10-signature.sh" ] || die "missing vendored signature verifier"

command -v gh >/dev/null 2>&1 || command -v curl >/dev/null 2>&1 || die "gh or curl is required to download the release assets"
command -v openssl >/dev/null 2>&1 || die "openssl is required"

slsa_verifier="${SLSA_VERIFIER:-slsa-verifier}"
cosign_bin="${COSIGN:-cosign}"
command -v "$slsa_verifier" >/dev/null 2>&1 || die "slsa-verifier not found (set SLSA_VERIFIER)"
command -v "$cosign_bin" >/dev/null 2>&1 || die "cosign not found (set COSIGN)"

# The signing identity must be the generator the workflow pins, otherwise a
# different (valid) generator could attest to this artifact.
generator_version="${SLSA_GENERATOR_VERSION:-}"
if [ -z "$generator_version" ] && [ -f "$root/.github/workflows/release-provenance.yml" ]; then
    generator_version="$(sed -n 's|.*generator_generic_slsa3\.yml@\(v[0-9][0-9.]*\).*|\1|p' \
        "$root/.github/workflows/release-provenance.yml" | head -n 1)"
fi
[ -n "$generator_version" ] || die "cannot read the generator pin from the workflow; set SLSA_GENERATOR_VERSION"
identity="https://github.com/slsa-framework/slsa-github-generator/.github/workflows/generator_generic_slsa3.yml@refs/tags/${generator_version}"

archive="${REPO##*/}-${tag}.tar.gz"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading ${archive} assets from ${REPO} ${tag}..."
if command -v gh >/dev/null 2>&1; then
    gh release download "$tag" --repo "$REPO" --dir "$tmp" \
        --pattern "$archive" \
        --pattern "${archive}.sig" \
        --pattern "${archive}.intoto.jsonl" \
        --pattern "SHA256SUMS" || die "could not download release assets"
else
    base="https://github.com/${REPO}/releases/download/${tag}"
    for asset in "$archive" "${archive}.sig" "${archive}.intoto.jsonl" "SHA256SUMS"; do
        curl -fsSL -o "${tmp}/${asset}" "${base}/${asset}" || die "could not download ${asset}"
    done
fi

say ""
say "== Checksum =="
(cd "$tmp" && sha256sum -c SHA256SUMS) || die "checksum verification failed"
digest="$(cd "$tmp" && sha256sum "$archive" | cut -d' ' -f1)"

say ""
say "== Detached signature (the check routers run) =="
pubkey="$tmp/release-pub.pem"
sed -n '/-----BEGIN PUBLIC KEY-----/,/-----END PUBLIC KEY-----/p' "$root/conf/trust.conf" \
    | sed 's/^.*-----BEGIN PUBLIC KEY-----/-----BEGIN PUBLIC KEY-----/; s/-----END PUBLIC KEY-----.*$/-----END PUBLIC KEY-----/' \
    > "$pubkey"
[ -s "$pubkey" ] || die "no public key found in conf/trust.conf"
# shellcheck disable=SC1090
. "$root/lib/vendor/route10-signature.sh"
update_verify_signature "$tmp/$archive" "${tmp}/${archive}.sig" "$pubkey" \
    || die "signature does not verify against conf/trust.conf"

say ""
say "== SLSA provenance =="
"$slsa_verifier" verify-artifact "$tmp/$archive" \
    --provenance-path "${tmp}/${archive}.intoto.jsonl" \
    --source-uri "github.com/${REPO}" \
    --source-tag "$tag" || die "provenance verification failed"

say ""
say "== Sigstore attestation (identity + Rekor inclusion) =="
"$cosign_bin" verify-blob-attestation \
    --bundle "${tmp}/${archive}.intoto.jsonl" \
    --type slsaprovenance \
    --certificate-identity "$identity" \
    --certificate-oidc-issuer "$OIDC_ISSUER" \
    "$tmp/$archive" || die "attestation verification failed"

say ""
say "Verified ${archive}"
say "  sha256    ${digest}"
say "  identity  ${identity}"

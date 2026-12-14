#!/bin/sh
# Verify the official release bundle before Helm render/install or a registry mirror.
set -eu
[ "$#" -eq 1 ] || { echo 'Usage: verify-release.sh RELEASE_ASSET_DIRECTORY' >&2; exit 2; }
cd "$1"
[ -f SHA256SUMS ] && [ -f SHA256SUMS.bundle.json ] || { echo 'RELEASE_ASSET_MISSING' >&2; exit 1; }
command -v cosign >/dev/null 2>&1 || { echo 'RELEASE_COSIGN_REQUIRED' >&2; exit 1; }
identity=${CREMORE_RELEASE_CERT_IDENTITY:-}
issuer=${CREMORE_RELEASE_CERT_ISSUER:-https://token.actions.githubusercontent.com}
if [ -n "$identity" ]; then
    cosign verify-blob SHA256SUMS --bundle SHA256SUMS.bundle.json \
        --certificate-identity "$identity" --certificate-oidc-issuer "$issuer" >/dev/null
else
    cosign verify-blob SHA256SUMS --bundle SHA256SUMS.bundle.json \
        --certificate-identity-regexp '^https://github.com/y4rvin/CreMore-Scanner/\.github/workflows/release\.yml@refs/heads/main$' \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null
fi
if command -v sha256sum >/dev/null 2>&1; then
    sha256sum --check --strict --status SHA256SUMS || { echo 'RELEASE_CHECKSUM_INVALID' >&2; exit 1; }
else
    shasum -a 256 -c SHA256SUMS >/dev/null || { echo 'RELEASE_CHECKSUM_INVALID' >&2; exit 1; }
fi
for file in compose.release.yml release-images.json helm-values.release.yaml cremore-*.tgz; do
    [ -f "$file" ] || { echo 'RELEASE_ASSET_MISSING' >&2; exit 1; }
done
echo RELEASE_ASSETS_VERIFIED

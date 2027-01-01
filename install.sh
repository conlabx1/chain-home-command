#!/usr/bin/env bash
set -euo pipefail

fail() { printf 'chain-home: %s\n' "$*" >&2; exit 1; }

prefix=${CHAIN_HOME_INSTALL_DIR:-"$HOME/.local/bin"}
version=latest
require_attestation=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix|--version)
            [[ $# -ge 2 && -n $2 && $2 != --* ]] || fail "missing value for $1"
            if [[ $1 == --prefix ]]; then prefix=$2; else version=$2; fi
            shift 2
            ;;
        --require-attestation)
            require_attestation=1
            shift
            ;;
        --help|-h)
            printf 'Usage: bash install.sh [--version latest|vX.Y.Z] [--prefix BIN_DIR] [--require-attestation]\n'
            exit 0
            ;;
        *) fail "unknown option: $1" ;;
    esac
done

releases=https://github.com/conlabx1/chain-home-command/releases
if [[ $version == latest ]]; then
    download=$releases/latest/download
else
    version=${version#v}
    [[ $version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || fail "expected version X.Y.Z"
    download=$releases/download/v$version
fi

case "$(uname -m)" in
    x86_64|amd64) arch=x86_64 ;;
    arm64|aarch64) arch=aarch64 ;;
    *) fail "unsupported CPU architecture" ;;
esac
case "$(uname -s)" in
    Darwin) target=$arch-apple-darwin ;;
    Linux) target=$arch-unknown-linux-gnu ;;
    *) fail "supported platforms are macOS and GNU/Linux" ;;
esac
asset=chain-home-$target.tar.gz

tmp=$(mktemp -d "${TMPDIR:-/tmp}/chain-home.XXXXXXXX")
pending=
cleanup() {
    rm -rf -- "$tmp"
    if [[ -n $pending ]]; then rm -f -- "$pending"; fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for name in "$asset" SHA256SUMS.txt; do
    curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 120 \
        --output "$tmp/$name" "$download/$name"
done

if command -v gh >/dev/null 2>&1 && gh attestation verify --help >/dev/null 2>&1; then
    for name in "$asset" SHA256SUMS.txt; do
        att_err=
        if ! att_err=$(gh attestation verify "$tmp/$name" \
            --repo conlabx1/chain-home-command \
            --signer-workflow conlabx1/chain-home-command/.github/workflows/release.yml \
            --deny-self-hosted-runners 2>&1); then
            if [[ $require_attestation -eq 0 ]] && printf '%s' "$att_err" | grep -Eiq 'gh auth login|not logged in|authentication|unauthenticated|401|no such host|connection refused|timed out|i/o timeout|network is unreachable|offline|could not resolve|temporary failure in name resolution|service unavailable|dial tcp'; then
                printf 'chain-home: warning: gh attestation verify skipped (unauthenticated or offline); proceeding with SHA-256 verification only\n' >&2
                break
            fi
            if [[ -n $att_err ]]; then
                printf '%s\n' "$att_err" >&2
            fi
            fail "attestation verification failed for $name"
        fi
    done
elif [[ $require_attestation -eq 1 ]]; then
    fail "gh CLI with attestation support is required for --require-attestation"
else
    printf 'chain-home: warning: gh attestation verify unavailable; proceeding with SHA-256 verification only\n' >&2
fi

expected=$(awk -v asset="$asset" '{sub(/\r$/, ""); sub(/^\*/, "", $2)} NF == 2 && $2 == asset {print tolower($1)}' "$tmp/SHA256SUMS.txt")
[[ $expected =~ ^[0-9a-f]{64}$ ]] || fail "expected one SHA-256 entry for $asset"
if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum < "$tmp/$asset")
elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 < "$tmp/$asset")
else
    fail "install sha256sum or shasum"
fi
[[ ${actual%% *} == "$expected" ]] || fail "SHA-256 mismatch for $asset"

mkdir -p -- "$prefix"
[[ ! -d "$prefix/chain-home" ]] || fail "destination is a directory"
pending=$(mktemp "$prefix/.chain-home.XXXXXXXX")
tar -xzOf "$tmp/$asset" chain-home > "$pending"
[[ -s $pending ]] || fail "empty executable in $asset"
chmod 755 "$pending"
mv -f -- "$pending" "$prefix/chain-home"
pending=
printf 'Installed %s/chain-home\n' "$prefix"

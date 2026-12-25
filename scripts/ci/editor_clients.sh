#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail

# Fetch the stock clients that the editor and agent plugin journeys drive:
# VSCodium, vsce, IntelliJ IDEA Community, the JFrog CLI and Codex. Each archive is
# checked against the SHA-256 its publisher lists before it is unpacked. vsce
# comes from its lockfile without package scripts or optional binaries.
if test "${GITHUB_ACTIONS:-}" != true || test "${RUNNER_ENVIRONMENT:-}" != github-hosted; then
  echo 'These clients are installed only on an isolated GitHub-hosted runner.' >&2
  exit 1
fi
: "${GITHUB_ENV:?Run this script in GitHub Actions}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
clients="$root/.cache/cratectl-editor-clients"
architecture="$(dpkg --print-architecture)"
case "$architecture" in
  amd64)
    codium_arch=x64
    codium_sha=ca1895aa040bd91a09c709d79eac7862d8c1aa0237fdc25b503deeb8bcd87efd
    idea_archive=ideaIC-2025.2.6.6.tar.gz
    idea_sha=9960135b67e0f03d3260af4a5ac99e8929f29d5dfef56b2438e3ba3655e52504
    jf_sha=7d9fcfd1d21d779cf18e96a0ae97706c6d15808ff79a8fa1b91f046d0fd419ca
    codex_name=codex-x86_64-unknown-linux-musl
    codex_sha=5e71d014a798f154f0bf569f7b3b580b6506ddc3981fadbe8c7947c9bb8ea008
    ;;
  arm64)
    codium_arch=arm64
    codium_sha=9f270ae242561812acd02be9cf5c13c848da359b356327adfe44b815a9532309
    idea_archive=ideaIC-2025.2.6.6-aarch64.tar.gz
    idea_sha=9fa1fd27d2a3d18a19c75f982d1646640bdb397b9613363a1db75d6a22fe4897
    jf_sha=1858ad5e2acfcaecb5da5b5f623cd667b85cce33b59181d60384dc5f42908351
    codex_name=codex-aarch64-unknown-linux-musl
    codex_sha=4ed8e88d543f90fb5d695303f739f3ec50a515cf1d8cf04f6c24e3d5c9b7409c
    ;;
  *) printf 'Unsupported CI architecture: %s\n' "$architecture" >&2; exit 1 ;;
esac

# VSCodium's command line loads the same shared libraries as its window. Name
# them here, because the two runner images do not carry the same set.
sudo apt-get update --quiet
sudo apt-get install --yes --quiet --no-install-recommends libasound2t64 libatk-bridge2.0-0t64 \
  libcairo2 libcups2t64 libdbus-1-3 libgbm1 libgtk-3-0t64 libnss3 libpango-1.0-0 libxcomposite1 \
  libxdamage1 libxfixes3 libxkbcommon0 libxkbfile1 libxrandr2

umask 077
mkdir -p "$root/.cache"
# A previous set must not be mixed with this one.
mkdir "$clients"

fetch() { # file, URL, SHA-256, largest size in bytes
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-redirs 5 \
    --connect-timeout 15 --max-time 900 --max-filesize "$4" \
    --proto '=https' --proto-redir '=https' --output "$1" "$2"
  printf '%s  %s\n' "$3" "$1" | sha256sum --check --status
}

codium_archive="VSCodium-linux-$codium_arch-1.143.17232.tar.gz"
fetch "$clients/$codium_archive" "https://github.com/VSCodium/vscodium/releases/download/1.143.17232/$codium_archive" "$codium_sha" 260000000
mkdir "$clients/codium"
tar -xzf "$clients/$codium_archive" -C "$clients/codium" --no-same-owner
rm "$clients/$codium_archive"

fetch "$clients/$idea_archive" "https://download.jetbrains.com/idea/$idea_archive" "$idea_sha" 1300000000
mkdir "$clients/idea"
tar -xzf "$clients/$idea_archive" -C "$clients/idea" --no-same-owner --strip-components=1
rm "$clients/$idea_archive"

fetch "$clients/jf" "https://releases.jfrog.io/artifactory/jfrog-cli/v2-jf/2.121.0/jfrog-cli-linux-$architecture/jf" "$jf_sha" 90000000
chmod 700 "$clients/jf"

# The Codex archive holds one program, which is named after its platform.
fetch "$clients/codex.tar.gz" "https://github.com/openai/codex/releases/download/rust-v0.180.0/$codex_name.tar.gz" "$codex_sha" 200000000
tar -xzf "$clients/codex.tar.gz" -C "$clients" --no-same-owner "$codex_name"
mv "$clients/$codex_name" "$clients/codex-cli"
chmod 700 "$clients/codex-cli"
rm "$clients/codex.tar.gz"

mkdir "$clients/vsce"
cp "$root/scripts/ci/vsce/package.json" "$root/scripts/ci/vsce/package-lock.json" "$clients/vsce/"
NPM_CONFIG_USERCONFIG=/dev/null npm ci --prefix "$clients/vsce" --ignore-scripts --omit=optional --no-audit --no-fund

{
  printf 'CRATECTL_CODIUM=%s\n' "$clients/codium/bin/codium"
  printf 'CRATECTL_VSCE=%s\n' "$clients/vsce/node_modules/.bin/vsce"
  printf 'CRATECTL_IDEA_HOME=%s\n' "$clients/idea"
  printf 'CRATECTL_JFROG=%s\n' "$clients/jf"
  printf 'CRATECTL_CODEX=%s\n' "$clients/codex-cli"
} >> "$GITHUB_ENV"

# Name every client's release once, for the log that the campaign retains.
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
printf 'PASS: VSCodium %s\n' "$("$clients/codium/bin/codium" --user-data-dir "$scratch/codium" --version | tr '\n' ' ')"
printf 'PASS: vsce %s\n' "$("$clients/vsce/node_modules/.bin/vsce" --version)"
printf 'PASS: IntelliJ %s\n' "$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["productCode"], d["version"], d["buildNumber"])' "$clients/idea/product-info.json")"
printf 'PASS: %s\n' "$(JFROG_CLI_HOME_DIR="$scratch/jf" JFROG_CLI_REPORT_USAGE=false JFROG_CLI_AVOID_NEW_VERSION_WARNING=true "$clients/jf" --version)"
mkdir "$scratch/codex"
printf 'PASS: %s\n' "$(HOME="$scratch" CODEX_HOME="$scratch/codex" "$clients/codex-cli" --version 2>/dev/null)"

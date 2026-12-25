#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Build both Linux candidates, scan them offline for known vulnerabilities and
# attest and verify SLSA provenance with pinned stock tools. GitHub-hosted only.
set -euo pipefail
if test "${GITHUB_ACTIONS:-}" != true || test "${RUNNER_ENVIRONMENT:-}" != github-hosted; then
  echo 'This qualification requires an isolated GitHub-hosted runner.' >&2
  exit 1
fi
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) echo 'unsupported runner' >&2; exit 1 ;; esac
tools="$root/.cache/assurance-tools"
mkdir -p "$tools"
fetch() { # name url amd64-sha arm64-sha
  local sha="$3"; test "$arch" = arm64 && sha="$4"
  curl --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-filesize 268435456 --output "$tools/$1" "$2"
  printf '%s  %s\n' "$sha" "$tools/$1" | sha256sum --check --status
  chmod 755 "$tools/$1"
}
fetch cosign "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-$arch" \
  318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334
fetch osv-scanner "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_$arch" \
  fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81
fetch syft.tar.gz "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_$arch.tar.gz" \
  ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b 8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
tar -xzf "$tools/syft.tar.gz" -C "$tools" syft
case "$arch" in amd64) trivy_asset=Linux-64bit ;; arm64) trivy_asset=Linux-ARM64 ;; esac
fetch trivy.tar.gz "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_$trivy_asset.tar.gz" \
  c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595
tar -xzf "$tools/trivy.tar.gz" -C "$tools" trivy
# The OSV Go database changes daily; its digest is recorded in the report.
curl --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --max-filesize 268435456 \
  --output "$tools/osv-go.zip" https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip
python3 scripts/package_linux.py
candidate="$(git rev-parse HEAD)"
python3 -I scripts/linux_candidate_attest.py --candidate-dir ".cache/cratectl-linux-candidates/$candidate" --candidate "$candidate" \
  --syft "$tools/syft" --osv-scanner "$tools/osv-scanner" --osv-go-db "$tools/osv-go.zip" --cosign "$tools/cosign" \
  --output .cache/ci-candidate-assurance.json
python3 - <<'CHECK'
import json
report = json.load(open('.cache/ci-candidate-assurance.json'))
assert report['positive_control_findings'] > 0, 'scan control'
for archive in report['archives']:
    assert archive['provenance_verified'] and archive['tampered_archive_refused'], archive['archive']
    for finding in archive['findings']:
        print('finding', archive['archive'], finding['id'], finding['package'], finding['version'], finding['max_severity'])
    assert not archive['findings'], 'known vulnerabilities in ' + archive['archive']
print('PASS: candidate scan clean with positive control; provenance attested and verified; tampered archives refused')
CHECK
# The images that the evaluation, the chart and the offline media run.
mkdir -p .cache/go/bin
test -e .cache/go/bin/go || ln -s "$(command -v go)" .cache/go/bin/go
python3 scripts/image_scan.py --trivy "$tools/trivy" --output .cache/ci-image-scan.json

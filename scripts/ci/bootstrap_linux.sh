#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail

if test "${GITHUB_ACTIONS:-}" != true || test "${RUNNER_ENVIRONMENT:-}" != github-hosted; then
  echo 'This bootstrap requires an isolated GitHub-hosted runner.' >&2
  exit 1
fi
: "${CRATECTL_CI_POSTGRES_CONTAINER_ID:?Pass the owned workflow service container ID}"
if [[ ! "$CRATECTL_CI_POSTGRES_CONTAINER_ID" =~ ^[a-f0-9]{64}$ ]]; then
  echo 'The CI PostgreSQL service container identity is invalid.' >&2
  exit 1
fi

# Run only in an isolated GitHub-hosted Linux runner. The fixed paths are the
# existing native qualification tools' paths; all downloaded bytes are checked.
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
docker inspect --type container --format '{{json .NetworkSettings.Ports}}' "$CRATECTL_CI_POSTGRES_CONTAINER_ID" | python3 scripts/ci/check_postgres_binding.py
server_version="$(docker exec "$CRATECTL_CI_POSTGRES_CONTAINER_ID" psql -X -At -v ON_ERROR_STOP=1 \
  -U cratectl_owner -d cratectl -c 'SHOW server_version_num')"
if test "$server_version" != 160016; then
  echo 'The CI PostgreSQL server differs from the pinned 16.16 patch release.' >&2
  exit 1
fi
echo 'PASS: live PostgreSQL server_version_num is 160016'
# These fixed service ports must not be chosen as automatic outbound client
# ports while a fixture listener is between lifetimes. Preserve inherited
# reservations and prove the kernel behavior in fresh child namespaces first.
sudo -n --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT,RUNNER_OS,CRATECTL_CI_POSTGRES_CONTAINER_ID python3 scripts/ci/prepare_owned_ports.py
client_set="${CRATECTL_CI_CLIENT_SET:-all}"
case "$client_set" in all|oci|jvm|go|upgrades|conda|identity|editors) ;; *) echo 'Unknown CI client set' >&2; exit 1 ;; esac
architecture="$(dpkg --print-architecture)"
umask 077
mkdir -p .cache/go/bin .cache/clients/bin .cache/bin .private
chmod 700 .private
ln -s "$(command -v go)" .cache/go/bin/go
ln -s "$(command -v python)" .cache/clients/bin/python
if test "$client_set" = all || test "$client_set" = jvm; then
  mkdir -p .cache/jdk-21.0.13+9/Contents
  ln -s "$JAVA_HOME" .cache/jdk-21.0.13+9/Contents/Home
fi
# The console's journey of a hold on images pushes them with ORAS too.
if test "$client_set" = all || test "$client_set" = upgrades || test "$client_set" = identity; then
  case "$architecture" in
    amd64) oras_sha=66fb0ad7206f3f6fa77ed5b552049d364ccf4b50b1684554f731f76302b52ca0 ;;
    arm64) oras_sha=b84269e78dfc2d5329a4aab373da3200de95e6c138338cf6c66c10c0a3f248c1 ;;
    *) printf 'Unsupported CI architecture: %s\n' "$architecture" >&2; exit 1 ;;
  esac
  oras_archive="oras_1.3.6_linux_${architecture}.tar.gz"
  python3 scripts/ci/fetch_archive.py --archive "$oras_archive" --url "https://github.com/oras-project/oras/releases/download/v1.3.6/$oras_archive" --sha256 "$oras_sha" --max-bytes 33554432
  printf '%s  %s\n' "$oras_sha" ".cache/$oras_archive" | sha256sum --check --status
  tar -xzf ".cache/$oras_archive" -C .cache/bin oras
  chmod 755 .cache/bin/oras
fi
if test "$client_set" = all; then
  # Replication journeys use the same digest-pinned stock micromamba as the
  # Conda workflows (ADR 0109).
  case "$architecture" in
    amd64) mamba_package=linux-64; mamba_sha=366cd9cd8be14df1ab8ed50352a82111082a36686b2d389fdb79a92c3fafb3e3 ;;
    arm64) mamba_package=linux-aarch64; mamba_sha=9f93b974adcb4d166996af969b6cd371287d1a3e52733704727884d9b74cb7a7 ;;
  esac
  mkdir -p .cache/cratectl-conda-tools
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 90 --max-filesize 30000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-conda-tools/micromamba \
    "https://github.com/mamba-org/micromamba-releases/releases/download/2.9.0-0/micromamba-$mamba_package"
  printf '%s  %s\n' "$mamba_sha" .cache/cratectl-conda-tools/micromamba | sha256sum --check --status
  chmod 700 .cache/cratectl-conda-tools/micromamba
fi
if test "$client_set" = all && ! command -v bazelisk >/dev/null; then
  # The Bazel registry journey (ADR 0112) uses stock Bazel through bazelisk,
  # which verifies the Bazel release it downloads.
  case "$architecture" in
    amd64) bazelisk_sha=37c6c243a5a0d2cb6a16a74012c108c47ae9eb5c0455251881e66e7f393a4ce1 ;;
    arm64) bazelisk_sha=202bd85dfd6b427187ffa0cf4892dbae7796ddd37a66f69c75519260492c4aaf ;;
  esac
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 120 --max-filesize 16000000 \
    --proto '=https' --proto-redir '=https' --output .cache/bin/bazelisk \
    "https://github.com/bazelbuild/bazelisk/releases/download/v1.31.0/bazelisk-linux-$architecture"
  printf '%s  %s\n' "$bazelisk_sha" .cache/bin/bazelisk | sha256sum --check --status
  chmod 755 .cache/bin/bazelisk
fi
if test "$client_set" = all && ! command -v cosign >/dev/null; then
  # Signature and attestation journeys sign with stock cosign and customer
  # keys only; cratectl verifies offline.
  case "$architecture" in
    amd64) cosign_sha=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 ;;
    arm64) cosign_sha=bbb2ebc765f483cf9fac42da8763dddc2b55b350ee12ea0c44a520a6d6d52334 ;;
  esac
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 180 --max-filesize 200000000 \
    --proto '=https' --proto-redir '=https' --output .cache/bin/cosign \
    "https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-$architecture"
  printf '%s  %s\n' "$cosign_sha" .cache/bin/cosign | sha256sum --check --status
  chmod 755 .cache/bin/cosign
fi
if test "$client_set" = all && ! test -x .cache/cratectl-cosign-2.6.6/cosign; then
  # Legacy tag signature journeys sign with stock cosign 2, which stores
  # signatures and attestations under sha256-DIGEST.sig and .att tags. It
  # stays off PATH, beside cosign 3.
  case "$architecture" in
    amd64) cosign2_sha=5fa3aa8eb78b8bdb29f129ee080a7581b411fa2240e270174f8b0ce18ef78905 ;;
    arm64) cosign2_sha=542d347f063b024a68bdf6f84927f5093b9684c843021a04b0ecdf2fef9e39d7 ;;
  esac
  mkdir -p .cache/cratectl-cosign-2.6.6
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 180 --max-filesize 200000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-cosign-2.6.6/cosign \
    "https://github.com/sigstore/cosign/releases/download/v2.6.6/cosign-linux-$architecture"
  printf '%s  %s\n' "$cosign2_sha" .cache/cratectl-cosign-2.6.6/cosign | sha256sum --check --status
  chmod 755 .cache/cratectl-cosign-2.6.6/cosign
fi
if test "$client_set" = all && ! command -v notation >/dev/null; then
  case "$architecture" in
    amd64) notation_sha=e1a0f060308086bf8020b2d31defb7c5348f133ca0dba6a1a7820ef3cbb6dfe5 ;;
    arm64) notation_sha=34143c7b816a50104824278080a5cf12bbf855488e003f62e6acf27ed25c423c ;;
  esac
  mkdir -p .cache/cratectl-notation-download
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 180 --max-filesize 100000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-notation-download/notation.tar.gz \
    "https://github.com/notaryproject/notation/releases/download/v1.3.2/notation_1.3.2_linux_$architecture.tar.gz"
  printf '%s  %s\n' "$notation_sha" .cache/cratectl-notation-download/notation.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-notation-download/notation.tar.gz -C .cache/bin notation
  chmod 755 .cache/bin/notation
  rm -r .cache/cratectl-notation-download
fi
if test "$client_set" = all && ! command -v syft >/dev/null; then
  # SBOM journeys generate SPDX and CycloneDX documents with stock syft.
  case "$architecture" in
    amd64) syft_sha=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b ;;
    arm64) syft_sha=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6 ;;
  esac
  mkdir -p .cache/cratectl-syft-download
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 180 --max-filesize 200000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-syft-download/syft.tar.gz \
    "https://github.com/anchore/syft/releases/download/v1.57.2/syft_1.57.2_linux_$architecture.tar.gz"
  printf '%s  %s\n' "$syft_sha" .cache/cratectl-syft-download/syft.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-syft-download/syft.tar.gz -C .cache/bin syft
  chmod 755 .cache/bin/syft
  rm -r .cache/cratectl-syft-download
fi
if test "$client_set" = all && ! command -v osv-scanner >/dev/null; then
  # Vulnerability scanning uses stock osv-scanner against offline databases.
  case "$architecture" in
    amd64) osv_sha=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8 ;;
    arm64) osv_sha=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81 ;;
  esac
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 180 --max-filesize 200000000 \
    --proto '=https' --proto-redir '=https' --output .cache/bin/osv-scanner \
    "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_$architecture"
  printf '%s  %s\n' "$osv_sha" .cache/bin/osv-scanner | sha256sum --check --status
  chmod 755 .cache/bin/osv-scanner
fi
# The ChartMuseum upload journey uses the stock helm cm-push plugin from the
# manifest for the helm major version on PATH: the runner's Helm 3 cannot
# read the Helm 4 manifest. A marker names the installed manifest, so a
# restored cache built for another helm is replaced. The install hook never
# runs.
helm_major=$(helm version --short 2>/dev/null | sed -E 's/^v([0-9]+)\..*/\1/' || true)
case "$helm_major" in 3|4) ;; *) helm_major=4 ;; esac
if test "$client_set" = all && ! test -f ".cache/helm-plugins/helm-push/.helm$helm_major"; then
  case "$architecture" in
    amd64) helm_push_sha=d52a58ef598f0c228f178eabbb061c3195fc051f78001b54fc8f27d4673c9a61 ;;
    arm64) helm_push_sha=984d0f2030a369d361f6e126424ce56ced7d29233504ca4966d03767793e71ee ;;
  esac
  mkdir -p .cache/cratectl-helm-push-download .cache/helm-plugins/helm-push/bin
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 180 --max-filesize 50000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-helm-push-download/helm-push.tar.gz \
    "https://github.com/chartmuseum/helm-push/releases/download/v0.11.1/helm-push_0.11.1_linux_$architecture.tar.gz"
  printf '%s  %s\n' "$helm_push_sha" .cache/cratectl-helm-push-download/helm-push.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-helm-push-download/helm-push.tar.gz -C .cache/cratectl-helm-push-download bin/helm-cm-push "testdata/plugin-helm$helm_major.yaml" LICENSE
  install -m 0755 .cache/cratectl-helm-push-download/bin/helm-cm-push .cache/helm-plugins/helm-push/bin/helm-cm-push
  install -m 0644 ".cache/cratectl-helm-push-download/testdata/plugin-helm$helm_major.yaml" .cache/helm-plugins/helm-push/plugin.yaml
  install -m 0644 .cache/cratectl-helm-push-download/LICENSE .cache/helm-plugins/helm-push/LICENSE
  rm -f .cache/helm-plugins/helm-push/.helm3 .cache/helm-plugins/helm-push/.helm4
  touch ".cache/helm-plugins/helm-push/.helm$helm_major"
  rm -r .cache/cratectl-helm-push-download
fi
if test "$client_set" = all && ! test -x .cache/bin/gitleaks; then
  # The scan agent's secret scanning uses stock gitleaks.
  case "$architecture" in
    amd64) gitleaks_arch=x64; gitleaks_sha=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb ;;
    arm64) gitleaks_arch=arm64; gitleaks_sha=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080 ;;
  esac
  mkdir -p .cache/cratectl-gitleaks-download
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 180 --max-filesize 100000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-gitleaks-download/gitleaks.tar.gz \
    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_$gitleaks_arch.tar.gz"
  printf '%s  %s\n' "$gitleaks_sha" .cache/cratectl-gitleaks-download/gitleaks.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-gitleaks-download/gitleaks.tar.gz -C .cache/bin gitleaks
  chmod 755 .cache/bin/gitleaks
  rm -r .cache/cratectl-gitleaks-download
fi

# Controlled upgrades need stock npm (setup-node) and ORAS, not JVM/PyPI tools.
if test "$client_set" = all; then
  bash scripts/ci/install_maven.sh

  python -m pip install --disable-pip-version-check twine==7.0.0 build==1.3.0 conan==2.35.0 ansible-core==2.22.1 huggingface_hub==2.5.0 hf-xet==1.8.0
  # Stock Conan 1.66.0, apart from Conan 2, for the Conan 1 journey.
  python -m venv "$root/.cache/cratectl-conan1-venv"
  "$root/.cache/cratectl-conan1-venv/bin/python" -m pip install --disable-pip-version-check --quiet conan==1.66.0
  # Vagrant box journeys install stock Vagrant (amd64 only) into a client
  # container from HashiCorp's published package.
  mkdir -p .cache/cratectl-vagrant-2.4.9
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 300 --max-filesize 200000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-vagrant-2.4.9/vagrant_2.4.9-1_amd64.deb \
    https://releases.hashicorp.com/vagrant/2.4.9/vagrant_2.4.9-1_amd64.deb
  printf '%s  %s\n' 42d830d05e6e9e647f8a5c854d9f5295e319dac74edd37d54b97b4f29cbbd70d .cache/cratectl-vagrant-2.4.9/vagrant_2.4.9-1_amd64.deb | sha256sum --check --status
  # Object store journeys run stock Versity Gateway (an S3-compatible server)
  # on an ephemeral loopback port.
  case "$architecture" in
    amd64) vgw_asset=versitygw_v1.12.0_Linux_x86_64.tar.gz vgw_sha=15b44981a0e50e3c96eaa44c416b396a12122fe3f625e71f2db1c26cf36d508e ;;
    arm64) vgw_asset=versitygw_v1.12.0_Linux_arm64.tar.gz vgw_sha=3d7f2cf798db0d50029af945a713cf0377b67a50d314b0ad3f4b0fe47970d7b6 ;;
  esac
  mkdir -p .cache/cratectl-versitygw-download .cache/cratectl-versitygw-1.12.0
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 300 --max-filesize 100000000 \
    --proto '=https' --proto-redir '=https' --output ".cache/cratectl-versitygw-download/$vgw_asset" \
    "https://github.com/versity/versitygw/releases/download/v1.12.0/$vgw_asset"
  printf '%s  %s\n' "$vgw_sha" ".cache/cratectl-versitygw-download/$vgw_asset" | sha256sum --check --status
  tar -xzf ".cache/cratectl-versitygw-download/$vgw_asset" -C .cache/cratectl-versitygw-download
  find .cache/cratectl-versitygw-download -name versitygw -type f -exec mv {} .cache/cratectl-versitygw-1.12.0/versitygw \;
  chmod 755 .cache/cratectl-versitygw-1.12.0/versitygw
  rm -r .cache/cratectl-versitygw-download
  # Stock SeaweedFS, a second and independent S3-compatible server.
  case "$architecture" in
    amd64) weed_sha=6d4d63ecde9772b34aea4a23d159179dab050ad5d0163d2718d619c88728d8ab ;;
    arm64) weed_sha=671fec214cf7ffcd92be414524790d726f77676e874d12f7d0f58d504456bf08 ;;
  esac
  mkdir -p .cache/cratectl-seaweedfs-4.59
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 300 --max-filesize 100000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-seaweedfs-4.59/weed.tar.gz \
    "https://github.com/seaweedfs/seaweedfs/releases/download/4.59/linux_$architecture.tar.gz"
  printf '%s  %s\n' "$weed_sha" .cache/cratectl-seaweedfs-4.59/weed.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-seaweedfs-4.59/weed.tar.gz -C .cache/cratectl-seaweedfs-4.59 --no-same-owner weed
  chmod 755 .cache/cratectl-seaweedfs-4.59/weed
  rm .cache/cratectl-seaweedfs-4.59/weed.tar.gz
  # The KMS key journey wraps keys with stock AWS CLI 1.46.3 against stock
  # local-kms, which it runs from a pinned image on a loopback port.
  python -m venv "$root/.cache/cratectl-awscli-1.46.3"
  "$root/.cache/cratectl-awscli-1.46.3/bin/python" -m pip install --disable-pip-version-check --quiet --only-binary :all: awscli==1.46.3
  # SAML journeys run stock Keycloak 26.8.3 on the runner's Java 21.
  mkdir -p .cache/cratectl-keycloak-dl .cache/cratectl-keycloak-26.8.3
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 900 --max-filesize 250000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-keycloak-dl/keycloak-26.8.3.tar.gz \
    https://github.com/keycloak/keycloak/releases/download/26.8.3/keycloak-26.8.3.tar.gz
  printf '%s  %s\n' 93c1f35fe34d210332c54f16ce7feb6e01b4da456baa5d6700d18125b98e2641 .cache/cratectl-keycloak-dl/keycloak-26.8.3.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-keycloak-dl/keycloak-26.8.3.tar.gz -C .cache/cratectl-keycloak-26.8.3 --strip-components 1
  rm -r .cache/cratectl-keycloak-dl
  # The second SAML identity provider journey runs stock SimpleSAMLphp 2.5.6
  # under PHP's built-in server; its checksum is the one the release publishes.
  mkdir -p .cache/cratectl-simplesamlphp-dl .cache/cratectl-simplesamlphp-2.5.6
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 600 --max-filesize 100000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-simplesamlphp-dl/simplesamlphp-2.5.6-slim.tar.gz \
    https://github.com/simplesamlphp/simplesamlphp/releases/download/v2.5.6/simplesamlphp-2.5.6-slim.tar.gz
  printf '%s  %s\n' c367b833ec0a3a50c20e596f23b9a5510f4531c114326c9fa22d6ed44a7d1dae .cache/cratectl-simplesamlphp-dl/simplesamlphp-2.5.6-slim.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-simplesamlphp-dl/simplesamlphp-2.5.6-slim.tar.gz -C .cache/cratectl-simplesamlphp-2.5.6 --strip-components 1
  rm -r .cache/cratectl-simplesamlphp-dl
  # Image scanning (scripts/image_scan.py) runs Trivy 0.77.0.
  case "$(uname -m)" in x86_64) trivy_asset=Linux-64bit trivy_sum=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 ;;
    aarch64) trivy_asset=Linux-ARM64 trivy_sum=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595 ;; esac
  mkdir -p .cache/cratectl-trivy-dl .cache/cratectl-trivy-0.77.0
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 600 --max-filesize 100000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-trivy-dl/trivy.tar.gz \
    "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_${trivy_asset}.tar.gz"
  printf '%s  %s\n' "$trivy_sum" .cache/cratectl-trivy-dl/trivy.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-trivy-dl/trivy.tar.gz -C .cache/cratectl-trivy-0.77.0 trivy
  rm -r .cache/cratectl-trivy-dl
  # Code-analysis journeys run Bandit 1.9.4 from wheels in its own venv.
  python3 -m venv .cache/cratectl-bandit-1.9.4
  .cache/cratectl-bandit-1.9.4/bin/python -m pip install --disable-pip-version-check --only-binary :all: bandit==1.9.4
  # The JavaScript code-analysis journey runs ESLint installed, without
  # install scripts, from the lockfile the scan agent pins (ADR 0188).
  mkdir -p .cache/cratectl-eslint-10.17.0
  cp cmd/cratectl/eslint/package.json cmd/cratectl/eslint/package-lock.json .cache/cratectl-eslint-10.17.0/
  (cd .cache/cratectl-eslint-10.17.0 && npm ci --ignore-scripts --no-audit --no-fund --loglevel=error)
  # The JVM code-analysis journey runs SpotBugs 4.10.5 with find-sec-bugs
  # 1.14.0 on the pinned JDK (ADR 0194).
  mkdir -p .cache/cratectl-spotbugs-dl .cache/cratectl-findsecbugs-1.14.0
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 600 --max-filesize 50000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-spotbugs-dl/spotbugs-4.10.5.zip \
    https://github.com/spotbugs/spotbugs/releases/download/4.10.5/spotbugs-4.10.5.zip
  printf '%s  %s\n' f8eb9cf4ac8e1b29b3e29567541eef3f30b3bf49ff3880670a7963092cd8a859 .cache/cratectl-spotbugs-dl/spotbugs-4.10.5.zip | sha256sum --check --status
  python3 -I -m zipfile -e .cache/cratectl-spotbugs-dl/spotbugs-4.10.5.zip .cache/cratectl-spotbugs-dl/
  mv .cache/cratectl-spotbugs-dl/spotbugs-4.10.5 .cache/cratectl-spotbugs-4.10.5
  rm -r .cache/cratectl-spotbugs-dl
  # Maven Central rate-limits shared runners (HTTP 429), so Google's mirror of
  # it is the fallback. A completed download with the wrong digest fails at
  # once; other bytes are never fetched from another host to hide it.
  findsecbugs_jar=.cache/cratectl-findsecbugs-1.14.0/findsecbugs-plugin-1.14.0.jar
  findsecbugs_downloaded=false
  for central in https://repo1.maven.org/maven2 https://maven-central.storage-download.googleapis.com/maven2; do
    if curl --disable --retry 4 --fail --silent --show-error --location --max-time 600 --max-filesize 10000000 \
      --proto '=https' --proto-redir '=https' --output "$findsecbugs_jar" \
      "$central/com/h3xstream/findsecbugs/findsecbugs-plugin/1.14.0/findsecbugs-plugin-1.14.0.jar"; then
      printf '%s  %s\n' 6fa340344fa433ff46c2985dab1010e8bc739f9395c983594a5240095e92abc8 "$findsecbugs_jar" | sha256sum --check --status
      findsecbugs_downloaded=true
      break
    fi
    printf 'find-sec-bugs transfer failed from %s\n' "$central" >&2
  done
  test "$findsecbugs_downloaded" = true
  # The Go code-analysis journey runs gosec 2.30.0 with the stock go command
  # (ADR 0195).
  case "$architecture" in
    amd64) gosec_sha=3fcce2c4e802ff4169217874602a7df355e9a37bcb6ffaa34b08f3d5f336cdfb ;;
    arm64) gosec_sha=0867994920453070a5d6a713e35921a3058473e5c3bf777fdd5a2d6f95313fda ;;
  esac
  mkdir -p .cache/cratectl-gosec-dl .cache/cratectl-gosec-2.30.0
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 600 --max-filesize 100000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-gosec-dl/gosec.tar.gz \
    "https://github.com/securego/gosec/releases/download/v2.30.0/gosec_2.30.0_linux_${architecture}.tar.gz"
  printf '%s  %s\n' "$gosec_sha" .cache/cratectl-gosec-dl/gosec.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-gosec-dl/gosec.tar.gz -C .cache/cratectl-gosec-2.30.0 gosec
  rm -r .cache/cratectl-gosec-dl
  # Reachability journeys run govulncheck 1.11.0 from its module, verified
  # by the Go checksum database.
  GOBIN="$root/.cache/cratectl-govulncheck-1.11.0" GOFLAGS=-trimpath go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
  # Single sign-on journeys run stock Dex 2.46.1, built from its release
  # source tarball (Dex publishes no binaries).
  mkdir -p .cache/cratectl-dex-src .cache/cratectl-dex-2.46.1
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 300 --max-filesize 50000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-dex-src/dex-2.46.1.tar.gz \
    https://github.com/dexidp/dex/archive/refs/tags/v2.46.1.tar.gz
  printf '%s  %s\n' 05e2e149b53f9876269362fefa9061b4b1abd3d5437f23247d79e44a77ac487d .cache/cratectl-dex-src/dex-2.46.1.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-dex-src/dex-2.46.1.tar.gz -C .cache/cratectl-dex-src
  (cd .cache/cratectl-dex-src/dex-2.46.1 && GOFLAGS=-mod=mod GOMODCACHE="$root/.cache/cratectl-dex-mod" CGO_ENABLED=0 go build -trimpath -o "$root/.cache/cratectl-dex-2.46.1/dex" ./cmd/dex)
  rm -r .cache/cratectl-dex-src
  # SCIM provisioning journeys use stock scim2-cli and its conformance checker.
  python -m pip install --disable-pip-version-check --only-binary :all: scim2-cli==0.8.0 scim2-tester==0.6.6 scim2-client==0.14.1 scim2-models==0.12.7
fi
sudo apt-get update -qq
if test "$client_set" = all; then
  # Stock Ruby, RubyGems, Bundler, Git LFS, LuaRocks with its Lua, PHP with
  # Composer, and R from Ubuntu's signed archive: the runner images do not all
  # ship them, and the stock-client journeys fail rather than skip without
  # each of them. The journey of a full disk makes an XFS filesystem.
  sudo DEBIAN_FRONTEND=noninteractive apt-get install --yes --quiet postgresql-client-16 ruby ruby-bundler git-lfs luarocks lua-cjson zip unzip php-cli php-zip php-xml php-mbstring composer r-base-core slapd ldap-utils xfsprogs
  # Stock OpenVox (the community continuation of Puppet) for the Puppet
  # journeys (ADR 0115), in the gem directory the tests look for. Gem homes
  # are absolute: RubyGems builds native extensions from each gem's own
  # directory, where a relative home would hide build-time gems such as
  # ffi-yajl's libyajl2.
  GEM_HOME="$root/.cache/cratectl-openvox-gems" GEM_PATH="$root/.cache/cratectl-openvox-gems" \
    gem install --no-document --quiet openvox:9.5.0 ostruct
  # Stock Berkshelf for the Chef journeys (ADR 0118).
  GEM_HOME="$root/.cache/cratectl-berkshelf-gems" GEM_PATH="$root/.cache/cratectl-berkshelf-gems" \
    gem install --no-document --quiet berkshelf:8.1.31 ostruct
  # Nexus 3.70.4 (the last EPL-licensed release) and Vagrant publish amd64
  # Linux builds only and crash under the arm64 runner's QEMU, so the arm64
  # job records their journeys as not run (CRATECTL_INTEGRATION_NOT_NATIVE).
  # Stock CocoaPods 1.17.0 for the CocoaPods journeys, behind the same
  # GEM_HOME wrapper Homebrew's pod uses, from which the tests find its Ruby
  # and gem home.
  GEM_HOME="$root/.cache/cratectl-cocoapods-gems" GEM_PATH="$root/.cache/cratectl-cocoapods-gems" \
    gem install --no-document --quiet cocoapods:1.17.0
  printf '#!/bin/sh\nGEM_HOME="%s" exec "%s" "$@"\n' "$root/.cache/cratectl-cocoapods-gems" "$root/.cache/cratectl-cocoapods-gems/bin/pod" > .cache/bin/pod
  chmod 755 .cache/bin/pod
  # Stock bower 1.8.14 for the Bower journeys (ADR 0151), with package
  # scripts disabled, where the tests look for it.
  npm install --prefix .cache/cratectl-bower-1.8.14 --ignore-scripts --no-audit --no-fund --silent bower@1.8.14
  # Stock clawhub 0.28.0 for the Skills journeys (ADR 0158), with package
  # scripts disabled and the published tarball's integrity checked.
  npm install --prefix .cache/cratectl-clawhub-0.28.0 --ignore-scripts --no-audit --no-fund --silent clawhub@0.28.0
  grep -q '"integrity": "sha512-of1IHTV2ZLDJkwsnnhRvfpvoTv4uUqbCQZMkLZCKDcoOByLx5GY8vhr9rsGkQT6GQKzfU/NDeOUNOIz83ZtJaQ=="' .cache/cratectl-clawhub-0.28.0/package-lock.json
  # Stock pnpm 12.30.1, with its native binary for this architecture, and
  # Yarn 4.19.0 for the JavaScript client journeys (ADR 0205), with package
  # scripts disabled and the published tarballs' integrity checked.
  case "$architecture" in
    amd64) pnpm_exe=exe.linux-x64 pnpm_exe_integrity='sha512-WMPwIwsKex7d1yHcJt+cbaDV3cgqG26kVf3+0D4lk0UbjdPwi2OpTh2lj7XaeC9yLvcY4ymwwDaK6P+TLrP5aQ==' ;;
    arm64) pnpm_exe=exe.linux-arm64 pnpm_exe_integrity='sha512-3SiAKy6D4+Fs7jy3xNIdL1bt1Ag9DD8K5FGBhEV5ouMZXJ8XBcBEdqZrdypwoU3r58m/nd9qy9pRkaMwnapeRg==' ;;
  esac
  npm install --prefix .cache/cratectl-pnpm-12.30.1 --ignore-scripts --no-audit --no-fund --silent pnpm@12.30.1
  grep -q '"integrity": "sha512-0JdxXTt7A5M0KP4GdNvOvY/rpz0IoF2eAoATiEa0rv7PVti/gJ/KDNfnNi8o4Wy1/dX82e/9W0QmnamJXUrHqQ=="' .cache/cratectl-pnpm-12.30.1/package-lock.json
  grep -q "\"integrity\": \"$pnpm_exe_integrity\"" .cache/cratectl-pnpm-12.30.1/package-lock.json
  test -x ".cache/cratectl-pnpm-12.30.1/node_modules/@pnpm/$pnpm_exe/pnpm"
  npm install --prefix .cache/cratectl-yarn-4.19.0 --ignore-scripts --no-audit --no-fund --silent @yarnpkg/cli-dist@4.19.0
  grep -q '"integrity": "sha512-jjv4NIPlz974CUxGIdQDuK7mRb1f26BFIdkCkuFcM/64LT9tTRVj7/UqEv9bcB8DKFvtUw680CVo71bEBsHjuA=="' .cache/cratectl-yarn-4.19.0/package-lock.json
  # Stock uv 0.14.0 with pip 26.2.2, and Poetry 2.5.3, for the Python
  # client journeys (ADR 0206), in the virtual environments the tests use.
  python -m venv "$root/.cache/cratectl-uv-0.14.0"
  "$root/.cache/cratectl-uv-0.14.0/bin/python" -m pip install --disable-pip-version-check --quiet --only-binary :all: pip==26.2.2 uv==0.14.0
  python -m venv "$root/.cache/cratectl-poetry-2.5.3"
  "$root/.cache/cratectl-poetry-2.5.3/bin/python" -m pip install --disable-pip-version-check --quiet --only-binary :all: poetry==2.5.3
  # Stock FrogML 3.0.9 for the machine learning journeys (ADR 0234), from
  # wheels its lock pins by hash. It supports Python below 3.14, so uv
  # installs a CPython 3.13 for it beside the environment.
  (export UV_PYTHON_INSTALL_DIR="$root/.cache/cratectl-frogml-3.0.9/python" UV_NO_CONFIG=1 UV_NO_CACHE=1
   uv="$root/.cache/cratectl-uv-0.14.0/bin/uv" venv="$root/.cache/cratectl-frogml-3.0.9/venv"
   "$uv" python install --quiet 3.13
   "$uv" venv --quiet --python 3.13 --managed-python "$venv"
   "$uv" pip install --quiet --python "$venv/bin/python" --require-hashes --only-binary :all: -r scripts/ci/frogml/requirements.txt)
  # Stock PowerShell 7.7.1, with its bundled PSResourceGet, for the NuGet
  # PowerShell journey.
  case "$architecture" in
    amd64) pwsh_asset=linux-x64 pwsh_sha=a65a8c81e51dbc4d4f492c737b0a0c635444107748bfb470b04819932dde79eb ;;
    arm64) pwsh_asset=linux-arm64 pwsh_sha=e406d329edfec0a7c14b97acfce69c58365a4c709c8b682f1b4f71c0988d8ea1 ;;
  esac
  mkdir -p .cache/cratectl-powershell-dl .cache/cratectl-powershell-7.7.1
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 600 --max-filesize 100000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-powershell-dl/powershell.tar.gz \
    "https://github.com/PowerShell/PowerShell/releases/download/v7.7.1/powershell-7.7.1-$pwsh_asset.tar.gz"
  printf '%s  %s\n' "$pwsh_sha" .cache/cratectl-powershell-dl/powershell.tar.gz | sha256sum --check --status
  tar -xzf .cache/cratectl-powershell-dl/powershell.tar.gz -C .cache/cratectl-powershell-7.7.1
  chmod 755 .cache/cratectl-powershell-7.7.1/pwsh
  rm -r .cache/cratectl-powershell-dl
  # Stock nuget.exe 7.9.1 from its package on nuget.org. The journey runs it
  # and Chocolatey with Mono in a container.
  mkdir -p .cache/cratectl-nuget-exe-7.9.1
  curl --disable --retry 5 --retry-all-errors --retry-delay 15 --fail --silent --show-error --location --max-time 300 --max-filesize 40000000 \
    --proto '=https' --proto-redir '=https' --output .cache/cratectl-nuget-exe-7.9.1/package.zip \
    https://api.nuget.org/v3-flatcontainer/nuget.commandline/7.9.1/nuget.commandline.7.9.1.nupkg
  printf '%s  %s\n' c1cc93ff106938f640977a065bd60eb34ad4ddd6a4b63840470ba947b51ad8ae .cache/cratectl-nuget-exe-7.9.1/package.zip | sha256sum --check --status
  unzip -q -j .cache/cratectl-nuget-exe-7.9.1/package.zip tools/NuGet.exe -d .cache/cratectl-nuget-exe-7.9.1
  rm .cache/cratectl-nuget-exe-7.9.1/package.zip
  # The Harbor 2.16.0 online installer for the Harbor migration journey
  # (ADR 0150); its images are pulled by digest during the test.
  case "$architecture" in
    amd64) harbor_sha=c8972341e93e0752bd840855eb008c6dccfa6d6debf6942ce809d05e8c781621 ;;
    arm64) harbor_sha=3646b2917b14715a9835fcb3b492fce521d3b32e5a9ee898720534423bf9bf64 ;;
    *) printf 'Unsupported CI architecture: %s\n' "$architecture" >&2; exit 1 ;;
  esac
  harbor_archive="harbor-online-installer-v2.16.0-$architecture.tgz"
  python3 scripts/ci/fetch_archive.py --archive "$harbor_archive" \
    --url "https://github.com/goharbor/harbor/releases/download/v2.16.0/$harbor_archive" \
    --sha256 "$harbor_sha" --max-bytes 1048576
  printf '%s  %s\n' "$harbor_sha" ".cache/$harbor_archive" | sha256sum --check --status
  rm -rf .cache/cratectl-harbor-2.16.0
  mkdir -p .cache/cratectl-harbor-2.16.0
  tar -xzf ".cache/$harbor_archive" -C .cache/cratectl-harbor-2.16.0
  # The stock Dart SDK, pinned to the reviewed release archive's SHA-256.
  case "$architecture" in
    amd64) dart_arch=x64; dart_sha=0cd47a07ebb8dc45d97ad8451448c08db545441005b4592773441e58640acd61 ;;
    arm64) dart_arch=arm64; dart_sha=f650677bdd7686bf8bc56932b57e21983a570f327a3c089a24a3e8a62b22eb53 ;;
    *) printf 'Unsupported CI architecture: %s\n' "$architecture" >&2; exit 1 ;;
  esac
  dart_archive="dartsdk-linux-${dart_arch}-release.zip"
  python3 scripts/ci/fetch_archive.py --archive "$dart_archive" \
    --url "https://storage.googleapis.com/dart-archive/channels/stable/release/3.14.2/sdk/$dart_archive" \
    --sha256 "$dart_sha" --max-bytes 335544320
  printf '%s  %s\n' "$dart_sha" ".cache/$dart_archive" | sha256sum --check --status
  rm -rf .cache/dart-3.14.2
  mkdir -p .cache/dart-3.14.2
  unzip -q ".cache/$dart_archive" -d .cache/dart-3.14.2
  # The stock Flutter SDK at its reviewed 3.50.3 release commit. A shallow
  # clone serves both architectures; Flutter's own bootstrap then fetches the
  # Dart SDK and engine artifacts for this host. Only flutter is linked onto
  # PATH, so the pinned Dart above stays the journeys' dart.
  flutter_commit=493b58a7f990b9f69491a0116208c713946ece77
  rm -rf .cache/flutter-3.50.3
  git -c advice.detachedHead=false clone --quiet --depth 1 --branch 3.50.3 https://github.com/flutter/flutter.git .cache/flutter-3.50.3
  if test "$(git -C .cache/flutter-3.50.3 rev-parse HEAD)" != "$flutter_commit"; then
    echo 'The Flutter 3.50.3 tag no longer names the reviewed release commit.' >&2
    exit 1
  fi
  CI=true BOT=true .cache/flutter-3.50.3/bin/flutter --suppress-analytics --version
  ln -sf "$root/.cache/flutter-3.50.3/bin/flutter" .cache/bin/flutter
  : "${GITHUB_PATH:?Run this bootstrap in GitHub Actions}"
  printf '%s\n' "$root/.cache/dart-3.14.2/dart-sdk/bin" >> "$GITHUB_PATH"
  # The pinned tools above (cosign, notation, syft, osv-scanner, gitleaks,
  # pod) are found on PATH, as the journeys look for them.
  printf '%s\n' "$root/.cache/bin" >> "$GITHUB_PATH"
else
  sudo apt-get install --yes --quiet postgresql-client-16
fi
mkdir -p .cache/postgresql-16.15-install/bin
ln -s "$(command -v psql)" .cache/postgresql-16.15-install/bin/psql

# Generate credentials inside this disposable runner. Test scripts require a
# complete DSN; the values never appear in the repository or workflow source.
: "${GITHUB_ENV:?Run this bootstrap in GitHub Actions}"
owner_password="$(openssl rand -hex 24)"
runtime_password="$(openssl rand -hex 24)"
printf '::add-mask::%s\n::add-mask::%s\n' "$owner_password" "$runtime_password"
export CRATECTL_OWNER_DSN="postgres://cratectl_owner:${owner_password}@127.0.0.1:35432/cratectl?sslmode=disable"
export CRATECTL_DSN="postgres://cratectl_app:${runtime_password}@127.0.0.1:35432/cratectl?sslmode=disable"
printf 'CRATECTL_OWNER_DSN=%s\nCRATECTL_DSN=%s\n' "$CRATECTL_OWNER_DSN" "$CRATECTL_DSN" >> "$GITHUB_ENV"
psql -h 127.0.0.1 -p 35432 -U cratectl_owner -d cratectl -v ON_ERROR_STOP=1 -c "ALTER ROLE cratectl_owner PASSWORD '$owner_password'"

cat > .private/ci-db.json <<EOF
{"owner":"$CRATECTL_OWNER_DSN","runtime":"$CRATECTL_DSN"}
EOF
chmod 600 .private/ci-db.json

make build BINDIR=.cache/ci-build
.cache/ci-build/cratectld migrate
psql -h 127.0.0.1 -p 35432 -U cratectl_owner -d cratectl -v ON_ERROR_STOP=1 -c "ALTER ROLE cratectl_app LOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT PASSWORD '$runtime_password'"
for tenant in test-a test-b; do
  .cache/ci-build/cratectld provision --tenant "$tenant" --actor operator --role admin --token-file ".private/ci-$tenant.token"
done
.cache/ci-build/cratectld migrate --plan | python scripts/ci/check_schema_plan.py
uname -sm
go version
python --version
if test "$client_set" = all; then
  node --version
  npm --version
  java -version
  .cache/apache-maven-3.10.0/bin/mvn -version
  .cache/bin/oras version
  ruby --version
  gem --version
  bundle --version
  git lfs version
  luarocks --version
  printf 'luarocks Lua %s at %s\n' "$(luarocks config lua_version)" "$(luarocks config variables.LUA 2>/dev/null || luarocks config variables.LUA_BINDIR)"
  # Ubuntu's luarocks needs a Lua JSON library for upload; fail here, not in the test.
  "lua$(luarocks config lua_version)" -e 'require("cjson")'
  .cache/dart-3.14.2/dart-sdk/bin/dart --suppress-analytics --version
  # Pin the release already exercised on both native Linux runners. An
  # image change must not qualify a different compiler by accident.
  swift_version="$(swift --version)"
  printf '%s\n' "$swift_version"
  case "$architecture" in
    amd64) swift_arch=x86_64 ;;
    arm64) swift_arch=aarch64 ;;
    *) exit 1 ;;
  esac
  if ! grep -Eq '(^| )Swift version 6\.4\.3 \(swift-6\.4\.3-RELEASE\)$' <<<"$swift_version" ||
     ! grep -Fxq "Target: $swift_arch-unknown-linux-gnu" <<<"$swift_version"; then
    echo 'Native Swift qualification requires the Swift 6.4.3 release for this Linux architecture.' >&2
    exit 1
  fi
  printf 'PASS: Swift 6.4.3 (swift-6.4.3-RELEASE) on %s-unknown-linux-gnu\n' "$swift_arch"
fi
.cache/postgresql-16.15-install/bin/psql --version
printf 'Real PostgreSQL and native binaries are ready for the %s client set on this %s runner.\n' "$client_set" "$architecture"

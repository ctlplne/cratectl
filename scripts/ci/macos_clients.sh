#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Put the stock clients of the installation and restart journeys where those
# journeys look for them, on the runner that bootstrap_macos.sh has prepared.
# npm, Cargo, RubyGems and git come with the runner's image.
set -euo pipefail
if test "${GITHUB_ACTIONS:-}" != true || test "${RUNNER_OS:-}" != macOS || test "${RUNNER_ENVIRONMENT:-}" != github-hosted; then
  echo 'This runs only on a disposable GitHub-hosted macOS runner.' >&2
  exit 1
fi
: "${JAVA_HOME_21_arm64:?The image has no JDK 21}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
umask 077
mkdir -p .cache/go/bin '.cache/jdk-21.0.13+9/Contents'
ln -s "$(command -v go)" .cache/go/bin/go
ln -s "$(brew --prefix postgresql@16)" .cache/postgresql-16.15-install
ln -s "$JAVA_HOME_21_arm64" '.cache/jdk-21.0.13+9/Contents/Home'
python -m pip install --disable-pip-version-check --quiet twine==7.0.0
bash scripts/ci/install_maven.sh
for client in curl git npm pip twine cargo gem dotnet; do
  printf 'CLIENT %s: ' "$client"
  if test "$client" = dotnet; then dotnet --version; else "$client" --version | head -1; fi
done
printf 'CLIENT mvn: '
JAVA_HOME="$JAVA_HOME_21_arm64" .cache/apache-maven-3.10.0/bin/mvn --version | head -1

#!/usr/bin/env bash
# SPDX-License-Identifier: BUSL-1.1
# Prepare a disposable GitHub-hosted macOS runner for native integration
# journeys: a PostgreSQL 16 cluster on the owned loopback port with the same
# owner and runtime roles as Linux CI, stock CocoaPods 1.17.0 behind the
# GEM_HOME wrapper the journeys expect, and the built binaries.
set -euo pipefail
if test "${GITHUB_ACTIONS:-}" != true || test "${RUNNER_OS:-}" != macOS || test "${RUNNER_ENVIRONMENT:-}" != github-hosted; then
  echo 'This bootstrap runs only on a disposable GitHub-hosted macOS runner.' >&2
  exit 1
fi
: "${GITHUB_ENV:?Run this bootstrap in GitHub Actions}"
: "${GITHUB_PATH:?Run this bootstrap in GitHub Actions}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
umask 077
mkdir -p .private .cache/bin
chmod 700 .private

# PostgreSQL 16 from Homebrew's bottle, which brew verifies by digest.
HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ANALYTICS=1 brew install --quiet postgresql@16
pgbin="$(brew --prefix postgresql@16)/bin"
"$pgbin/postgres" --version

# Credentials are generated inside this runner and never reach the source.
owner_password="$(openssl rand -hex 24)"
runtime_password="$(openssl rand -hex 24)"
printf '::add-mask::%s\n::add-mask::%s\n' "$owner_password" "$runtime_password"
printf '%s\n' "$owner_password" > .private/ci-postgres-owner
"$pgbin/initdb" --pgdata .private/ci-postgres --username cratectl_owner --pwfile .private/ci-postgres-owner \
  --auth scram-sha-256 --encoding UTF8 --locale C >/dev/null
rm .private/ci-postgres-owner
"$pgbin/pg_ctl" --pgdata .private/ci-postgres --log .private/ci-postgres.log --wait \
  --options "-c listen_addresses=127.0.0.1 -c port=35432 -c unix_socket_directories=''" start
export PGPASSWORD="$owner_password"
"$pgbin/psql" -X -h 127.0.0.1 -p 35432 -U cratectl_owner -d postgres -v ON_ERROR_STOP=1 -c 'CREATE DATABASE cratectl' >/dev/null
export CRATECTL_OWNER_DSN="postgres://cratectl_owner:${owner_password}@127.0.0.1:35432/cratectl?sslmode=disable"
export CRATECTL_DSN="postgres://cratectl_app:${runtime_password}@127.0.0.1:35432/cratectl?sslmode=disable"
printf 'CRATECTL_OWNER_DSN=%s\nCRATECTL_DSN=%s\n' "$CRATECTL_OWNER_DSN" "$CRATECTL_DSN" >> "$GITHUB_ENV"

make build BINDIR=.cache/ci-build
.cache/ci-build/cratectld migrate
"$pgbin/psql" -X -h 127.0.0.1 -p 35432 -U cratectl_owner -d cratectl -v ON_ERROR_STOP=1 \
  -c "ALTER ROLE cratectl_app LOGIN NOSUPERUSER NOBYPASSRLS NOINHERIT PASSWORD '$runtime_password'" >/dev/null
# The runtime role must stay a nonsuperuser, nonowner role without BYPASSRLS.
test "$("$pgbin/psql" -X -At -h 127.0.0.1 -p 35432 -U cratectl_owner -d cratectl \
  -c "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = 'cratectl_app'")" = f

# Stock CocoaPods 1.17.0 for the CocoaPods journeys, as on Linux CI.
ruby -e 'exit(Gem::Version.new(RUBY_VERSION) >= Gem::Version.new("3.0") ? 0 : 1)' || {
  echo "CocoaPods 1.17.0 needs Ruby 3.0 or later; found $(ruby --version)" >&2
  exit 1
}
GEM_HOME="$root/.cache/cratectl-cocoapods-gems" GEM_PATH="$root/.cache/cratectl-cocoapods-gems" \
  gem install --no-document --quiet cocoapods:1.17.0
printf '#!/bin/sh\nGEM_HOME="%s" exec "%s" "$@"\n' "$root/.cache/cratectl-cocoapods-gems" "$root/.cache/cratectl-cocoapods-gems/bin/pod" > .cache/bin/pod
chmod 755 .cache/bin/pod
printf '%s\n' "$root/.cache/bin" >> "$GITHUB_PATH"
LANG=en_US.UTF-8 .cache/bin/pod --version
sw_vers
uname -sm
ruby --version
go version

#!/usr/bin/env bash
# Starts Postgres and the mock identity provider as plain processes
# under DIR, for a macOS arm64 machine that cannot run Docker, and names them
# in the CONNETTO_STACK_* variables connetto-demo-stack reads. For test
# fixtures that start clusters of their own it also names the directory of
# pg_ctl in CONNETTO_POSTGRES_BIN and a stopped template cluster to copy in
# CONNETTO_POSTGRES_TEMPLATE, made here since initdb cannot run inside the
# iOS simulator. The variables go to GITHUB_ENV when it is set and to
# standard output otherwise. Every PID is written to DIR/pids.
#
#   start.sh DIR
#
# The versions match the images crates/connetto-test-harness starts.
set -euo pipefail

dir=$1
here=$(cd "$(dirname "$0")" && pwd)
config="$here/../../../crates/connetto-test-harness/mock-oauth-config.json"

postgres=16.15.0
mock_oauth=ghcr.io/navikt/mock-oauth2-server:6.0.2
crane=v0.20.3

pg_port=55432
oauth_port=58090

if [ "$(uname -s)-$(uname -m)" != Darwin-arm64 ]; then
  echo "start.sh serves macOS arm64 only, where Docker cannot run" >&2
  exit 1
fi

mkdir -p "$dir/logs"
cd "$dir"
: > pids

# Download $1 and check it against the checksum line on standard input,
# reporting on standard error so standard output carries only the variables.
fetch_checked() {
  curl -fsSL --retry 3 -o "$(basename "$1")" "$1"
  shasum -a 256 -c >&2
}

pg=postgresql-$postgres-aarch64-apple-darwin
base=https://github.com/theseus-rs/postgresql-binaries/releases/download/$postgres
curl -fsSL --retry 3 "$base/$pg.tar.gz.sha256" \
  | awk -v file="$pg.tar.gz" '{print $1 "  " file}' \
  | fetch_checked "$base/$pg.tar.gz"
tar xzf "$pg.tar.gz"
"$pg/bin/initdb" -D pgdata -U postgres --auth=trust > logs/initdb.log
"$pg/bin/initdb" -D template -U postgres --auth=trust --no-sync > logs/initdb-template.log
"$pg/bin/pg_ctl" -D pgdata -l logs/postgres.log -w \
  -o "-c wal_level=logical -c fsync=off -c port=$pg_port -c listen_addresses=127.0.0.1" \
  start > /dev/null
head -1 pgdata/postmaster.pid >> pids

# The image's application tree, pulled from the registry without a daemon.
# An empty DOCKER_CONFIG keeps crane anonymous, whatever credential helper the
# machine's own Docker configuration names.
archive=go-containerregistry_Darwin_arm64.tar.gz
base=https://github.com/google/go-containerregistry/releases/download/$crane
curl -fsSL --retry 3 "$base/checksums.txt" \
  | grep " $archive\$" \
  | fetch_checked "$base/$archive"
mkdir -p crane crane-config mock-oauth
tar xzf "$archive" -C crane crane
DOCKER_CONFIG="$PWD/crane-config" crane/crane export --platform linux/arm64 "$mock_oauth" - \
  | tar x -C mock-oauth app
JSON_CONFIG=$(cat "$config") SERVER_PORT=$oauth_port nohup "${JAVA_HOME:+$JAVA_HOME/bin/}java" \
  -cp "mock-oauth/app/resources:mock-oauth/app/classes:mock-oauth/app/libs/*" \
  no.nav.security.mock.oauth2.StandaloneMockOAuth2ServerKt \
  > logs/mock-oauth.log 2>&1 &
echo $! >> pids

deadline=$((SECONDS + 120))
until curl -fs "http://127.0.0.1:$oauth_port/isalive" > /dev/null; do
  if [ $SECONDS -ge $deadline ]; then
    echo "the services did not answer within 120 s, see $dir/logs" >&2
    exit 1
  fi
  sleep 1
done

variables=(
  "CONNETTO_STACK_POSTGRES_URL=postgres://postgres:postgres@127.0.0.1:$pg_port/postgres"
  "CONNETTO_STACK_ISSUER=http://127.0.0.1:$oauth_port/default"
  "CONNETTO_POSTGRES_BIN=$PWD/$pg/bin"
  "CONNETTO_POSTGRES_TEMPLATE=$PWD/template"
)
if [ -n "${GITHUB_ENV:-}" ]; then
  printf '%s\n' "${variables[@]}" >> "$GITHUB_ENV"
else
  printf 'export %s\n' "${variables[@]}"
fi

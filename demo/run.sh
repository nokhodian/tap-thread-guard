#!/bin/sh
# Runs the synthetic demo. Needs no network once the Go modules are downloaded.
set -eu
cd "$(dirname "$0")/.."
dir=$(mktemp -d)
go build -o "$dir/tapguard" ./cmd/tapguard
guard() { cmd=$1; tenant=$2; shift 2; "$dir/tapguard" "$cmd" --db "$dir/demo.db" --tenant "$tenant" "$@"; }

echo "SYNTHETIC DATA: made-up messages, example DIDs, no signatures, no real transfer."
echo
echo "== Tenant A, part 1. The process is killed after storing settle-2, before acknowledging it."
# The subshell keeps the shell's own "Killed" message out of the output.
if (guard ingest tenant-a --crash-before-ack settle-2 demo/tenant-a-1.ndjson) 2>/dev/null; then
  echo "the process should have been killed" >&2; exit 1
fi
echo "(killed)"
echo
echo "== Tenant A, part 2. A new process; the sender delivers settle-2 again."
guard ingest tenant-a demo/tenant-a-2.ndjson
echo
echo "== Tenant A: stop waiting for the request that settle-7 names."
guard expire tenant-a --older-than 0s
echo
echo "== Tenant B uses the same ids for another transfer."
guard ingest tenant-b demo/tenant-b.ndjson
echo
echo "== Audit log of tenant B, then the last 3 entries of tenant A (times removed)."
guard audit tenant-b | sed 's/"at":"[^"]*",//'
guard audit tenant-a | tail -n 3 | sed 's/"at":"[^"]*",//'

#!/bin/sh
# Runs the unit tests and netsentry itself under Valgrind.
# Usage: tests/valgrind.sh BUILD_DIRECTORY (after ctest has made the captures)
set -eu
build=$1

check() {
    status=0
    valgrind --quiet --leak-check=full --error-exitcode=99 "$@" >/dev/null ||
        status=$?
    # 1 and 3 are normal results of netsentry on these captures.
    case $status in
    0 | 1 | 3) echo "ok: $*" ;;
    *) echo "failed with status $status: $*"; exit 1 ;;
    esac
}

for name in packet dns table detect mutation; do
    check "$build/test_$name"
done
for capture in "$build"/captures/*.pcap; do
    check "$build/netsentry" -r "$capture" --json --dns
done

#!/bin/sh
# Runs the unit tests and netsentry itself under Valgrind.
# Usage: tests/valgrind.sh BUILD_DIRECTORY (after ctest has made the captures)
set -eu
build=$1

# check HIGHEST_NORMAL_STATUS COMMAND...
check() {
    highest=$1
    shift
    status=0
    valgrind --quiet --leak-check=full --error-exitcode=99 "$@" >/dev/null ||
        status=$?
    if [ "$status" -gt "$highest" ] || [ "$status" -eq 2 ]; then
        echo "failed with status $status: $*"
        exit 1
    fi
    echo "ok: $*"
}

for name in packet dns table detect output mutation; do
    check 0 "$build/test_$name"
done
# netsentry itself returns 1 for alerts and 3 for a damaged capture.
for capture in "$build"/captures/*.pcap; do
    check 3 "$build/netsentry" -r "$capture" --json --dns
done

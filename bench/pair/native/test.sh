#!/bin/sh
# Native interoperability test: the reader (pd_native) on a pseudo-terminal against the Python controller. Exit status 0 only if every
# required check passes (RFC 9383 self-test, SPAKE2+ and hybrid pairing, wrong-code refusal, state-machine and fragment tests).
# Needs: pip install pyserial kyber-py. Used from a CI job: sh bench/pair/native/test.sh
set -e
cd "$(dirname "$0")"
make -s
./pd_native > pd_native.log 2>&1 &
PD=$!
trap 'kill $PD 2>/dev/null' EXIT
sleep 1
PTS=$(grep -o "/dev/pts/[0-9]*\|/dev/ttys[0-9]*" pd_native.log | head -1)
[ -n "$PTS" ] || { echo "pd_native printed no port"; cat pd_native.log; exit 1; }
python3 -I ../../host/pair_acu.py --port "$PTS" --quick --out native_results.json

#!/bin/sh
# Native interoperability test: the reader (pd_native) on a pseudo-terminal against the Python controller. Exit status 0 only if every
# required check passes (RFC 9383 self-test, SPAKE2+ and hybrid pairing, wrong-code refusal, state-machine and fragment tests,
# and that the reader answered osdp_BUSY while it computed). Needs: pip install pyserial kyber-py. Used from a CI job: sh bench/pair/native/test.sh
set -e
cd "$(dirname "$0")"
make -s

# run OUT ARGS...: a fresh reader for each run (a new controller starts its sequence numbers again), each computation step stretched
# by STEP_MS (default 40 ms) so the reader has to answer osdp_BUSY.
run() {
  out=$1; shift
  PD_STEP_MS=${STEP_MS:-40} ./pd_native > pd_native.log 2>&1 &
  PD=$!
  sleep 1
  PTS=$(grep -o "/dev/pts/[0-9]*\|/dev/ttys[0-9]*" pd_native.log | head -1)
  [ -n "$PTS" ] || { echo "pd_native printed no port"; cat pd_native.log; kill $PD 2>/dev/null; exit 1; }
  rc=0
  python3 -I ../../host/pair_acu.py --port "$PTS" --quick --expect-busy --out "$out" "$@" || rc=$?
  kill $PD 2>/dev/null; wait $PD 2>/dev/null || true
  return $rc
}

run native_results.json
# the same with 200-byte packets and a poll to a second reader address between fragments, as on a multi-drop bus
run native_results_200.json --max-packet 200 --interleave
# steps of 1.5 s, longer than the controller's 1 s wait for a reply, as on the board at 16 MHz: the controller times out and polls
# again, the reader then answers both polls, and the controller must skip the late duplicate reply
STEP_MS=1500 run native_results_slow.json

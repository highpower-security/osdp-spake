#!/bin/bash
# Clock sweep on the STM32H573I-DK (macOS): flashes the Cortex-M0-instruction-set build and sweeps the core clock, then flashes
# the Cortex-M33 build and sweeps it (software P-256 and the PKA accelerator). Results: sweep_m0.json, sweep_m33.json,
# sweep_run_log.txt. About 15 minutes. Needs STM32CubeProgrammer installed and the board's ST-LINK USB cable connected.
# TEST ONLY: published setup code.
cd "$(dirname "$0")"
exec > >(tee sweep_run_log.txt) 2>&1
CLI=$(find /Applications -name STM32_Programmer_CLI -type f 2>/dev/null | head -1)
[ -z "$CLI" ] && { echo "STM32_Programmer_CLI not found"; read -n 1 -s -r -p "Press any key."; exit 1; }
[ -d .venv-pair ] || python3 -m venv .venv-pair
.venv-pair/bin/pip install -q pyserial kyber-py || { echo "pip install failed"; read -n 1 -s -r -p "Press any key."; exit 1; }
# flash IMAGE [FALLBACK]: IMAGE next to this script (the zip), else FALLBACK under ../build (a repo checkout). Stops if the programmer fails.
flash_image() {
  img="$1"; [ -f "$img" ] || img="$2"
  [ -f "$img" ] || { echo "image not found: $1 (or $2). Build it first: make -C ../pair [M0=1]"; read -n 1 -s -r -p "Press any key."; exit 1; }
  echo "--- flashing $img ---"
  out=$("$CLI" -c port=SWD freq=4000 -d "$img" 0x08000000 -v 2>&1); rc=$?
  echo "$out" | grep -iE "verified|error|fail"
  if [ $rc -ne 0 ] || ! echo "$out" | grep -qi "verified successfully"; then
    echo "FLASHING FAILED (programmer exit code $rc): not running the benchmark against an old image"; read -n 1 -s -r -p "Press any key."; exit 1
  fi
  "$CLI" -c port=SWD mode=HOTPLUG -rst >/dev/null 2>&1 || { echo "reset failed"; read -n 1 -s -r -p "Press any key."; exit 1; }
}
start_board() {
  sleep 4                                       # boot self-tests (RFC 9383 vector)
  PORT=$(ls /dev/cu.usbmodem* 2>/dev/null | head -1); echo "Serial port: $PORT"
  [ -z "$PORT" ] && { echo "No usbmodem port"; read -n 1 -s -r -p "Press any key."; exit 1; }
}
flash_image pair_m0.bin ../build/pair_m0/pair.bin; start_board
.venv-pair/bin/python3 pair_sweep.py --port "$PORT" --runs 2 --out sweep_m0.json
flash_image pair.bin ../build/pair/pair.bin; start_board
.venv-pair/bin/python3 pair_sweep.py --port "$PORT" --runs 2 --clocks 250:1,32:0,16:0 --backends 0,1 --out sweep_m33.json
echo; read -n 1 -s -r -p "Done. Press any key to close."

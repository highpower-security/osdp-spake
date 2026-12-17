#!/bin/bash
# 9600-baud pairing benchmark: flashes pair.bin, then runs pair_acu.py (the controller) over the ST-LINK
# serial port at 9600 baud. Results: pair_results.json and pair_run_log.txt. About 5 minutes.
cd "$(dirname "$0")"
exec > >(tee pair_run_log.txt) 2>&1
CLI=$(find /Applications -name STM32_Programmer_CLI -type f 2>/dev/null | head -1)
[ -z "$CLI" ] && { echo "STM32_Programmer_CLI not found"; read -n 1 -s -r -p "Press any key."; exit 1; }
echo "--- Python environment (first run installs pyserial and kyber-py) ---"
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
flash_image pair.bin ../build/pair/pair.bin
sleep 3                                     # boot self-tests (RFC 9383 vector, software and PKA)
PORT=$(ls /dev/cu.usbmodem* 2>/dev/null | head -1); echo "Serial port: $PORT"
[ -z "$PORT" ] && { echo "No usbmodem port"; read -n 1 -s -r -p "Press any key."; exit 1; }
.venv-pair/bin/python3 pair_acu.py --port "$PORT" --baud 9600 --max-packet 128 --runs 3 --out pair_results.json
echo; read -n 1 -s -r -p "Done. Press any key to close."

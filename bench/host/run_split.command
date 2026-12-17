#!/bin/bash
# How the pairing messages are split, on the STM32H573I-DK (macOS): flashes the Cortex-M0-instruction-set build, slows the core to
# 32 MHz with the instruction cache off (an M0-class clock), and runs split_sweep.py: hybrid pairings at packet sizes 64 to 512 bytes, with 4 and 8 simulated other
# readers, and with injected byte errors. Results: split_results.json and split_run_log.txt. About 15 minutes.
# Needs STM32CubeProgrammer installed and the board's ST-LINK USB cable connected. TEST ONLY: published setup code.
cd "$(dirname "$0")"
exec > >(tee split_run_log.txt) 2>&1
CLI=$(find /Applications -name STM32_Programmer_CLI -type f 2>/dev/null | head -1)
[ -z "$CLI" ] && { echo "STM32_Programmer_CLI not found"; read -n 1 -s -r -p "Press any key."; exit 1; }
[ -d .venv-pair ] || python3 -m venv .venv-pair
.venv-pair/bin/pip install -q pyserial kyber-py || { echo "pip install failed"; read -n 1 -s -r -p "Press any key."; exit 1; }
img=pair_m0.bin; [ -f "$img" ] || img=../build/pair_m0/pair.bin
[ -f "$img" ] || { echo "image not found: pair_m0.bin. Build it first: make -C ../pair M0=1"; read -n 1 -s -r -p "Press any key."; exit 1; }
echo "--- flashing $img ---"
out=$("$CLI" -c port=SWD freq=4000 -d "$img" 0x08000000 -v 2>&1); rc=$?
echo "$out" | grep -iE "verified|error|fail"
if [ $rc -ne 0 ] || ! echo "$out" | grep -qi "verified successfully"; then
  echo "FLASHING FAILED (programmer exit code $rc)"; read -n 1 -s -r -p "Press any key."; exit 1
fi
"$CLI" -c port=SWD mode=HOTPLUG -rst >/dev/null 2>&1 || { echo "reset failed"; read -n 1 -s -r -p "Press any key."; exit 1; }
sleep 4                                       # boot self-tests (RFC 9383 vector)
PORT=$(ls /dev/cu.usbmodem* 2>/dev/null | head -1); echo "Serial port: $PORT"
[ -z "$PORT" ] && { echo "No usbmodem port"; read -n 1 -s -r -p "Press any key."; exit 1; }
.venv-pair/bin/python3 split_sweep.py --port "$PORT" --baud 9600 --mhz 32 --out split_results.json
echo; read -n 1 -s -r -p "Done. Press any key to close."

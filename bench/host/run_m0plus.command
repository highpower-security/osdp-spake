#!/bin/bash
# Pairing on the STM32H573I-DK for the Cortex-M0+ report (macOS). Flashes the Cortex-M0-instruction-set build, then at 32 MHz and 16 MHz
# (zero flash wait states, instruction cache off) runs SPAKE2+ with ML-KEM-768 at 9,600 baud with every packet at most 200 bytes and 7 other
# readers polled between the blocks of messages; also SPAKE2+ alone and a no-other-readers baseline. Then it writes the PDF report:
#   m0plus_board.json, m0plus_run_log.txt, Pairing_M0plus_report.pdf   About 10 minutes.
# Needs STM32CubeProgrammer installed and the board's ST-LINK USB cable connected. Passwords are never needed. TEST ONLY: published setup code.
cd "$(dirname "$0")"
exec > >(tee m0plus_run_log.txt) 2>&1
CLI=$(find /Applications -name STM32_Programmer_CLI -type f 2>/dev/null | head -1)
[ -z "$CLI" ] && { echo "STM32_Programmer_CLI not found"; read -n 1 -s -r -p "Press any key."; exit 1; }
[ -d .venv-pair ] || python3 -m venv .venv-pair
.venv-pair/bin/pip install -q pyserial kyber-py || { echo "pip install failed"; read -n 1 -s -r -p "Press any key."; exit 1; }
.venv-pair/bin/pip install -q "reportlab>=4.2.5" matplotlib 2>/dev/null || .venv-pair/bin/pip install -q "reportlab==4.2.5" matplotlib 2>/dev/null || echo "(report libraries not installed; send m0plus_board.json instead of the PDF)"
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
.venv-pair/bin/python3 m0plus_bench.py --port "$PORT" --baud 9600 --packet 200 --others 7 --clocks 32,16 --out m0plus_board.json
rc=$?
.venv-pair/bin/python3 make_report.py --board m0plus_board.json --out Pairing_M0plus_report.pdf && open Pairing_M0plus_report.pdf
echo; read -n 1 -s -r -p "Done (benchmark exit code $rc). Press any key to close."

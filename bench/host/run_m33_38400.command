#!/bin/bash
# Pairing on the STM32H573I-DK's native Cortex-M33 build (macOS). Flashes pair.bin, then at 250 MHz (cache on and off), 120, 64, 32 and 16 MHz runs
# SPAKE2+ with ML-KEM-768 at 38,400 baud, every packet at most 200 bytes, 7 other readers polled between the blocks of messages, once with
# software P-256 and once with the on-chip PKA; also a no-other-readers baseline and SPAKE2+ alone. Then it writes the PDF report:
#   m33_board_38400.json, m33_run_log_38400.txt, Pairing_M33_report_38400.pdf   About 15 minutes.
# Needs STM32CubeProgrammer installed and the board's ST-LINK USB cable connected. Passwords are never needed. TEST ONLY: published setup code.
cd "$(dirname "$0")"
exec > >(tee m33_run_log_38400.txt) 2>&1
CLI=$(find /Applications -name STM32_Programmer_CLI -type f 2>/dev/null | head -1)
[ -z "$CLI" ] && { echo "STM32_Programmer_CLI not found"; read -n 1 -s -r -p "Press any key."; exit 1; }
[ -d .venv-pair ] || python3 -m venv .venv-pair
.venv-pair/bin/pip install -q pyserial kyber-py || { echo "pip install failed"; read -n 1 -s -r -p "Press any key."; exit 1; }
# the report libraries are optional: an older Python (3.9) gets a version that still works; if they cannot be installed the benchmark still runs
.venv-pair/bin/pip install -q "reportlab>=4.2.5" matplotlib 2>/dev/null || .venv-pair/bin/pip install -q "reportlab==4.2.5" matplotlib 2>/dev/null || echo "(report libraries not installed; send m33_board_38400.json instead of the PDF)"
img=pair_38400.bin; [ -f "$img" ] || img=../build/pair_38400/pair.bin
[ -f "$img" ] || { echo "image not found: pair_38400.bin. Build it first: make -C ../pair BAUD=38400"; read -n 1 -s -r -p "Press any key."; exit 1; }
echo "--- flashing $img ---"
out=$("$CLI" -c port=SWD freq=4000 -d "$img" 0x08000000 -v 2>&1); rc=$?
echo "$out" | grep -iE "verified|error|fail"
if [ $rc -ne 0 ] || ! echo "$out" | grep -qi "verified successfully"; then
  echo "FLASHING FAILED (programmer exit code $rc)"; read -n 1 -s -r -p "Press any key."; exit 1
fi
"$CLI" -c port=SWD mode=HOTPLUG -rst >/dev/null 2>&1 || { echo "reset failed"; read -n 1 -s -r -p "Press any key."; exit 1; }
sleep 4
PORT=$(ls /dev/cu.usbmodem* 2>/dev/null | head -1); echo "Serial port: $PORT"
[ -z "$PORT" ] && { echo "No usbmodem port"; read -n 1 -s -r -p "Press any key."; exit 1; }
.venv-pair/bin/python3 m33_bench.py --port "$PORT" --baud 38400 --packet 200 --others 7 --out m33_board_38400.json
rc=$?
if .venv-pair/bin/python3 -c "import reportlab, matplotlib" 2>/dev/null; then
  .venv-pair/bin/python3 make_report_m33.py --board m33_board_38400.json --out Pairing_M33_report_38400.pdf && open Pairing_M33_report_38400.pdf
else
  echo "The PDF libraries do not work with this Python; the data is in m33_board_38400.json. Send it to Claude for the report."
fi
echo; read -n 1 -s -r -p "Done (benchmark exit code $rc). Press any key to close."

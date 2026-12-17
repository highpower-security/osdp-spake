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
flash() {
  echo "--- flashing $1 ---"
  "$CLI" -c port=SWD freq=4000 -d "$1" 0x08000000 -v 2>&1 | grep -iE "verified|error|fail"
  "$CLI" -c port=SWD mode=HOTPLUG -rst >/dev/null 2>&1
  sleep 4                                       # boot self-tests (RFC 9383 vector)
  PORT=$(ls /dev/cu.usbmodem* 2>/dev/null | head -1); echo "Serial port: $PORT"
  [ -z "$PORT" ] && { echo "No usbmodem port"; read -n 1 -s -r -p "Press any key."; exit 1; }
}
flash pair_m0.bin
.venv-pair/bin/python3 pair_sweep.py --port "$PORT" --runs 2 --out sweep_m0.json
flash pair.bin
.venv-pair/bin/python3 pair_sweep.py --port "$PORT" --runs 2 --clocks 250:1,32:0,16:0 --backends 0,1 --out sweep_m33.json
echo; read -n 1 -s -r -p "Done. Press any key to close."

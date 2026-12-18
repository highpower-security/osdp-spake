#!/bin/sh
# Builds the crypto for Cortex-M0 (ARMv6-M) and runs it in the M0 emulator: sh m0emu/run.sh [-O2|-Os] [1|32] [m0|m0plus]
# (multiplier cycles: 1 = fast multiplier, as on most M0 parts; 32 = the small multiplier option).
# Needs: arm-none-eabi-gcc, tools/fetch_deps.sh done, pip install unicorn capstone kyber-py
set -e
cd "$(dirname "$0")/.."
OPT=${1:--O2}; MUL=${2:-1}; CORE=${3:-m0}     # CORE: m0 or m0plus (branch timing only)
ROOT=$(cd .. && pwd); MB=$ROOT/deps/mbedtls; ML=$ROOT/deps/mlkem-native
O=$ROOT/build/m0emu$OPT; mkdir -p "$O"; rm -f "$O"/*.o
F="-mcpu=cortex-m0 -mthumb -mfloat-abi=soft $OPT -g -Wall -ffunction-sections -fdata-sections -std=gnu11 -DPAIR_M0 -DMBEDTLS_CONFIG_FILE=\"pair_mbedtls_cfg.h\" -I. -I$MB/include"
for f in m0emu/main.c m0emu/hybrid.c m0emu/start.c spake2p.c ec_sw.c pair_record.c glue.c; do arm-none-eabi-gcc $F -c $f -o "$O/$(basename $f).o"; done
for f in sha256 bignum bignum_core ecp ecp_curves platform_util constant_time; do arm-none-eabi-gcc $F -c "$MB/library/$f.c" -o "$O/mb_$f.o"; done
arm-none-eabi-gcc $F -std=c99 -I../pq -I"$ML/mlkem" -c ../pq/mlkem768.c -o "$O/mlkem.o"
arm-none-eabi-gcc -mcpu=cortex-m0 -mthumb -mfloat-abi=soft -nostartfiles -specs=nano.specs -specs=nosys.specs -Wl,--gc-sections \
  -T m0emu/link.ld -Wl,-Map="$O/m0emu.map" "$O"/*.o -lc -lgcc -o "$O/m0emu.elf" > "$O/link.log" 2>&1 \
  || { cat "$O/link.log"; echo "link failed" >&2; exit 1; }
grep -v "warning: _\|does not take" "$O/link.log" || true     # show other messages; a link failure stops above
arm-none-eabi-objcopy -O binary "$O/m0emu.elf" "$O/m0emu.bin"
arm-none-eabi-size "$O/m0emu.elf"
python3 -I m0emu/run_m0emu.py "$O/m0emu.elf" "$O/m0emu.bin" --mul-cycles "$MUL" --core "$CORE" --json "$O/${CORE}emu_mul$MUL.json"

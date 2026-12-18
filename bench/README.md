# bench: SPAKE2+ with ML-KEM-768 pairing, measured on small processors

Test code for the pairing in `../docs/PAIRING.md`. TEST ONLY: published setup code, test keys, nothing here is a product.
The reader (OSDP PD) side runs on an STM32H573I-DK (Cortex-M33) or, with `M0=1`, as Cortex-M0 instruction-set code; the controller
side is `host/pair_acu.py` (pure Python). Results and what they mean: `../docs/M0-BENCHMARKS.md`.

| Folder | What |
|---|---|
| `pair/` | The reader: SPAKE2+ (RFC 9383, P-256), ML-KEM-768 hybrid, OSDP-style packets at 9,600 baud; board firmware (`main.c`) and a native test build (`native/`) |
| `pair/m0emu/` | The same crypto built for ARMv6-M (Cortex-M0) and run in a Cortex-M0 emulator with M0 instruction timing; checks the hybrid key against the Python controller |
| `host/` | `pair_acu.py` (controller, full run), `pair_sweep.py` (clock sweep), `split_sweep.py` (packet sizes, other readers, line errors), `run_pair.command`, `run_sweep.command`, `run_split.command` (macOS, flash and run), `spake2plus.py` |
| `host/` (M0+ report) | `m0plus_bench.py` and `run_m0plus.command` (board run: 200-byte packets, 7 other readers, 32 and 16 MHz), `m0plus_model.py` (same protocol with the reader's compute time set from emulator cycles), `make_report.py` (PDF; needs reportlab and matplotlib, Python 3.10+) |
| `host/` (M33 report) | `m33_bench.py`, `run_m33.command` (9,600 baud) and `run_m33_38400.command` (38,400 baud) run the M33 build with software P-256 and the PKA at six clock settings; `make_report_m33.py` (PDF). Build the 38,400-baud image with `make -C pair BAUD=38400` (output `build/pair_38400/`; copy `st/` from `build/pair/` first, or run `tools/prepare.py pair_38400`). Data: `results/board/m33_board.json`, `m33_board_38400.json` |
| `tools/` | `check_armv6m.py` (disassembles the M0 image and fails on any instruction outside ARMv6-M), `fetch_deps.sh` (Mbed TLS 3.6.2, mlkem-native 2.0.0, ST HAL; none committed), `prepare.py`, `size_report.py` |
| `results/` | Emulated Cortex-M0 results (JSON) and flash/RAM tables |

## Build and run

```
tools/fetch_deps.sh && tools/prepare.py            # once
make -C pair                                       # Cortex-M33 firmware   -> build/pair/pair.bin
make -C pair M0=1 && make -C pair M0=1 sizes       # Cortex-M0 instruction set -> build/pair_m0/pair.bin (OPT=-Os for size)
make -C pair/native test                           # native test: reader vs Python controller; exit status 0 only if every check passes (for CI)
sh pair/m0emu/run.sh -O2 1 [m0|m0plus]              # Cortex-M0 (or M0+ branch timing) emulation (needs: pip install unicorn capstone kyber-py pyserial)
```

The `M0=1` firmware compiles Mbed TLS, ML-KEM, SPAKE2+ and the reader protocol with `-mcpu=cortex-m0`, links them against the
ARMv6-M C library and libgcc, and turns on Mbed TLS's Thumb-1 multiply assembly. The H573's M33 core runs that code natively.
The clock, serial port and RNG code stays Cortex-M33. The host can change the core clock at run time (`SETCLK`); the serial port's
clock is the 64 MHz HSI, so 9,600 baud holds at every core clock.

**Status:** the emulator results are verified here. An earlier firmware build (before osdp_BUSY and the interrupt receive ring)
passed on the board; its results are in `results/board/`. **The current firmware, with osdp_BUSY and the receive ring, has not yet
been run on a board.** It builds, and its protocol layer passes the native test against the Python controller.

No license is included.

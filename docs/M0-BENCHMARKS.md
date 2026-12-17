# SPAKE2+ with ML-KEM-768 on a Cortex-M0: emulator, checked on an STM32H573 board

Dan DeMerchant, Highpower Security Products · December 16, 2026 · TEST ONLY, nothing here is a product.

This is what the reader's side of the pairing in `PAIRING.md` costs on a Cortex-M0. **The main figures are emulator numbers; the board run at the end
checks them on a Cortex-M33, which is not an M0.** The same C code (Mbed TLS 3.6.2 for P-256 and SHA-256, mlkem-native 2.0.0 for ML-KEM-768) was built for the
ARMv6-M instruction set and run in a Cortex-M0 emulator that counts cycles with the M0's published instruction timing.
Memory is treated as zero wait state. The same code was then run on an STM32H573I-DK (see the end).

## What was run

- The code under test: the reader (verifier) computation for the hybrid pairing, `bench/pair/spake2p.c`, with the software P-256
  back end, Mbed TLS's Thumb-1 multiply assembly, and ML-KEM-768 encapsulation.
- Built with `-mcpu=cortex-m0 -mthumb`, `-O2` (and `-Os`), linked against the ARMv6-M libc and libgcc. The objects contain no
  `UMULL`, `UDIV` or Thumb-2 instructions. The emulator is Unicorn with its Cortex-M0 model, which stops on any instruction an M0
  does not have, so a clean run also shows the code is pure ARMv6-M.
- Cycle rules (ARM Cortex-M0 TRM): most instructions 1 cycle, loads and stores 2, LDM/STM/PUSH/POP 1+N, POP with PC 4+N, taken
  branch 3, BL 4, BX/BLX 3. A multiply takes 1 cycle (the fast-multiplier option, most M0 parts) or 32 (the small option).
- Correctness, all passing on the M0 build: the RFC 9383 P-256 test vector, an ML-KEM-768 encapsulate/decapsulate round trip, and
  the reader's hybrid answer against the Python controller (`host/spake2plus.py` with kyber-py): same `shareV`, the same
  `K_shared` once the Python side decapsulates the reader's ciphertext, and the same `confirmV` and expected `confirmP` tags.
- Reproduce: `sh bench/pair/m0emu/run.sh -O2 1` (or `-Os`, or multiplier cycles `32`). Raw results are in `bench/results/`.

## Reader compute (hybrid pairing, whole reader side)

| Step | Cycles (M0, -O2, 1-cycle multiply) |
|---|---|
| Check the controller's point is on the curve | 24 K |
| Y = y·G + w0·N | 34.4 M |
| T = X − w0·M | 25.7 M |
| Z = y·T | 24.6 M |
| V = y·L | 24.6 M |
| Transcript hash | 0.09 M |
| ML-KEM-768 encapsulation | 2.26 M |
| Key schedule and confirmation tags | 0.56 M |
| **Total** | **112.1 M** |

| Core clock | -O2, fast multiplier | -O2, 32-cycle multiplier | -Os, fast multiplier |
|---|---|---|---|
| Cycles | 112 M | 217 M | 145 M |
| 64 MHz | 1.8 s | 3.4 s | 2.3 s |
| 48 MHz | 2.3 s | 4.5 s | 3.0 s |
| 32 MHz | 3.5 s | 6.8 s | 4.5 s |
| 16 MHz | 7.0 s | 13.5 s | 9.0 s |

- **The elliptic curve is the cost.** SPAKE2+ alone is about 110 M cycles; ML-KEM-768 adds 2.3 M, about 2%. Post-quantum
  protection on the reader is nearly free in CPU time. A variable-base P-256 multiplication here is about 24.6 M cycles (0.5 s at
  48 MHz).
- **A change made during this work:** `ec_sw.c` used to do a full point multiplication by the public scalar 1 when adding X in
  T = X − w0·M. It now adds the point directly. That took the reader from 137 M to 112 M cycles (137 M is what the first emulator run showed, before the change).
- **Time on the 9,600-baud link is separate and about the same size.** The hybrid exchange is 3,066 bytes on the wire (25
  fragments), about 3.2 s. With the reader's compute at 48 MHz the whole pairing is about 6 s.
- **Estimate, not measured:** if the registration record also stored w0·M and w0·N (128 more bytes), two of the multiplications
  disappear (about 49 M cycles), leaving about 63 M cycles, 1.3 s at 48 MHz.

## ML-KEM-768 alone, against published numbers

| Operation | This emulation (cycles) | Published, RP2040 Cortex-M0+, PQClean reference C (arXiv 2603.19340, Table IV) |
|---|---|---|
| Key generation (controller) | 1.90 M | 2.00 M |
| Encapsulation (reader) | 2.26 M | 2.32 M |
| Decapsulation (controller) | 2.76 M | 2.75 M |

The emulation is within about 5% of the published figures, although the library differs (mlkem-native here, PQClean there). That
supports the cycle model. It does not prove it for P-256, which runs different code (Mbed TLS's Thumb-1 assembly). The p256-m
README reports 922 ms for P-256 ECDH at 48 MHz on a Cortex-M0 (about 44 M cycles), against 24.6 M here. p256-m is built for
small code and RAM (about 3 KB of code and 640 B of stack), so the two are not directly comparable. The board run below checks the whole reader, not this single
step.

## Memory

| | Measured |
|---|---|
| ML-KEM-768 encapsulation, stack | 17.2 KB |
| SPAKE2+ with Mbed TLS (P-256, SHA-256), stack and heap | 2.4 KB and 3.4 KB |
| Flash, -O2: Mbed TLS / ML-KEM-768 / libgcc | 20.4 KB / 11.8 KB for all three ML-KEM operations (9.6 KB for encapsulation alone) / 1.3 KB |
| Flash, -Os: Mbed TLS / ML-KEM-768 / libgcc | 16.3 KB / 9.9 KB for all three operations / 1.3 KB |
| Whole M0 test image, text | 38.9 KB at -O2, 33.4 KB at -Os (includes ML-KEM keygen and decapsulation, the RFC test vectors and the harness) |

The two phases run one after the other, so the stack is shared. The reader needs about 17 KB of stack and 3.4 KB of heap, plus its
own message buffers (the 1,184-byte ML-KEM key in, the 1,088-byte ciphertext out, a few hundred bytes of points and tags): **about
23 to 24 KB of RAM** (my sum of the measured parts and the protocol buffers). That is higher than the 14 to 20 KB estimate in
section 8 of `PAIRING.md`; **the measured figures replace it.** RAM, not CPU, is what limits where this fits: a Cortex-M0 part
with 32 KB of RAM can hold it, one with 16 KB cannot without a leaner ML-KEM, and no 8-bit part I found has enough RAM. The ML-KEM
stack figure is for mlkem-native's default configuration; it was not tuned.

## Limits of these numbers

- It is an emulator with the TRM's instruction timing, not silicon. Real M0 parts add flash wait states or a flash cache, which
  usually cost more cycles than shown here. Interrupts, the serial port and the RNG are not modeled.
- The emulated run uses the RFC 9383 test vector's record and a fixed y. The multiplications are constant-flow, so the cycle
  count does not depend on those values.
- The hybrid key schedule is this design's own and has not had an outside review (see `PAIRING.md` section 9). The benchmark and
  its Python controller use the same schedule and SPAKE2+ context strings as `PAIRING.md` section 6 (the first version of the
  benchmark did not; the cycle counts are unchanged by the alignment). It also sends `confirmV` in message 4 only after the
  controller's tag has verified, as the design does.
- The controller's cost (keygen, decapsulation, SPAKE2+ prover) is not measured here; it runs on a larger processor.

## Board run, December 17, 2026

Run on an STM32H573I-DK (Cortex-M33). `pair_m0.bin` is the Cortex-M0 instruction-set build, so the M33 core executes M0 code. The
M33 has a shorter pipeline and cheaper branches than an M0, so this is **not** a Cortex-M0 measurement. It is the same code on
real silicon, and a check on the emulator. Two runs per point, all passed. Cycles are the reader's compute, counted by the board.

| Core clock | Flash wait states | Icache | SPAKE2+ cycles | Hybrid cycles | Hybrid time |
|---|---|---|---|---|---|
| 250 MHz | 5 | on | 98.2 M | 100.5 M | 0.40 s |
| 250 MHz | 5 | off | 153.4 M | 156.9 M | 0.63 s |
| 120 MHz | 3 | off | 123.0 M | 126.1 M | 1.05 s |
| 64 MHz | 1 | off | 101.2 M | 103.4 M | 1.62 s |
| 32 MHz | 0 | off | 94.6 M | 96.6 M | 3.02 s |
| 16 MHz | 0 | off | 94.8 M | 96.7 M | 6.04 s |

- At zero wait states (32 and 16 MHz) the cycle count does not change with the clock, as it should: about 94.7 M for SPAKE2+ and
  96.7 M for the hybrid. The emulator said 112.2 M for the hybrid, so the emulator is about 16% higher than the M33 core. That is
  the direction expected for a slower core. It shows the emulator is not optimistic against this silicon. It does not prove the
  emulator's M0 timing, which would need a real M0 part.
- Hybrid minus SPAKE2+ is about 2.0 M cycles on the board (emulator: ML-KEM encapsulation 2.26 M plus key schedule 0.56 M).
- Flash wait states cost real cycles: at 250 MHz with the instruction cache off the same code takes 62% more cycles than at zero
  wait states, and the cache brings it back to within 4%. A part with no flash cache will pay the wait states.
- Time at an M0-class clock, from the zero-wait-state count: about 2.0 s at 48 MHz and 6.0 s at 16 MHz for the hybrid pairing.
  The emulator figures were 2.34 s and 7.01 s.
- The Cortex-M33 build (not M0 code) takes 57.3 M cycles for SPAKE2+ at zero wait states, and the on-chip P-256 accelerator takes
  11.4 M (45 ms at 250 MHz). The hybrid costs about 1.3 M more with the accelerator.
- Memory on the board, hybrid: stack peak 18.6 KB, heap 3.4 KB, static RAM 10.7 KB. These include the benchmark's packet buffers and
  harness. The emulator's ML-KEM encapsulation stack was 17.2 KB and the SPAKE2+ heap was the same 3,404 B.
- Pairing over the 9,600-baud link took 3.3 to 3.5 s with the compute at 250 MHz, so the link, not the reader, is the long part
  until the reader's clock drops below about 32 MHz.

The raw results are in `bench/results/board/`.

Which code in `pair_m0.bin` is Cortex-M0 only (built with `-mcpu=cortex-m0`; disassembled, no M33-only instructions found):

- Mbed TLS 3.6.2: `sha256.c`, `bignum.c`, `bignum_core.c`, `ecp.c`, `ecp_curves.c`, `platform_util.c`, `constant_time.c`
- ML-KEM-768: `pq/mlkem768.c` with mlkem-native 2.0.0
- This project's reader code: `spake2p.c`, `ec_sw.c`, `pd.c`, `glue.c`, `pair_record.c`
- Linked with the ARMv6-M libc and libgcc (software 64-bit multiply). This is set in the Makefile; the linked library code was not disassembled.

Built for the Cortex-M33 and not part of the timed pairing: `main.c` (clock changes, instruction cache, cycle counter), `ec_hw.c` (the
on-chip P-256 accelerator), the ST HAL, the startup and system files, the RNG, `hpsp_rng.c` and `prime256v1.c`. Because of these the linked
image reports ARMv8-M overall. The Makefile variables are `CRYPTOARCH` (M0) and `ARCH` (board).


Not covered: a real Cortex-M0 or M0+ part, the 32-cycle multiplier option (emulator only: 216.7 M cycles), and any part with a
different flash cache.

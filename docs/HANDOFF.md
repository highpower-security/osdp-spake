# Handoff: starting a new conversation on osdp-spake

Test-only work. Nothing here is a product. Written December 19, 2026 from the repository at commit a92689d.

## What this is

SPAKE2+ (RFC 9383, P-256) with ML-KEM-768 for pairing an OSDP reader (the verifier) with its controller over 9,600-baud RS-485. Four messages: MSG1 1,249 B, MSG2 1,153 B, MSG3 32 B, MSG4 32 B. The key schedule is this project's own design and has had no cryptographer's review. Start with `README.md`, then `docs/PAIRING.md` (sections 1 to 11), `docs/M0-BENCHMARKS.md`, `docs/SPLIT-BENCHMARKS.md` and `docs/BOARD-RUN.md`.

## Where the work stands

- The reader computes in eight steps and answers osdp_BUSY (0x79) until MSG2 is ready (`bench/pair/pd.c`, `spake2p.c`, `PAIRING.md` section 11).
- The board receives by interrupt into a 4 KB ring (`bench/pair/rxring.c`), so polls sent during a compute step are kept.
- Board run, STM32H573I-DK, Cortex-M0 instruction-set build, 7 other readers, packets of at most 200 B: hybrid pairing 8.9 s at 32 MHz and 12.0 s at 16 MHz; all pairings ok, no lost bytes, no CRC errors (commit b9b098d).
- Native runs paced to 9,600 baud cover packet sizes 64 to 512 B, 4 and 8 other readers, and line errors (`docs/SPLIT-BENCHMARKS.md`).
- Reports: `docs/PAIRING-M0PLUS-REPORT.pdf`, `docs/PAIRING-M33-REPORT.pdf`, `docs/PAIRING-M33-38400-REPORT.pdf`.
- Cortex-M0 figures come from an emulator (zero wait states) and from the M33 board running the M0 instruction set. No real Cortex-M0 or M0+ part has been tested.

## How to run things

- Native test (PC): `sh bench/pair/native/test.sh`
- Emulator: `sh bench/pair/m0emu/run.sh -O2 1`
- Board: Dan runs `./run_pair.command` and `./run_sweep.command` in Terminal on GreyArt (`~/Downloads/pair-sweep`). The Linux workspace has no USB, so Claude cannot run the board.
- Boards: STM32H573I-DK (serial `/dev/cu.usbmodem21103`) and NUCLEO-N657X0-Q.

## Open items

1. The longest compute step is about 0.72 s at 48 MHz and 2.15 s at 16 MHz, so the reader can stay silent longer than the usual 200 ms reply window. Fixing that needs restartable P-256 multiplication (`MBEDTLS_ECP_RESTARTABLE`).
2. Test on a real Cortex-M0 or M0+ part, and on a part with the 32-cycle multiplier option.
3. Key schedule and confirmation design need outside review.
4. Optional: a context-struct refactor with no static state; rename `hpsp_rng` and the `HPSP-H573-BENCH` identity; fix the stray comment in `bench/pq/mlkem768_config.h`; move `PAIRING.md` section 10 (HPSP comparison) to its own file.

## Rules

- Do not modify hpsp-virtual-acu. Everything goes to osdp-spake. The virtual ACU will not use RS-485. PR #40 there is closed; PR #41 is not ours.
- Builds are TEST ONLY: published test keys and setup code "20261215" (the controller's wrong code is "20261216").
- No license for osdp-spake ("no license at the moment"). Do not add one unless Dan asks.
- Passwords are typed only in Terminal, never in chat. Dan submits public posts and issues himself; Claude only fills forms.
- Say "hardware that is in service for years". No hardware goes on the wall with this project.
- UI wording is friendly. The public does not know "post-quantum".
- Show the full LinkedIn post after every edit. A "technical TXT" request means plain technical text, not a flier.
- U.S. English spelling.
- Clone with plain `git clone` (the GitHub GraphQL API is not available in the workspace). The repo is `highpower-security/osdp-spake` (formerly `danoplus-svg`); `git push origin HEAD:main` works.

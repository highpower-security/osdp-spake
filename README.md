# osdp-spake

Design notes and C sketches for pairing an OSDP reader (PD) with its controller (ACU) over 9600-baud RS-485 using SPAKE2+ (RFC 9383, P-256) combined with ML-KEM-768 (FIPS 203). No key is sent on the bus, and the result is meant to stay safe against a quantum computer that later attacks a recorded pairing. The shared secret is a 256-bit key for an AES-256 secure channel.

## Contents

- `docs/PAIRING.md` is the full write-up: the plain-English procedure, the C sketches between the steps, Cortex-M0 load estimates, and a list of known limits.
- `sketches/` holds the same C code as separate files, one per step. They are illustrative and have not been compiled or tested.
- `docs/M0-BENCHMARKS.md` is what the reader's side costs on a Cortex-M0, measured in a Cortex-M0 emulator with the real code (cycles, flash, RAM), checked against published figures.
- `docs/HANDOFF.md` is a short summary of the state of the work, for starting a new conversation.
- `docs/BOARD-RUN.md` is a flowchart of what the benchmark does on the board.
- `docs/SPLIT-BENCHMARKS.md` is what splitting the messages into packets costs: packet sizes from 64 to 512 bytes, other readers on the bus, and line errors (native runs paced to 9,600 baud).
- `docs/PAIRING-M0PLUS-REPORT.pdf` is the report for a Cortex-M0+: the pairing at 9,600 baud with packets of at most 200 bytes and 7 other readers on the bus, measured on the STM32H573I-DK (32 and 16 MHz) and projected from the Cortex-M0+ emulator to 16 to 64 MHz.
- `docs/PAIRING-M33-REPORT.pdf` and `docs/PAIRING-M33-38400-REPORT.pdf` are the reports for the Cortex-M33 build on the STM32H573I-DK at 9,600 and 38,400 baud (packets of at most 200 bytes, 7 other readers), with software P-256 and the on-chip PKA accelerator at 250 (cache on and off), 120, 64, 32 and 16 MHz. Hybrid pairing with 7 other readers at 250 MHz with the cache on: 6.15 s (software) and 5.90 s (PKA) at 9,600 baud; 2.23 s and 2.06 s at 38,400 baud. At 16 MHz: 9.62 s and 6.71 s at 9,600; 5.73 s and 2.86 s at 38,400. 96 of 96 pairings succeeded in each run. Test keys only; the key schedule has had no outside review.
- `bench/` is that code: the reader's SPAKE2+ with ML-KEM-768 and OSDP packets at 9,600 baud, firmware for the STM32H573I-DK (Cortex-M33 build and a Cortex-M0 instruction-set build), a native test, the emulator, and the host scripts. See `bench/README.md`.

## Status

- This is a sketch, not a finished design. The key schedule and the AES-256-CCM channel are this project's own design. They are not an adopted OSDP, IETF or SIA standard and have not had a cryptographer's review.
- The Cortex-M0 figures in `docs/M0-BENCHMARKS.md` are emulator results (Cortex-M0 instruction timing, zero wait states), not measurements on silicon. Section 8 of the write-up is older: it mixes published figures and estimates, and the measured figures replace it where they differ. The same Cortex-M0 build has been run on an STM32H573I-DK (a Cortex-M33 core, so not a true M0): 96.6 M cycles for the hybrid reader at zero wait states against the emulator's 112.2 M. No real Cortex-M0 part has been tested.
- Section 9 of the write-up lists known limits, including the 200 ms OSDP reply deadline, code strength on stolen readers, and the quantum attacker who is active during pairing.
- The benchmark code in `bench/` started as a pairing benchmark for the STM32H573 and now lives only in this repository. It is a test build with published test keys only.

## Contributors

- **Daniel DeMerchant** (Highpower Security Products) — project author, design, and hardware testing
- **Claude** — implementation, write-up, and benchmark tooling
- **Gemini Neon** — security, firmware, and protocol review
- **OpenAI Astra 6.3** — security, firmware, and protocol review
- **Qwen4** — security, firmware, and protocol review
- **Amazon Bedrock Ergo** — security, firmware, and protocol review

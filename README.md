# osdp-spake

Design notes and C sketches for pairing an OSDP reader (PD) with its controller (ACU) over 9600-baud RS-485 using SPAKE2+ (RFC 9383, P-256) combined with ML-KEM-768 (FIPS 203). No key is sent on the bus, and the result is meant to stay safe against a quantum computer that later attacks a recorded pairing. The shared secret is a 256-bit key for an AES-256 secure channel.

## Contents

- `docs/PAIRING.md` is the full write-up: the plain-English procedure, the C sketches between the steps, Cortex-M0 load estimates, and a list of known limits.
- `sketches/` holds the same C code as separate files, one per step. They are illustrative and have not been compiled or tested.

## Status

- This is a sketch, not a finished design. The key schedule and the AES-256-CCM channel are this project's own design. They are not an adopted OSDP, IETF or SIA standard and have not had a cryptographer's review.
- The Cortex-M0 figures come from published sources or are estimates. Nothing here has been measured on a Cortex-M0. Section 8 of the write-up marks which is which.
- Section 9 of the write-up lists known limits, including the 200 ms OSDP reply deadline, code strength on stolen readers, and the quantum attacker who is active during pairing.
- The benchmark firmware that the function names follow lives in the hpsp-virtual-acu repository (pull request 40, `firmware/bench-stm32h573/pair/`). It is a test build with published test keys only.

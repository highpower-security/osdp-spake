# What the benchmark does on real hardware

Test only. Published test keys and the test setup code are used. Nothing here is for hardware in service.

The board is an STM32H573I-DK (Cortex-M33, 250 MHz). The M0 image uses Cortex-M0 instructions only, so the board runs the same code a Cortex-M0 would. It is an approximation, not a Cortex-M0 measurement.

## Whole run

```mermaid
flowchart TD
    A["Mac script flashes the board<br/>pair_m0.bin, then pair.bin"] --> B["Board boots and self-tests<br/>RFC 9383 test vector"]
    B --> C["Host sets the core clock<br/>250, 120, 64, 32, 16 MHz"]
    C --> D["Pairing runs, both modes<br/>SPAKE2+ then hybrid, 2 runs each"]
    D --> E["Host reads the report<br/>cycles per step, stack, heap"]
    E --> F{"More clocks to test?"}
    F -- yes --> C
    F -- no --> G["Second image, same sweep"]
    G --> H["Save sweep_m0.json, sweep_m33.json, sweep_run_log.txt"]
```

## One pairing exchange

```mermaid
sequenceDiagram
    participant H as Host (Python controller)
    participant B as Board (reader)
    H->>B: MSG1 shareP (65 B) + ML-KEM key (1,184 B)
    Note over B: Reader computes, cycles counted by the board
    B->>H: MSG2 shareV (65 B) + ciphertext (1,088 B)
    Note over H: Decapsulate, hash, HKDF
    H->>B: MSG3 confirmP (32 B)
    Note over B: Checks confirmP only if an exchange is pending
    B->>H: MSG4 confirmV (32 B), or one zero byte if confirmP failed
    Note over H: Verifies confirmV
```

Each message is split into OSDP MFG/MFGREP fragments at 9,600 baud, so the link time is about 3.2 s per pairing at every clock. The reader compute time is the part that changes with the clock.

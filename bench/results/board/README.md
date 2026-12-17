# Board run, December 17, 2026

STM32H573I-DK (Cortex-M33), test build, published test keys only. Produced by `bench/host/run_pair.command` and `run_sweep.command`
from the pair-sweep package built at commit f898a4c.

- `pair_results.json`, `pair_run_log.txt`: quick run of the M33 build at 250 MHz (self-tests, 3 pairings per mode and backend, the
  sequence and fragment tests, throughput).
- `sweep_m0.json`: the Cortex-M0 instruction-set build (`build=m0-isa`) swept over 250, 120, 64, 32 and 16 MHz.
- `sweep_m33.json`: the Cortex-M33 build, software and on-chip P-256 accelerator, at 250, 32 and 16 MHz.
- `sweep_run_log.txt`: the console log of both sweeps.

The table and the reading of these numbers are in `docs/M0-BENCHMARKS.md`. The M33 core is not an M0; see the limits there.

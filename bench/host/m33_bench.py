#!/usr/bin/env python3
"""Board run for the Cortex-M33 benchmark: SPAKE2+ with ML-KEM-768 pairing at 9,600 baud, every packet at most 200 bytes, with the controller
polling 7 other readers between the blocks of pairing messages, on the STM32H573I-DK running its native Cortex-M33 build (pair.bin).

For each (core clock, instruction cache) point the board is told to switch (SETCLK; flash wait states follow ST's table), then, for the
software P-256 backend (Mbed TLS) and for the on-chip PKA accelerator:
  - hybrid pairing with 7 other readers on the bus          --runs times
  - hybrid pairing with no other readers (baseline)        --base-runs times
  - SPAKE2+ alone with 7 other readers on the bus          --runs times
and the reader's cycles per step, memory use, receive-ring losses and CRC errors are read back after every pairing.
The other readers are simulated as in m0plus_bench.py (7 polls after every fragment, 21.7 ms each, nothing answers).

  python3 m33_bench.py --port /dev/cu.usbmodemXXXX --out m33_board.json
TEST ONLY: published test keys and setup code.
"""
import argparse, json, os, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pair_acu as pa
import spake2plus as s
from m0plus_bench import one, line

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True); ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--packet", type=int, default=200); ap.add_argument("--others", type=int, default=7)
    ap.add_argument("--clocks", default="250:1,250:0,120:0,64:0,32:0,16:0", help="MHz:icache, comma list (wait states: 0 up to 38 MHz, 1 at 64, 3 at 120, 5 at 250)")
    ap.add_argument("--runs", type=int, default=3); ap.add_argument("--base-runs", type=int, default=2)
    ap.add_argument("--other-ms", type=float, default=None, help="per other reader: 8-byte poll + 8-byte ACK on the wire + 5 ms turnaround (computed from --baud)"); ap.add_argument("--out", default="m33_board.json")
    a = ap.parse_args()
    if a.other_ms is None: a.other_ms = round(2 * 80.0 / a.baud * 1000 + 5, 1)
    w0, w1 = s.derive_w(pa.CODE, pa.ID_P, pa.ID_V)
    link = pa.Link(a.port, a.baud, a.packet); link.attempts = 10; link.reply_timeout = 0.25; link.other_s = a.other_ms / 1000.0
    time.sleep(0.3); link.ser.reset_input_buffer()
    boot = pa.report(link)
    print(f"Reader: {boot.get('platform')}  build={boot.get('build')}  RFC 9383 self-test sw={boot.get('selftest_sw')} hw={boot.get('selftest_hw')} (0 = pass)")
    if "M0" in str(boot.get("build", "")).upper(): print("WARNING: this is the Cortex-M0-instruction-set image; flash pair.bin (make -C pair)")
    backends = [0] + ([1] if boot.get("selftest_hw") == "0" else [])
    if len(backends) == 1: print("WARNING: the PKA self-test did not pass; software backend only")
    res = {"boot": boot, "baud": a.baud, "max_packet": a.packet, "others": a.others, "other_ms": a.other_ms, "points": []}
    bad = 0; native = a.clocks == "native"
    for spec in (["native"] if native else a.clocks.split(",")):
        mhz, ic = (int(boot.get("mhz", 1000)), 0) if native else [int(x) for x in spec.split(":")]
        if not native:
            try: link.send_message(0x07, struct.pack("<HB", mhz, ic))
            except RuntimeError as e: print(f"{mhz} MHz refused by the board ({e}); skipped"); continue
            time.sleep(0.3); link.ser.reset_input_buffer()
        for backend in (backends if not native else [0]):
            bn = "PKA" if backend else "software"
            for name, hybrid, others, runs in (("hybrid, %d other readers" % a.others, 1, a.others, a.runs), ("hybrid, no other readers", 1, 0, a.base_runs),
                                               ("SPAKE2+ alone, %d other readers" % a.others, 0, a.others, a.runs)):
                print(f"{mhz} MHz icache {ic}, {bn} P-256, {name}")
                link.others = others; link.max_packet = a.packet; link.ber = 0.0
                pa.cfg(link, hybrid, backend)
                rs = []
                for i in range(runs):
                    r = one(link, hybrid, w0, w1, mhz); r.update(mhz=mhz, icache=ic, backend=backend, hybrid=hybrid, others_n=others)
                    print(line(r, f"run {i + 1}"), flush=True)
                    if not r["ok"]: bad += 1
                    rs.append(r)
                res["points"].append({"mhz": mhz, "icache": ic, "backend": backend, "hybrid": hybrid, "others": others, "runs": rs})
        json.dump(res, open(a.out, "w"), indent=1)
    print("saved", a.out, "-", "all pairings ok" if not bad else f"{bad} pairings FAILED")
    sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()

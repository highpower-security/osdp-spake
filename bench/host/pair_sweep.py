#!/usr/bin/env python3
"""Clock sweep of the pairing benchmark: for each core clock (and instruction-cache setting) the board is told to change its
clock (SETCLK), then runs SPAKE2+ alone and hybrid with ML-KEM-768 a few times, and the reader's cycle counts per step are
collected. Cycles are the portable number; milliseconds are cycles / MHz. Run it against pair_m0.bin (the crypto built for the
Cortex-M0 instruction set) to approximate a small reader, or pair.bin (Cortex-M33 code, with the PKA accelerator as backend 1).

  python3 pair_sweep.py --port /dev/cu.usbmodemXXXX --out sweep_m0.json
  --clocks 250:1,250:0,120:0,64:0,32:0,16:0   (MHz:icache; the default). --extended adds 8:0 and 4:0 (slow: minutes per pairing).
Wait states: 0 up to 38 MHz, so 32 MHz and below are the zero-wait-state points; 64 MHz has 1; 120 has 3; 250 has 5.
Needs: pyserial, kyber-py. TEST ONLY: published setup code.
"""
import argparse, json, os, statistics, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pair_acu as pa
import spake2plus as s

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True); ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--max-packet", type=int, default=128); ap.add_argument("--runs", type=int, default=2)
    ap.add_argument("--clocks", default="250:1,250:0,120:0,64:0,32:0,16:0"); ap.add_argument("--extended", action="store_true")
    ap.add_argument("--backends", default="0", help="0 = software P-256, 1 = PKA (M33 build only); comma list")
    ap.add_argument("--compute-timeout", type=float, default=300.0); ap.add_argument("--out", default="sweep.json")
    a = ap.parse_args()
    clocks = [tuple(int(x) for x in c.split(":")) for c in (a.clocks + (",8:0,4:0" if a.extended else "")).split(",")]
    backends = [int(b) for b in a.backends.split(",")]
    w0, w1 = s.derive_w(pa.CODE, pa.ID_P, pa.ID_V)
    link = pa.Link(a.port, a.baud, a.max_packet); time.sleep(0.3); link.ser.reset_input_buffer()
    boot = pa.report(link)
    print(f"Reader: {boot.get('platform')}  build={boot.get('build')}  RFC 9383 self-test sw={boot.get('selftest_sw')} hw={boot.get('selftest_hw')} (0 = pass)")
    out = {"boot": boot, "baud": a.baud, "max_packet": a.max_packet, "points": []}
    print(f"{'MHz':>4} {'icache':>6} {'WS':>2} {'mode':8} {'backend':>7} {'reader cycles (min, passed runs)':>28} {'ms':>9}   {'wall s':>7}  passed")
    for mhz, ic in clocks:
        try:
            link.send_message(0x07, struct.pack("<HB", mhz, ic))
        except RuntimeError as e:
            print(f"{mhz:>4} MHz refused by the board ({e}); skipped"); continue
        time.sleep(0.2); link.ser.reset_input_buffer()
        for backend in backends:
            if backend == 1 and boot.get("selftest_hw") == "99": continue
            for hybrid in (0, 1):
                link.send_message(0x01, bytes([backend, hybrid]) + struct.pack("<H", a.max_packet))
                runs = []
                for i in range(a.runs):
                    r = pa.pair_once(link, hybrid, w0, w1, compute_timeout=a.compute_timeout)
                    d = pa.report(link)
                    if d.get("k_shared_check") != r["k_shared_check"]: r["ok"] = False
                    r["cycles"] = {k[4:]: int(v) for k, v in d.items() if k.startswith("cyc_") and not k.startswith("cyc_keypad")}
                    r["report"] = {k: d[k] for k in ("mhz", "flash_ws", "icache", "stack_peak", "heap_arena", "static_ram", "build", "backend",
                                                  "busy_replies", "rx_lost", "crc_errors") if k in d}
                    runs.append(r)
                # all raw runs are kept; the timing comes from the runs that passed only, and is blank when none did
                good = [r for r in runs if r["ok"]]; rp = runs[-1]["report"]
                c = min(r["cycles"]["total"] for r in good) if good else None
                med = int(statistics.median(r["cycles"]["total"] for r in good)) if good else None
                wall = min(r["wall_s"] for r in good) if good else None
                cs = f"{c:>28,}" if c is not None else f"{'(no run passed)':>28}"
                ms = f"{c/mhz/1000:>9.1f}" if c is not None else f"{'-':>9}"
                ws = f"{wall:>7.1f}" if wall is not None else f"{'-':>7}"
                print(f"{mhz:>4} {ic:>6} {rp.get('flash_ws','?'):>2} {'hybrid' if hybrid else 'SPAKE2+':8} {backend:>7} {cs} {ms}   {ws}  {len(good)}/{len(runs)}")
                out["points"].append({"mhz": mhz, "icache": ic, "backend": backend, "hybrid": hybrid, "runs": runs,
                                      "pass_count": len(good), "run_count": len(runs),
                                      "best_total_cycles": c, "median_total_cycles": med, "all_ok": len(good) == len(runs)})
    last = [p for p in out["points"] if p["hybrid"]]
    if last:
        rp = last[-1]["runs"][-1]["report"]
        print(f"Memory (since the last CFG; hybrid): stack peak {rp.get('stack_peak')} B, heap {rp.get('heap_arena')} B, static RAM {rp.get('static_ram')} B")
    json.dump(out, open(a.out, "w"), indent=1); print("saved", a.out)
    bad = [p for p in out["points"] if not p["all_ok"]]
    if boot.get("selftest_sw") != "0": bad.append({"mhz": "-", "hybrid": "-", "pass_count": "self-test"})
    if bad:
        print("FAILED at:", "; ".join(f"{p['mhz']} MHz {'hybrid' if p['hybrid'] else 'SPAKE2+'} ({p['pass_count']}/{p.get('run_count', '?')} passed)" for p in bad)); sys.exit(1)
    print("all runs passed")

if __name__ == "__main__":
    main()

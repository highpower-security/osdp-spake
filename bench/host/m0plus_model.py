#!/usr/bin/env python3
"""Pairing time on a Cortex-M0 / M0+ at clocks the H573 board cannot run at zero wait states, by model.

The reader is pd_native (the same reader code, on a pseudo-terminal) paced to 9,600 baud, with each of its eight compute steps
stretched to the time the Cortex-M0 or M0+ emulator's cycle count takes at the chosen clock (PD_STEP_MS). The controller is the same
pair_acu.py as on the board: 200-byte packets, 7 other readers polled between the blocks. So the link, the polls, the osdp_BUSY
answers and the retries are real protocol behavior; only the reader's compute time is imposed from the emulator's cycle counts.

  python3 m0plus_model.py --results ../results --out m0plus_model.json
Cycle sources (bench/results): m0emu_O2_mul1.json, m0emu_O2_mul32.json (Cortex-M0 timing), m0plusemu_O2_mul1.json, m0plusemu_O2_mul32.json
(Cortex-M0+ timing: taken branch 2 cycles, BL 3, BX 2, POP PC 3+N; ARM DDI 0484 table 3-1). Zero-wait-state memory.
With --board FILE (from m0plus_bench.py) it also re-runs the board's own measured per-step cycles at the board's clocks, so the
model can be compared with what the board did.
"""
import argparse, json, os, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pair_acu as pa
import spake2plus as s

STEPS = ["check_x", "share_y", "t_point", "z_point", "v_point", "transcript", "kem_encaps", "keys"]
PD = os.path.join(HERE, "..", "pair", "native", "pd_native")

def start_reader(step_ms):
    env = dict(os.environ, PD_BAUD="9600", PD_STEP_MS=",".join(str(int(round(x))) for x in step_ms))
    p = subprocess.Popen([PD], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    line = p.stdout.readline()
    port = line.split()[1]
    return p, port

def run_case(name, step_ms, hybrid, others, runs, packet):
    p, port = start_reader(step_ms)
    try:
        w0, w1 = s.derive_w(pa.CODE, pa.ID_P, pa.ID_V)
        link = pa.Link(port, 9600, packet); link.pace = 9600; link.reply_timeout = 0.25; link.attempts = 10; link.others = others
        time.sleep(0.3); link.ser.reset_input_buffer()
        pa.cfg(link, hybrid)
        out = []
        for i in range(runs):
            r = pa.pair_once(link, hybrid, w0, w1, compute_timeout=120.0)
            r["case"] = name; r["hybrid"] = hybrid; r["others_n"] = others
            r["reader_compute_s"] = sum(step_ms) / 1000.0
            out.append(r)
            print(f"  {name:34} {'hybrid ' if hybrid else 'SPAKE2+'} others {others}: ok={r['ok']} wall {r['wall_s']:.2f} s "
                  f"(busy {r['phases']['reader_busy_s']:.2f}) longest packet {max(r['max_tx_packet'], r['max_rx_packet'])} B "
                  f"retries {r['retries']} longest gap {r['max_other_gap_s']:.2f} s", flush=True)
        return out
    finally:
        p.kill(); p.wait()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(HERE, "..", "results")); ap.add_argument("--out", default="m0plus_model.json")
    ap.add_argument("--board"); ap.add_argument("--packet", type=int, default=200); ap.add_argument("--others", type=int, default=7)
    ap.add_argument("--runs", type=int, default=2)
    ap.add_argument("--clocks", default="16,24,32,48,64"); ap.add_argument("--clocks32", default="16,32,48")
    a = ap.parse_args()
    load = lambda f: json.load(open(os.path.join(a.results, f)))["reader_steps_cycles"]
    cyc = {("m0plus", 1): load("m0plusemu_O2_mul1.json"), ("m0", 1): load("m0emu_O2_mul1.json"), ("m0", 32): load("m0emu_O2_mul32.json")}
    if os.path.exists(os.path.join(a.results, "m0plusemu_O2_mul32.json")): cyc[("m0plus", 32)] = load("m0plusemu_O2_mul32.json")
    cases = []
    for mhz in [int(x) for x in a.clocks.split(",")]:
        cases.append((f"M0+ {mhz} MHz, 1-cycle multiply", [cyc[("m0plus", 1)][k] / mhz / 1000 for k in STEPS], mhz, "m0plus", 1))
    for mhz in [int(x) for x in a.clocks32.split(",")]:
        if ("m0plus", 32) in cyc:
            cases.append((f"M0+ {mhz} MHz, 32-cycle multiply", [cyc[("m0plus", 32)][k] / mhz / 1000 for k in STEPS], mhz, "m0plus", 32))
    cases.append(("M0 48 MHz, 1-cycle multiply", [cyc[("m0", 1)][k] / 48 / 1000 for k in STEPS], 48, "m0", 1))
    if a.board:                                             # the board's own per-step cycles, replayed through the model
        b = json.load(open(a.board))
        for pt in b["points"]:
            if pt["hybrid"] == 1 and pt["others"] == a.others and pt["runs"]:
                c = pt["runs"][-1]["cycles"]
                cases.append((f"board replay {pt['mhz']} MHz", [c[k] / pt["mhz"] / 1000 for k in STEPS], pt["mhz"], "board", 1))
    res = {"packet": a.packet, "others": a.others, "cases": []}
    for name, ms, mhz, core, mul in cases:
        print(f"{name}: steps (ms) " + ", ".join(f"{x:.0f}" for x in ms))
        pts = {"name": name, "mhz": mhz, "core": core, "mul": mul, "step_ms": ms, "runs": {}}
        pts["runs"]["hybrid_others"] = run_case(name, ms, 1, a.others, a.runs, a.packet)
        pts["runs"]["hybrid_alone"] = run_case(name, ms, 1, 0, 1, a.packet)
        if mhz in (16, 48) and core == "m0plus" and mul == 1:
            pts["runs"]["spake_others"] = run_case(name, ms, 0, a.others, 1, a.packet)
        res["cases"].append(pts)
        json.dump(res, open(a.out, "w"), indent=1)
    bad = [r for c in res["cases"] for v in c["runs"].values() for r in v if not r["ok"]]
    print("saved", a.out, "-", "all pairings ok" if not bad else f"{len(bad)} FAILED")
    sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()

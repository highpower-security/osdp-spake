#!/usr/bin/env python3
"""How the pairing messages are split: hybrid pairings at several packet sizes, with simulated other readers on the bus, and with
injected byte errors. For each run it records the wall time, the time in each phase (MSG1 transfer, reader busy, MSG2 transfer,
MSG3 and MSG4), polls, bytes on the wire, retries and the longest time any other reader went without a poll.

  python3 split_sweep.py --port /dev/pts/3 --pace 9600            # native reader (pd_native with PD_BAUD=9600), paced to 9,600 baud
  python3 split_sweep.py --port /dev/cu.usbmodemXXXX              # board: the serial port sets the pace
TEST ONLY: published setup code.
"""
import argparse, json, math, os, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pair_acu as pa
import spake2plus as s

MSG = (1249, 1153, 32, 32)          # hybrid payloads: MSG1, MSG2, MSG3, MSG4

def fragments(max_packet):
    room = max_packet - 16          # 8 bytes of OSDP packet, 8 of fragment header
    return [math.ceil(n / room) for n in MSG]

def min_wire_bytes(max_packet):
    """Every fragment costs 16 bytes of overhead plus an 8-byte poll or ACK the other way, so: payload + 24 per fragment."""
    return sum(MSG) + 24 * sum(fragments(max_packet))

def run(link, w0, w1, size, others, ber, runs):
    link.max_packet = size; link.others = others; link.ber = 0.0
    pa.cfg(link, 1)                                                     # CFG itself is sent without errors
    out = []
    for i in range(runs):
        link.ber = ber
        r = pa.pair_once(link, 1, w0, w1)
        link.ber = 0.0
        r.update(size=size, ber=ber, fragments=sum(fragments(size)), min_wire_bytes=min_wire_bytes(size),
                 wire_bytes=r["bytes_to_reader"] + r["bytes_from_reader"])
        out.append(r)
        print(f"  size {size:4} others {others} ber {ber:g}: ok={r['ok']} wall {r['wall_s']:.2f} s"
              f" (MSG1 {r['phases']['msg1_s']:.2f}, busy {r['phases']['reader_busy_s']:.2f}, MSG2 {r['phases']['msg2_s']:.2f},"
              f" MSG3+4 {r['phases']['msg3_msg4_s']:.2f}) polls {r['packets']} wire {r['wire_bytes']} (min {r['min_wire_bytes']})"
              f" retries {r['retries']} busy {r['busy_replies']} corrupt {r['corrupt_to_reader']}/{r['corrupt_from_reader']}"
              f" longest other gap {r['max_other_gap_s']:.2f} s", flush=True)
    return out

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True); ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--pace", type=int, default=0, help="pace the controller's writes (native runs: use the reader's PD_BAUD)")
    ap.add_argument("--reply-timeout", type=float, default=0.25)
    ap.add_argument("--sizes", default="64,128,160,200,256,512")
    ap.add_argument("--others", default="4,8", help="other-reader counts for the bus test")
    ap.add_argument("--other-sizes", default="128,200,256,512")
    ap.add_argument("--bers", default="1e-4,1e-3"); ap.add_argument("--ber-sizes", default="128,200,512")
    ap.add_argument("--runs", type=int, default=2); ap.add_argument("--ber-runs", type=int, default=3)
    ap.add_argument("--mhz", type=int, default=0, help="board only: set the core clock first (250, 120, 64, 32 or 16), instruction cache off")
    ap.add_argument("--out", default="split_results.json")
    a = ap.parse_args()
    ints = lambda t: [int(x) for x in t.split(",") if x]
    w0, w1 = s.derive_w(pa.CODE, pa.ID_P, pa.ID_V)
    link = pa.Link(a.port, a.baud, 128); link.pace = a.pace; link.reply_timeout = a.reply_timeout; link.attempts = 10
    time.sleep(0.3); link.ser.reset_input_buffer()
    if a.mhz:
        link.send_message(0x07, struct.pack("<HB", a.mhz, 0))          # a NAK (refused clock) raises an error
    rep = pa.report(link)
    res = {"reader": {k: rep.get(k) for k in ("platform", "mhz", "build", "backend")}, "pace": a.pace, "reply_timeout_s": a.reply_timeout,
           "sizes": [], "others": [], "errors": []}
    print("1. packet size alone"); [res["sizes"].extend(run(link, w0, w1, z, 0, 0.0, a.runs)) for z in ints(a.sizes)]
    print("2. with other readers on the bus")
    for n in ints(a.others):
        for z in ints(a.other_sizes): res["others"].extend(run(link, w0, w1, z, n, 0.0, 1))
    print("3. with byte errors")
    for b in [float(x) for x in a.bers.split(",") if x]:
        for z in ints(a.ber_sizes): res["errors"].extend(run(link, w0, w1, z, 0, b, a.ber_runs))
    json.dump(res, open(a.out, "w"), indent=1)
    bad = [r for k in ("sizes", "others", "errors") for r in res[k] if not r["ok"]]
    print("saved", a.out, "-", "all pairings ok" if not bad else f"{len(bad)} pairings FAILED")
    sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Board run for the Cortex-M0 / M0+ pairing report: SPAKE2+ with ML-KEM-768 (and SPAKE2+ alone for comparison) at 9,600 baud,
every packet at most 200 bytes, with the controller polling 7 other readers between the blocks of pairing messages.

The reader is the M0-instruction-set build (pair_m0.bin) on the STM32H573I-DK. For each core clock the board is told to switch
(SETCLK, instruction cache off, zero flash wait states at 32 MHz and below), then:
  - hybrid pairing with 7 other readers on the bus   (the case asked for)           --runs times
  - SPAKE2+ alone with 7 other readers on the bus                                    --runs times
  - hybrid pairing with no other readers (baseline: what the 7 readers cost)        --base-runs times
and the reader's cycle counts per step, receive-ring losses and CRC errors are read back after every pairing.

How the 7 other readers are simulated: after every fragment exchange of the pairing (and between retries to a reader that is
silent in a compute step) the controller sends one 8-byte osdp_POLL to each of addresses 2..8 on the same serial line, then lets
pass the time a reader's 8-byte osdp_ACK and the line turnaround would take (--other-ms, default 21.7 ms = 8.3 ms of ACK + 5 ms turnaround
+ 8.3 ms for the poll itself, which the real UART takes to send). No device answers at those addresses, so the board receives, and
ignores, 7 polls per fragment, as a real reader on a shared bus would.

  python3 m0plus_bench.py --port /dev/cu.usbmodemXXXX --out m0plus_board.json
TEST ONLY: published test keys and setup code.
"""
import argparse, json, os, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pair_acu as pa
import spake2plus as s

def one(link, hybrid, w0, w1, mhz):
    r = pa.pair_once(link, hybrid, w0, w1, compute_timeout=120.0)
    d = pa.report(link)
    r["cycles"] = {k[4:]: int(v) for k, v in d.items() if k.startswith("cyc_") and not k.startswith("cyc_keypad")}
    r["report"] = {k: d[k] for k in ("mhz", "flash_ws", "icache", "stack_peak", "heap_arena", "static_ram", "build", "backend",
                                      "busy_replies", "rx_lost", "crc_errors", "packets_in", "packets_out") if k in d}
    if d.get("k_shared_check") != r["k_shared_check"]: r["ok"] = False        # the reader and controller must hold the same key
    r["reader_compute_s"] = r["cycles"].get("total", 0) / (mhz * 1e6)
    return r

def line(r, tag):
    ph = r["phases"]
    return (f"  {tag}: ok={r['ok']} wall {r['wall_s']:.2f} s (MSG1 {ph['msg1_s']:.2f}, reader busy {ph['reader_busy_s']:.2f}, MSG2 {ph['msg2_s']:.2f}, "
            f"MSG3+4 {ph['msg3_msg4_s']:.2f}) reader compute {r['reader_compute_s']:.2f} s, longest packet {max(r['max_tx_packet'], r['max_rx_packet'])} B, "
            f"polls {r['packets']}+{r['other_polls']} others, retries {r['retries']}, BUSY {r['busy_replies']}, "
            f"rx_lost {r['report'].get('rx_lost')}, crc_errors {r['report'].get('crc_errors')}, longest gap for another reader {r['max_other_gap_s']:.2f} s")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True); ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--packet", type=int, default=200, help="largest packet, in either direction, in bytes")
    ap.add_argument("--others", type=int, default=7, help="other readers polled between the blocks")
    ap.add_argument("--clocks", default="32,16", help="core clocks to run, MHz (zero flash wait states up to 38 MHz); 'native' for a pd_native test")
    ap.add_argument("--runs", type=int, default=3); ap.add_argument("--base-runs", type=int, default=2)
    ap.add_argument("--other-ms", type=float, default=21.7)
    ap.add_argument("--out", default="m0plus_board.json")
    a = ap.parse_args()
    w0, w1 = s.derive_w(pa.CODE, pa.ID_P, pa.ID_V)
    link = pa.Link(a.port, a.baud, a.packet); link.attempts = 10; link.reply_timeout = 0.25; link.other_s = a.other_ms / 1000.0
    time.sleep(0.3); link.ser.reset_input_buffer()
    boot = pa.report(link)
    print(f"Reader: {boot.get('platform')}  build={boot.get('build')}  RFC 9383 self-test sw={boot.get('selftest_sw')} (0 = pass)")
    if "M0" not in str(boot.get("build", "")).upper():
        print("WARNING: the board does not report an M0 build; flash pair_m0.bin (make -C pair M0=1)")
    res = {"boot": boot, "baud": a.baud, "max_packet": a.packet, "others": a.others, "other_ms": a.other_ms, "points": []}
    bad = 0
    native = a.clocks == "native"                                               # test against pd_native: no clock to set; its "cycles" are ns
    for mhz in ([int(boot.get("mhz", 1000))] if native else [int(x) for x in a.clocks.split(",")]):
        if not native:
            try: link.send_message(0x07, struct.pack("<HB", mhz, 0))             # core clock, instruction cache off
            except RuntimeError as e: print(f"{mhz} MHz refused by the board ({e}); skipped"); continue
            time.sleep(0.3); link.ser.reset_input_buffer()
        for name, hybrid, others, runs in (("hybrid, %d other readers" % a.others, 1, a.others, a.runs),
                                           ("SPAKE2+ alone, %d other readers" % a.others, 0, a.others, a.runs),
                                           ("hybrid, no other readers", 1, 0, a.base_runs)):
            print(f"{mhz} MHz, {name}")
            link.others = others; link.max_packet = a.packet; link.ber = 0.0
            pa.cfg(link, hybrid)
            rs = []
            for i in range(runs):
                r = one(link, hybrid, w0, w1, mhz); r["mhz"] = mhz; r["hybrid"] = hybrid; r["others_n"] = others
                print(line(r, f"run {i + 1}"), flush=True)
                if not r["ok"]: bad += 1
                rs.append(r)
            res["points"].append({"mhz": mhz, "hybrid": hybrid, "others": others, "runs": rs})
    json.dump(res, open(a.out, "w"), indent=1)
    print("saved", a.out, "-", "all pairings ok" if not bad else f"{bad} pairings FAILED")
    sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Controller (ACU) side of the 9600-baud pairing benchmark: OSDP-style polling over a serial port to the
board running pair.bin (or the native pd_native). Runs SPAKE2+ (RFC 9383) alone and hybrid with
ML-KEM-768, times each pairing, checks both sides got the same key, and measures plain throughput both
ways so other proposals (certificate-based pairing, FDO) can be sized on the same link.

  python3 pair_acu.py --port /dev/cu.usbmodemXXXX            # the full run (about 5 minutes at 9600)
  python3 pair_acu.py --port /dev/pts/3 --quick              # native test
Needs: pyserial, kyber-py (pip install pyserial kyber-py). TEST ONLY: published setup code.
"""
import argparse, json, os, random, struct, sys, time
import serial
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import spake2plus as s
from kyber_py.ml_kem import ML_KEM_768

# Must match pair/gen_record.py
CODE, ID_P, ID_V = b"20261215", b"ACU", b"HPSP-H573-BENCH"
VC = b"HPS"; SOM = 0x53; ADDR = 0x01

def crc16(b):
    c = 0x1D0F
    for x in b:
        c ^= x << 8
        for _ in range(8): c = ((c << 1) ^ 0x1021) & 0xFFFF if c & 0x8000 else (c << 1) & 0xFFFF
    return c

class Link:
    def __init__(self, port, baud, max_packet):
        self.ser = serial.Serial(port, baud, timeout=0.05)
        self.max_packet = max_packet; self.seq = 0; self.baud = baud
        self.tx = self.rx = self.packets = 0; self.retries = 0; self.stale = 0       # stale: bytes of late replies skipped
        self.interleave = False; self.busy_seen = 0; self.other_polls = 0       # other_polls: polls sent to other addresses between fragments
        self.others = 0               # simulated other readers on the bus, addresses 2 .. others+1 (--interleave means 1)
        self.pace = 0                 # baud rate to pace writes to (native runs, where the pseudo-terminal has no baud rate); 0 = off
        self.reply_timeout = 1.0      # how long to wait for a reply to start, plus its wire time when pacing
        self.other_s = None           # time one other reader's poll plus reply takes on the bus; None = 0.03 s (board) or the paced wire time (native)
        self.attempts = 4             # sends of one command before giving up
        self.ber = 0.0                # injected byte error rate, both directions (each byte of a packet is bad with this chance)
        self.rng = random.Random(1)   # fixed seed: runs are repeatable
        self.reset_counters()
    def reset_counters(self):
        self.tx = self.rx = self.packets = 0; self.retries = 0; self.stale = 0; self.busy_seen = 0; self.other_polls = 0
        self.corrupt_tx = self.corrupt_rx = 0
        self.max_tx = self.max_rx = 0         # longest packet sent to the reader and received from it (the pairing commands, not the polls to others)
        self.last_other = {}; self.max_other_gap = 0.0   # time of the last poll to each other reader; longest gap between two
        self.t_reset = time.monotonic()
    def wire_s(self, n): return n * 10 / self.pace if self.pace else 0.0
    def _bad(self, n): return self.ber > 0 and self.rng.random() < 1 - (1 - self.ber) ** n
    def _tx(self, p):
        """Write one packet. With pacing, the bytes are written when their last bit would have arrived. With --corrupt, one byte may be flipped."""
        if self._bad(len(p)):
            i = self.rng.randrange(len(p)); p = p[:i] + bytes([p[i] ^ 0x5A]) + p[i + 1:]; self.corrupt_tx += 1
        if self.pace: time.sleep(self.wire_s(len(p)))
        self.ser.write(p); self.ser.flush()
    def n_others(self): return max(self.others, 1 if self.interleave else 0)
    def poll_other(self):
        """Stands in for the controller polling the other readers on the same RS-485 bus, once each, round robin. No device answers at these
        addresses in the test, so the controller lets the time pass that a short reply (osdp_ACK, 8 bytes) and turnaround would take."""
        for addr in range(2, 2 + self.n_others()):
            p = bytes([SOM, addr, 8, 0, 0x01 | 0x04, 0x60]); c = crc16(p); p += bytes([c & 0xFF, c >> 8])
            self._tx(p); self.other_polls += 1
            now = time.monotonic()
            self.max_other_gap = max(self.max_other_gap, now - self.last_other.get(addr, self.t_reset))
            self.last_other[addr] = now
            time.sleep(self.other_s if self.other_s is not None else (0.03 if not self.pace else self.wire_s(8) + 0.005)); self.ser.reset_input_buffer()
    def close_gaps(self):
        """At the end of a pairing: the time since each other reader's last poll counts as a gap too."""
        now = time.monotonic()
        for addr in range(2, 2 + self.n_others()):
            self.max_other_gap = max(self.max_other_gap, now - self.last_other.get(addr, self.t_reset))
    def _read_packet(self, timeout):
        """A reply must START within timeout, as in OSDP; once its length is known, it gets the wire time its length needs, plus 50 ms."""
        end = time.monotonic() + timeout; buf = b""
        while time.monotonic() < end:
            b = self.ser.read(1)
            if not b: continue
            if not buf and b[0] != SOM: continue
            buf += b
            if len(buf) >= 4:
                want = buf[2] | buf[3] << 8
                if want < 8 or want > 2048: buf = b""; continue
                end = max(end, time.monotonic() + (want - 4) * 10 / (self.pace or self.baud) + 0.05)
                while len(buf) < want and time.monotonic() < end:
                    buf += self.ser.read(want - len(buf))
                if len(buf) == want:
                    if crc16(buf[:-2]) != (buf[-2] | buf[-1] << 8): buf = b""; continue
                    if self._bad(want): self.corrupt_rx += 1; buf = b""; continue      # injected error: as if the CRC had failed
                    return buf
        return None
    def command(self, cmd, data=b"", timeout=None):
        if timeout is None: timeout = self.reply_timeout
        self.seq = self.seq % 3 + 1                                   # 1, 2, 3, 1, ...
        n = 6 + len(data) + 2
        p = bytes([SOM, ADDR, n & 0xFF, n >> 8, self.seq | 0x04, cmd]) + data
        c = crc16(p); p += bytes([c & 0xFF, c >> 8])
        # Anything still waiting belongs to an earlier command: a reader that was in a long step can answer a poll and its retry back to
        # back. Drop it, so that an old reply with a reused sequence number is never taken for this command's reply.
        if self.ser.in_waiting: self.stale += self.ser.in_waiting; self.ser.reset_input_buffer()
        for attempt in range(self.attempts):
            self._tx(p); self.tx += len(p); self.packets += 1; self.max_tx = max(self.max_tx, len(p))
            end = time.monotonic() + timeout
            while True:
                r = self._read_packet(max(0.0, end - time.monotonic()))
                if r is None: break
                if r[1] == (ADDR | 0x80) and (r[4] & 3) == self.seq:
                    self.rx += len(r); self.max_rx = max(self.max_rx, len(r))
                    if r[5] == 0x79: self.busy_seen += 1
                    return r[5], r[6:-2]
                self.stale += len(r)                                  # a late reply to an earlier command: skip it, keep waiting
            self.retries += 1                                         # same seq again: the reader repeats its reply
            self.poll_other()                                         # a silent reader (in a step) must not stall the rest of the bus
        raise TimeoutError(f"no reply to command 0x{cmd:02x}")
    def send_message(self, mtype, payload, last_timeout=None):
        """One fragment per osdp_MFG. osdp_BUSY (0x79) to the last fragment of MSG1 means: received, the reader is computing. BUSY to any other
        fragment means it was not taken: wait and send that fragment again."""
        room = self.max_packet - 6 - 2 - 8; off = 0; deadline = time.monotonic() + (last_timeout or 0) + 30
        while True:
            chunk = payload[off:off + room]
            last = off + len(chunk) >= len(payload)
            rep, _ = self.command(0x80, VC + bytes([mtype]) + struct.pack("<HH", off, len(payload)) + chunk,
                                  timeout=last_timeout if last else None)
            if rep == 0x79 and not (last and mtype == 0x02):
                if time.monotonic() > deadline: raise TimeoutError(f"reader stayed busy for message 0x{mtype:02x}")
                self.poll_other(); time.sleep(0.05); continue
            if rep not in (0x40, 0x79): raise RuntimeError(f"NAK for message 0x{mtype:02x} at {off}")
            self.poll_other()
            off += len(chunk)
            if off >= len(payload): return
    def receive_message(self, mtype, timeout=10.0):
        """Fragments must agree on one total length and cover the message once, in order, with no gap or overlap.
        A repeated fragment (same offset, same bytes) is a retry and is ignored; anything else inconsistent is an error."""
        end = time.monotonic() + timeout; parts = {}; total = None
        while time.monotonic() < end:
            try: rep, d = self.command(0x60)
            except TimeoutError: continue                                # a reader in the middle of a step may miss a poll: ask again
            if rep == 0x79: self.poll_other(); time.sleep(0.05); continue    # busy: poll another reader, then come back
            self.poll_other()
            if rep == 0x90 and d[:3] == VC and d[3] == mtype:
                if not parts: self.t_first_data = time.monotonic()              # the reader's first data fragment: its computing is over
                off, tot = struct.unpack("<HH", d[4:8]); data = d[8:]
                if total is None: total = tot
                elif tot != total: raise RuntimeError(f"message 0x{mtype:02x}: the total length changed ({total} -> {tot})")
                if off in parts:
                    if parts[off] != data: raise RuntimeError(f"message 0x{mtype:02x}: fragment at {off} repeated with different bytes")
                    continue
                parts[off] = data
                keys = sorted(parts)
                for o1, o2 in zip(keys, keys[1:]):
                    if o1 + len(parts[o1]) > o2: raise RuntimeError(f"message 0x{mtype:02x}: fragments overlap at {o2}")
                last = keys[-1] + len(parts[keys[-1]])
                if last > total: raise RuntimeError(f"message 0x{mtype:02x}: more bytes than the total length")
                if all(o1 + len(parts[o1]) == o2 for o1, o2 in zip(keys, keys[1:])) and keys[0] == 0 and last == total:
                    return b"".join(parts[o] for o in keys)             # one piece after another from 0 to total
        raise TimeoutError(f"message 0x{mtype:02x} not received")

def wrong_code_test(link, hybrid):
    """A controller with the wrong setup code must not get a key: the reader refuses its confirmP and withholds confirmV."""
    w0, w1 = s.derive_w(b"20261216", ID_P, ID_V)
    link.send_message(0x01, bytes([0, hybrid]) + struct.pack("<H", link.max_packet))
    r = pair_once(link, hybrid, w0, w1)        # the controller's confirmP is wrong, so the reader must refuse: one zero byte, no confirmV
    return (not r["ok"]) and r["msg4_bytes"] == 1

def cfg(link, hybrid, backend=0):
    link.send_message(0x01, bytes([backend, hybrid]) + struct.pack("<H", link.max_packet))

def sequence_tests(link, w0, w1):
    """The reader's state machine and fragment rules. Each entry is True when the reader behaved as required."""
    res = {}
    for hybrid in (0, 1):
        m = "hybrid" if hybrid else "spake2+"
        cfg(link, hybrid)                                              # 1. a MSG3 with no MSG1 before it is refused
        link.send_message(0x03, bytes(32)); res[f"{m}: MSG3 without MSG1 refused"] = link.receive_message(0x84) == b"\x00"
        cfg(link, hybrid)                                              # 2. a valid MSG3 is accepted once; its replay is refused
        r = pair_once(link, hybrid, w0, w1)
        link.send_message(0x03, bytes.fromhex(r["confirmP_hex"])); res[f"{m}: replayed MSG3 refused"] = r["ok"] and link.receive_message(0x84) == b"\x00"
        cfg(link, hybrid)                                              # 3. a new CFG wipes the old exchange: the old confirmP no longer works
        link.send_message(0x03, bytes.fromhex(r["confirmP_hex"])); res[f"{m}: MSG3 after CFG refused"] = link.receive_message(0x84) == b"\x00"
    def frag(off, total, n, seq_type=0x04):                            # 4. fragment rules, with a BLOB (type 4)
        return link.command(0x80, VC + bytes([seq_type]) + struct.pack("<HH", off, total) + bytes(n))[0]
    res["fragment: first piece accepted"] = frag(0, 40, 20) == 0x40
    res["fragment: changed total length refused"] = frag(20, 41, 20) == 0x41
    res["fragment: gap refused"] = frag(30, 40, 10) == 0x41
    res["fragment: overlap refused"] = frag(10, 40, 20) == 0x41
    res["fragment: contiguous rest accepted"] = frag(20, 40, 20) == 0x40
    # 5. a packet one byte longer than the receive size set by CFG is refused with osdp_NAK, reason 2 (command length error)
    if link.max_packet < 1024:                                         # (1024 is the reader's whole buffer: nothing longer can arrive)
        rep, d = link.command(0x80, VC + bytes([0x04]) + struct.pack("<HH", 0, 400) + bytes(link.max_packet - 15))
        res["packet longer than the receive size refused"] = rep == 0x41 and d[:1] == b"\x02"
    return res

def pair_once(link, hybrid, w0, w1, compute_timeout=40.0):
    # Before the clock starts (a controller can do these in advance): x, shareP, the ML-KEM key pair.
    x, X = s.prover_start(w0)
    if hybrid: ek, dk = ML_KEM_768.keygen()
    msg1 = s.enc(X) + (ek if hybrid else b"")
    link.reset_counters(); host = 0.0
    t0 = time.monotonic()
    link.send_message(0x02, msg1)                                     # MSG1; the reader answers its last fragment with osdp_BUSY and computes
    t_msg1 = time.monotonic() - t0
    msg2 = link.receive_message(0x82, timeout=compute_timeout)
    t1 = time.monotonic(); t_first2 = link.t_first_data
    if len(msg2) != 65 + (1088 if hybrid else 0): raise RuntimeError(f"MSG2 is {len(msg2)} bytes: expected shareV (65)" + (" and the ML-KEM ciphertext (1088)" if hybrid else "") + " only")
    Y = s.dec(msg2[:65])
    TT, Z, V = s.prover_finish(s.CONTEXT_HYBRID if hybrid else s.CONTEXT_PLAIN, ID_P, ID_V, w0, w1, x, X, Y)
    k_main = s.sha256(TT)
    if hybrid:
        ct = msg2[65:65 + 1088]; ss = ML_KEM_768.decaps(dk, ct)
        kcp, kcv, kshared = s.hybrid_keys(k_main, ss, ek, ct)
    else:
        _, kcp, kcv, kshared = s.key_schedule(TT)
    confirmP = s.mac(kcp, s.enc(Y))
    host += time.monotonic() - t1
    link.send_message(0x03, confirmP)                                 # MSG3
    msg4 = link.receive_message(0x84)                                 # MSG4: confirmV (32 B) if the reader accepted confirmP, else one zero byte
    ok = msg4 == s.mac(kcv, s.enc(X))                                 # the reader proves it got the same key
    if len(msg4) not in (1, 32): raise RuntimeError(f"MSG4 is {len(msg4)} bytes: expected confirmV (32) or a one-byte refusal")
    wall = time.monotonic() - t0
    link.close_gaps()
    phases = {"msg1_s": t_msg1, "reader_busy_s": t_first2 - t0 - t_msg1, "msg2_s": t1 - t_first2, "msg3_msg4_s": wall - (t1 - t0)}
    return {"phases": phases, "max_other_gap_s": link.max_other_gap, "others": link.n_others(),
            "max_tx_packet": link.max_tx, "max_rx_packet": link.max_rx, "corrupt_to_reader": link.corrupt_tx, "corrupt_from_reader": link.corrupt_rx, "max_packet": link.max_packet,"ok": ok, "msg4_bytes": len(msg4), "confirmP_hex": confirmP.hex(), "wall_s": wall, "host_compute_s": host, "msg1_until_ack_s": t_msg1,
            "bytes_to_reader": link.tx, "bytes_from_reader": link.rx, "packets": link.packets, "retries": link.retries, "stale_reply_bytes": link.stale,
            "payload_bytes": len(msg1) + len(msg2) + 32 + len(msg4), "k_shared_check": kshared[:4].hex(), "busy_replies": link.busy_seen, "other_polls": link.other_polls}

def report(link):
    link.send_message(0x06, b"")
    txt = link.receive_message(0x86, timeout=30).decode()
    return dict(l.split("=", 1) for l in txt.strip().splitlines() if "=" in l)

def throughput(link, n):
    link.reset_counters(); t = time.monotonic(); link.send_message(0x04, bytes(n)); up = time.monotonic() - t; up_wire = link.tx + link.rx
    link.reset_counters(); t = time.monotonic(); link.send_message(0x05, struct.pack("<H", n)); link.receive_message(0x85, timeout=120)
    down = time.monotonic() - t; down_wire = link.tx + link.rx
    return {"bytes": n, "to_reader_s": up, "from_reader_s": down, "to_reader_Bps": n / up, "from_reader_Bps": n / down,
            "wire_bytes_to": up_wire, "wire_bytes_from": down_wire}

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True); ap.add_argument("--baud", type=int, default=9600)
    ap.add_argument("--max-packet", type=int, default=128); ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--quick", action="store_true"); ap.add_argument("--out", default="pair_results.json")
    ap.add_argument("--interleave", action="store_true", help="poll a second address between fragments")
    ap.add_argument("--others", type=int, default=0, help="simulated other readers polled round robin between fragments (addresses 2..N+1)")
    ap.add_argument("--pace", type=int, default=0, help="pace the controller's writes to this baud rate (native runs)")
    ap.add_argument("--reply-timeout", type=float, default=1.0, help="seconds to wait for a reply to start")
    ap.add_argument("--corrupt", type=float, default=0.0, help="injected byte error rate, both directions")
    ap.add_argument("--expect-busy", action="store_true", help="fail unless the reader answered osdp_BUSY while computing (needs a reader whose steps take time)")
    a = ap.parse_args()
    w0, w1 = s.derive_w(CODE, ID_P, ID_V)
    link = Link(a.port, a.baud, a.max_packet); link.interleave = a.interleave; link.others = a.others
    link.pace = a.pace; link.reply_timeout = a.reply_timeout; link.ber = a.corrupt
    time.sleep(0.3); link.ser.reset_input_buffer()
    results = {"baud": a.baud, "max_packet": a.max_packet, "runs": []}
    rep = report(link); results["boot"] = rep
    print(f"Reader: {rep.get('platform')} at {rep.get('mhz')} MHz; RFC 9383 self-test: software {rep.get('selftest_sw')}, hardware {rep.get('selftest_hw')} (0 = pass)")
    backends = [0] if a.quick or rep.get("selftest_hw") == "99" else [0, 1]
    for backend in backends:
        for hybrid in (0, 1):
            link.send_message(0x01, bytes([backend, hybrid]) + struct.pack("<H", a.max_packet))
            for i in range(1 if a.quick else a.runs):
                r = pair_once(link, hybrid, w0, w1)
                d = report(link)
                if d.get("k_shared_check") != r["k_shared_check"]: r["ok"] = False
                mhz = float(d["mhz"]); r["reader_compute_ms"] = int(d["cyc_total"]) / mhz / 1000
                r["reader_steps_ms"] = {k[4:]: int(v) / mhz / 1000 for k, v in d.items() if k.startswith("cyc_") and not k.startswith("cyc_keypad")}
                r.update(backend=d["backend"], hybrid=hybrid)
                results["runs"].append(r)
                print(f"{'hybrid' if hybrid else 'SPAKE2+':8} {d['backend'][:26]:26} ok={r['ok']} wall={r['wall_s']:.2f} s"
                      f" (reader compute {r['reader_compute_ms']:.1f} ms, host {r['host_compute_s']*1000:.0f} ms)"
                      f" bytes {r['bytes_to_reader']}->/{r['bytes_from_reader']}<- in {r['packets']} polls/commands, payload {r['payload_bytes']}")
    results["wrong_code_refused"] = {m: wrong_code_test(link, h) for m, h in (("spake2+", 0), ("hybrid", 1))}
    print("Wrong setup code refused:", results["wrong_code_refused"])
    results["sequence_tests"] = sequence_tests(link, w0, w1)
    results["busy_replies_total"] = sum(r["busy_replies"] for r in results["runs"]); results["other_polls_total"] = sum(r["other_polls"] for r in results["runs"])
    print(f"osdp_BUSY replies seen during the pairing runs: {results['busy_replies_total']}; polls sent to a second address: {results['other_polls_total']}")
    for k, v in results["sequence_tests"].items(): print(f"  {'ok  ' if v else 'FAIL'} {k}")
    results["keypad"] = {"pbkdf2_iterations": rep.get("keypad_pbkdf2_iterations"),
                         "pbkdf2_ms": int(rep.get("cyc_keypad_pbkdf2", 0)) / float(rep["mhz"]) / 1000,
                         "L_ms": int(rep.get("cyc_keypad_L", 0)) / float(rep["mhz"]) / 1000}
    print(f"Keypad code on the reader: PBKDF2 x{results['keypad']['pbkdf2_iterations']} {results['keypad']['pbkdf2_ms']:.1f} ms + L {results['keypad']['L_ms']:.1f} ms")
    results["throughput"] = [throughput(link, n) for n in ([512] if a.quick else [2048, 8192])]
    for t in results["throughput"]:
        print(f"Throughput {t['bytes']} B: to reader {t['to_reader_Bps']:.0f} B/s, from reader {t['from_reader_Bps']:.0f} B/s")
    json.dump(results, open(a.out, "w"), indent=1)
    print("saved", a.out)
    # the exit status says whether every required check passed (the report above is saved first)
    failed = []
    if rep.get("selftest_sw") != "0": failed.append("software RFC 9383 self-test")
    if rep.get("selftest_hw") not in ("0", "99"): failed.append("PKA RFC 9383 self-test")
    failed += [f"pairing run {i + 1} ({r['hybrid'] and 'hybrid' or 'SPAKE2+'})" for i, r in enumerate(results["runs"]) if not r["ok"]]
    failed += [f"wrong-code check ({m})" for m, v in results["wrong_code_refused"].items() if not v]
    failed += [f"sequence test: {k}" for k, v in results["sequence_tests"].items() if not v]
    if a.expect_busy and results["busy_replies_total"] == 0: failed.append("no osdp_BUSY seen while the reader computed")
    if (a.interleave or a.others) and results["other_polls_total"] == 0: failed.append("no polls sent to a second address")
    if failed:
        print("FAILED:", "; ".join(failed)); sys.exit(1)
    print("all required checks passed")

if __name__ == "__main__":
    main()

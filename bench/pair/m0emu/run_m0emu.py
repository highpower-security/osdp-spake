#!/usr/bin/env python3
"""Runs the benchmark's crypto, built for the Cortex-M0 instruction set (ARMv6-M), in a Cortex-M0 emulator (Unicorn) and
counts cycles with the M0's published instruction timing (ARM Cortex-M0 TRM): most instructions 1 cycle; loads and stores 2;
LDM/STM/PUSH/POP 1+N; POP with PC 4+N; taken branches 3, BL 4, BX/BLX 3; a multiply is 1 cycle (the fast-multiplier option)
or 32 (the small one). Flash and RAM are taken as zero-wait-state. The emulator rejects any non-M0 instruction, so a pass also
proves the code is pure ARMv6-M. It also paints RAM to find the stack and heap peaks, and checks the reader's hybrid key
against the Python controller (host/spake2plus.py + kyber-py).

  run_m0emu.py ELF BIN [--mul-cycles 1|32] [--core m0|m0plus] [--json out.json]
--core m0plus uses the Cortex-M0+ branch timing (taken branch 2, BL 3, BX/BLX 2, POP with PC 3+N); all else is the same as the M0.
Needs: pip install unicorn capstone kyber-py
"""
import argparse, json, os, re, struct, subprocess, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "host"))
from unicorn import *
from unicorn.arm_const import *
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB, CS_MODE_MCLASS
import spake2plus as sp
from kyber_py.ml_kem import ML_KEM_768

ap = argparse.ArgumentParser(); ap.add_argument("elf"); ap.add_argument("bin"); ap.add_argument("--json")
ap.add_argument("--mul-cycles", type=int, default=1, choices=(1, 32))
ap.add_argument("--core", default="m0", choices=("m0", "m0plus"), help="branch timing: m0 (taken branch 3, BL 4, BX 3, POP PC 4+N) or m0plus (2, 3, 2, 3+N; ARM DDI 0484 table 3-1)")
a = ap.parse_args()
img = open(a.bin, "rb").read()
sym = {l.split()[2]: int(l.split()[0], 16) for l in subprocess.check_output(["arm-none-eabi-nm", a.elf], text=True).splitlines() if len(l.split()) == 3}
FLASH, RAM, RAMLEN, RES, DWT = 0x08000000, 0x20000000, 0x30000, 0x20030000, 0xE0001000
CC = {"eq", "ne", "hs", "cs", "lo", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"}
cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB | CS_MODE_MCLASS)
BR = {"m0": {"bl": 4, "b": 3, "poppc": 4}, "m0plus": {"bl": 3, "b": 2, "poppc": 3}}[a.core]
def n_list(ops): return len([x for x in ops[ops.index("{") + 1:ops.index("}")].split(",") if x.strip()])

def run(mode, ek=b""):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS); uc.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M0)
    uc.mem_map(FLASH, (len(img) + 0xFFF) & ~0xFFF); uc.mem_write(FLASH, img)
    uc.mem_map(RAM, RAMLEN); uc.mem_write(RAM, b"\xA5" * RAMLEN)            # painted, to find the peaks
    uc.mem_map(RES, 0x2000); uc.mem_map(DWT, 0x1000)
    uc.mem_write(RES + 0x100, struct.pack("<I", mode)); uc.mem_write(RES + 0x110, ek)
    sp0, reset = struct.unpack("<II", img[:8])
    uc.reg_write(UC_ARM_REG_SP, sp0); uc.reg_write(UC_ARM_REG_PC, reset & ~1)
    cache = {}
    def decode(addr, size):
        k = (addr, size)
        if k in cache: return cache[k]
        base = 0; last = None
        for i in cs.disasm(bytes(uc.mem_read(addr, size)), addr):
            m, ops = i.mnemonic, i.op_str; last = None
            if m in ("ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "str", "strb", "strh"): base += 2
            elif m in ("ldm", "ldmia", "stm", "stmia", "push"): base += 1 + n_list(ops)
            elif m == "pop":
                if "pc" in ops: last = ("poppc", n_list(ops))
                else: base += 1 + n_list(ops)
            elif m == "bl": last = ("bl",)
            elif m in ("bx", "blx"): last = ("bx",)
            elif m == "b": last = ("b",)
            elif m.startswith("b") and m[1:] in CC: last = ("bcc",)
            elif m in ("muls", "mul"): base += a.mul_cycles
            elif m in ("msr", "mrs", "dmb", "dsb", "isb"): base += 4
            else: base += 1
        cache[k] = (base, last, addr + size); return cache[k]
    st = {"total": 0, "prev": None, "blocks": 0}
    done = sym["m0emu_done"] & ~1
    def finish(prev, nxt):
        base, last, fall = prev; c = base
        if last:
            k = last[0]
            if k == "bl": c += BR["bl"]
            elif k in ("bx", "b"): c += BR["b"]
            elif k == "poppc": c += BR["poppc"] + last[1]
            elif k == "bcc": c += 1 if nxt == fall else BR["b"]
        st["total"] += c
    def on_block(uc, addr, size, ud):
        if st["prev"]: finish(st["prev"], addr)
        st["blocks"] += 1
        if addr == done: uc.emu_stop(); st["prev"] = None; return
        st["prev"] = decode(addr, size)
    def on_dwt(uc, access, addr, size, value, ud): uc.mem_write(DWT + 4, struct.pack("<I", st["total"] & 0xFFFFFFFF))
    uc.hook_add(UC_HOOK_BLOCK, on_block); uc.hook_add(UC_HOOK_MEM_READ, on_dwt, begin=DWT + 4, end=DWT + 7)
    t0 = time.time()
    try: uc.emu_start(reset | 1, 0xFFFFFFF0)
    except UcError as e: sys.exit(f"EMULATOR STOPPED: {e} at pc=0x{uc.reg_read(UC_ARM_REG_PC):x}   (an instruction the Cortex-M0 does not have?)")
    ram = bytes(uc.mem_read(RAM, RAMLEN)); end = sym["end"]
    # painted RAM: the heap is dirty up from `end`, the stack down from the top; the untouched gap is between
    i = end - RAM
    while i + 4 <= RAMLEN and ram[i:i + 4] != b"\xA5" * 4: i += 4          # dirty words just above end = the heap
    heap_end = i
    # the stack's low end: the first dirty word above the painted gap
    j = heap_end
    while j + 4 <= RAMLEN and ram[j:j + 4] == b"\xA5" * 4: j += 4
    stack_lo = j
    mem = {"static_ram_bytes": end - RAM, "heap_peak_bytes": heap_end - (end - RAM), "stack_peak_bytes": RAMLEN - stack_lo}
    res = struct.unpack("<32I", uc.mem_read(RES, 128)); out = bytes(uc.mem_read(RES + 0x800, 0x500))
    return st["total"], st["blocks"], time.time() - t0, res, out, mem

ek, dk = ML_KEM_768.keygen()
print(f"{'Cortex-M0+' if a.core == 'm0plus' else 'Cortex-M0'} timing, emulation, multiply = {a.mul_cycles} cycle(s), zero-wait-state memory")
tot1, bl1, t1, r1, out1, mem1 = run(1, ek)
tot2, bl2, t2, r2, out2, mem2 = run(2)
_, _, _, _, _, mem3 = run(3, ek)            # ML-KEM encapsulation alone
_, _, _, _, _, mem4 = run(4)                # SPAKE2+ alone
print(f"  reader run: {bl1:,} blocks in {t1:.0f} s;  controller-ML-KEM run: {bl2:,} blocks in {t2:.0f} s")
names = ["check_x", "share_y", "t_point", "z_point", "v_point", "transcript", "kem_encaps", "keys", "total"]
steps = dict(zip(names, r1[11:20]))

# the reader's hybrid answer against the Python controller: same transcript, ML-KEM decapsulation, hybrid key schedule
def parse_hex(h, name):
    m = re.search(r"%s\[\d*\]\s*=\s*\{([^}]*)\}" % name, h); return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1)))
vec = open(os.path.join(HERE, "..", "spake2p_vectors.h")).read()
ctx = re.search(r'TV_CONTEXT\[\]\s*=\s*"([^"]*)"', vec).group(1).encode()
w0 = int.from_bytes(parse_hex(vec, "TV_W0"), "big"); Lp = sp.dec(parse_hex(vec, "TV_L")); X = sp.dec(parse_hex(vec, "TV_SHAREP")); y = int.from_bytes(parse_hex(vec, "TV_Y"), "big")
Y, TT, Z, V = sp.verifier_respond(ctx, b"client", b"server", w0, Lp, X, y=y)
shareV, k_shared, ct = out1[:65], out1[0x50:0x70], out1[0x80:0x80 + 1088]
ss = ML_KEM_768.decaps(dk, ct)
kcp, kcv, ks_expected = sp.hybrid_keys(sp.sha256(TT), ss, ek, ct)
confirmV, expect_confirmP = out1[0x4C0:0x4E0], out1[0x4E0:0x500]
interop = (shareV == sp.enc(Y) and k_shared == ks_expected and confirmV == sp.mac(kcv, sp.enc(X))
           and expect_confirmP == sp.mac(kcp, sp.enc(Y)))
print(f"  hybrid interop with the Python controller (shareV, ML-KEM decapsulation, K_shared, confirmV, expected confirmP): {'OK' if interop else 'MISMATCH'}")
cyc_total = steps["total"]
print(f"  RFC 9383 vector on M0 code: {'pass' if r1[1] == 0 else 'FAIL %d' % r1[1]};  ML-KEM round trip: {'equal' if r2[9] else 'DIFFERENT'}")
for k in names[:-1]: print(f"    reader step {k:11}{steps[k]:>14,} cycles")
print(f"    reader total      {cyc_total:>14,} cycles  -> {cyc_total/48e6:.2f} s at 48 MHz, {cyc_total/16e6:.2f} s at 16 MHz")
print(f"    ML-KEM-768 (controller side) keygen {r2[4]:,}, decaps {r2[8]:,}; reader encaps {r2[6]:,}")
print(f"  RAM, reader run: static {mem1['static_ram_bytes']:,} B (.data+.bss), heap peak {mem1['heap_peak_bytes']:,} B, stack peak {mem1['stack_peak_bytes']:,} B")
print(f"  RAM, ML-KEM keygen/enc/dec run: stack peak {mem2['stack_peak_bytes']:,} B, heap {mem2['heap_peak_bytes']:,} B")
print(f"  RAM by part: ML-KEM-768 encapsulation alone: stack {mem3['stack_peak_bytes']:,} B, heap {mem3['heap_peak_bytes']:,} B;"
      f" SPAKE2+ alone (Mbed TLS P-256 + SHA-256): stack {mem4['stack_peak_bytes']:,} B, heap {mem4['heap_peak_bytes']:,} B")
res_json = {"core": a.core, "mul_cycles": a.mul_cycles, "rfc9383_vector_pass": r1[1] == 0, "mlkem_roundtrip_equal": bool(r2[9]), "hybrid_interop_python": interop,
            "reader_steps_cycles": steps, "reader_selftest_cycles": r1[2],
            "mlkem768_cycles": {"keypair": r2[4], "enc": r2[6], "dec": r2[8]}, "reader_mem": mem1, "mlkem_all_ops_mem": mem2, "mlkem_enc_mem": mem3, "spake2p_mem": mem4}
if a.json: json.dump(res_json, open(a.json, "w"), indent=1)
sys.exit(0 if (r1[1] == 0 and r2[9] and interop) else 1)

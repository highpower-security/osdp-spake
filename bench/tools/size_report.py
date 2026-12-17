#!/usr/bin/env python3
"""Flash and RAM by component from a GNU ld map file: python3 size_report.py build/pair_m0/pair.map [--crypto-only]
Groups the .text/.rodata/.data/.bss contributions by object path (mbedtls, mlkem, our code, HAL, libc, libgcc)."""
import re, sys, collections
path = sys.argv[1]
txt = open(path, errors="replace").read()
txt = txt[txt.index("Linker script and memory map"):]       # not the discarded sections
lines = txt.splitlines()
groups = collections.defaultdict(lambda: collections.Counter())
def group(obj):
    o = obj.lower(); base = o.rsplit("/", 1)[-1]
    if "mlkem" in o: return "ML-KEM-768 (mlkem-native)"
    if "mbedtls" in o or "/mb_" in o: return "Mbed TLS (bignum, P-256, SHA-256)"
    if "m0emu" in o and base in ("main.c.o", "start.c.o", "hybrid.c.o"): return "emulator test harness (not part of the reader)"
    if base in ("spake2p.c.o", "ec_sw.c.o", "pd.c.o", "glue.c.o", "pair_record.c.o"): return "SPAKE2+, reader protocol (this repo)"
    if "libgcc" in o: return "libgcc (software multiply/divide)"
    if "libc" in o or "libm" in o or "libnosys" in o: return "C library (newlib-nano)"
    if "hal_driver" in o or base == "main.c.o" or "system_stm32" in o or "startup" in o or "hpsp_rng" in o or "ec_hw" in o or "prime256" in o: return "board support (HAL, clock, UART, RNG, PKA)"
    return "other"
unused_log = 0
i = 0
while i < len(lines):
    l = lines[i]
    m = re.match(r"^ (\.\S+)\s*$", l)                      # long section name on its own line, details on the next
    if m and i + 1 < len(lines): l = " " + m.group(1) + " " + lines[i + 1].strip(); i += 1
    m = re.match(r"^ (\.\S+)\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s+(\S+)", l)
    if m:
        sec, size, obj = m.group(1), int(m.group(2), 16), m.group(3)
        if sec.startswith(".result"): unused_log += size; i += 1; continue        # the board's unused 16 KB result log: not counted
        kind = "flash" if sec.startswith((".text", ".rodata", ".ARM", ".init", ".fini")) else ("ram" if sec.startswith((".data", ".bss")) else None)
        if sec.startswith(".data"): groups[group(obj)]["flash"] += size      # initial values live in flash too
        if kind and size: groups[group(obj)][kind] += size
    i += 1
print(f"{'component':44}{'flash B':>10}{'static RAM B':>14}")
tf = tr = 0
for g, c in sorted(groups.items(), key=lambda kv: -kv[1]["flash"]):
    if "--crypto-only" in sys.argv and g.startswith("board"): continue
    print(f"{g:44}{c['flash']:>10,}{c['ram']:>14,}"); tf += c["flash"]; tr += c["ram"]
print(f"{'total':44}{tf:>10,}{tr:>14,}")
if unused_log: print(f"(not counted: {unused_log:,} B in a section named .result: the board firmware's unused result log, or the emulator's shared input/output area)")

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
    o = obj.lower()
    if "mlkem" in o: return "ML-KEM-768 (mlkem-native)"
    if "mbedtls" in o or "/mb_" in o: return "Mbed TLS (bignum, P-256, SHA-256)"
    if re.search(r"(spake2p|ec_sw|/pd|glue|pair_record|hybrid|/main)\.c\.o", o) and "stm32" not in o and "m0emu" not in o or re.search(r"/pair/(spake2p|ec_sw|pd|glue|pair_record)\.c\.o", o): return "SPAKE2+, reader protocol (this repo)"
    if "libgcc" in o: return "libgcc (software multiply/divide)"
    if "libc" in o or "libm" in o or "libnosys" in o: return "C library (newlib-nano)"
    if "hal_driver" in o or "main.c.o" in o or "system_stm32" in o or "startup" in o or "hpsp_rng" in o or "ec_hw" in o or "prime256" in o: return "board support (HAL, clock, UART, RNG, PKA)"
    return "other"
i = 0
while i < len(lines):
    l = lines[i]
    m = re.match(r"^ (\.\S+)\s*$", l)                      # long section name on its own line, details on the next
    if m and i + 1 < len(lines): l = " " + m.group(1) + " " + lines[i + 1].strip(); i += 1
    m = re.match(r"^ (\.\S+)\s+0x[0-9a-f]+\s+0x([0-9a-f]+)\s+(\S+)", l)
    if m:
        sec, size, obj = m.group(1), int(m.group(2), 16), m.group(3)
        kind = "flash" if sec.startswith((".text", ".rodata", ".ARM", ".init", ".fini")) else ("ram" if sec.startswith((".data", ".bss", ".result")) else None)
        if sec.startswith(".data"): groups[group(obj)]["flash"] += size      # initial values live in flash too
        if kind and size: groups[group(obj)][kind] += size
    i += 1
print(f"{'component':44}{'flash B':>10}{'static RAM B':>14}")
tf = tr = 0
for g, c in sorted(groups.items(), key=lambda kv: -kv[1]["flash"]):
    if "--crypto-only" in sys.argv and g.startswith("board"): continue
    print(f"{g:44}{c['flash']:>10,}{c['ram']:>14,}"); tf += c["flash"]; tr += c["ram"]
print(f"{'total':44}{tf:>10,}{tr:>14,}")

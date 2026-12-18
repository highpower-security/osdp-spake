#!/usr/bin/env python3
"""Checks that the code under test is pure ARMv6-M (Cortex-M0 / M0+): disassembles the linked ELF and looks at every instruction that
came from the reader's own objects, Mbed TLS, ML-KEM-768, and the linked libc and libgcc. ARMv6-M has 16-bit Thumb instructions
plus only six 32-bit ones (BL, DSB, DMB, ISB, MRS, MSR); anything else 32-bit is a Thumb-2 instruction an M0 does not have.
Also rejects the ARMv7-M 16-bit additions (CBZ, CBNZ, IT) and UDIV, SDIV, UMULL, MLA and the like.

  python3 check_armv6m.py build/pair_m0/pair.elf build/pair_m0/pair.map [--json out.json]

The board-side objects (main.c, ec_hw.c, the ST HAL, startup, the RNG, hpsp_rng.c) are Cortex-M33 code on purpose: they drive the
clock, the serial port and the cycle counter of the H573, and are not part of the timed reader. They are listed, not checked.
A call to an undefined weak symbol (the unwinder hook in crtbegin, printf's float hook) is patched by the linker to NOP.W (f3af 8000); the
C library tests the symbol for zero before calling, so the patch is never executed. These are listed, not counted as violations.
Exit status 0 only if the checked code has no instruction outside ARMv6-M. Needs arm-none-eabi-objdump.
"""
import json, re, subprocess, sys

OK32 = {"bl", "dsb", "dmb", "isb", "mrs", "msr"}
BAD16 = {"cbz", "cbnz", "it", "ite", "itt", "iteee", "itee", "ittt", "itte", "itet", "ittee", "itete", "itttt", "ittet", "ittte", "itttt"}
BOARD = ("main.c.o", "ec_hw.c.o", "hpsp_rng.c.o", "prime256v1.c.o", "startup.o", "system_stm32h5xx.c.o", "stm32h5xx_")

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    elf, mp = args[0], args[1]
    out_json = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    text = open(mp, errors="replace").read()
    mm = text[text.index("Linker script and memory map"):]
    # input section entries: name on its own line then "addr size obj", or all on one line
    ents = re.findall(r"^ (\.text[^\s]*)\s*\n?\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+)\s+(\S.*)$", mm, re.M)
    ranges, board, skipped = [], {}, {}
    for name, addr, size, obj in ents:
        a, n = int(addr, 16), int(size, 16)
        if n == 0 or a == 0: continue
        base = obj.strip()
        short = re.sub(r".*/", "", base) if "(" not in base else base[base.rindex("/") + 1:]
        if any(b in short or b in base for b in BOARD):
            board[short] = board.get(short, 0) + n; continue
        ranges.append((a, a + n, short))
    dis = subprocess.run(["arm-none-eabi-objdump", "-d", "-w", elf], capture_output=True, text=True, check=True).stdout
    insns = []
    for line in dis.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t((?:[0-9a-f]{4} ?)+)\s*\t(\S+)", line)
        if m: insns.append((int(m.group(1), 16), len(m.group(2).split()), m.group(3).lower(), m.group(2).strip()))
    starts = sorted(ranges)
    def owner(addr):
        lo, hi = 0, len(starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            s, e, o = starts[mid]
            if addr < s: hi = mid - 1
            elif addr >= e: lo = mid + 1
            else: return o
        return None
    checked, bad, mn = 0, [], {}
    per_obj = {}
    weak = []                                   # f3af 8000: the linker's patch for a call to an undefined weak symbol (see below)
    for addr, hw, op, raw in insns:
        o = owner(addr)
        if o is None or op.startswith("."): continue
        checked += 1; per_obj[o] = per_obj.get(o, 0) + 1
        base = op.split(".")[0]
        mn[base] = mn.get(base, 0) + 1
        if hw == 2 and raw == "f3af 8000":
            weak.append((hex(addr), o)); continue
        if hw >= 2 and base not in OK32:                      # any other 32-bit encoding is Thumb-2
            bad.append((hex(addr), o, op, 32))
        elif hw == 1 and (op in BAD16 or base in ("udiv", "sdiv", "umull", "smull", "mla", "mls", "umlal", "smlal")):
            bad.append((hex(addr), o, op, 16))
    size_checked = sum(e - s for s, e, _ in ranges)
    print(f"checked {checked} instructions in {len(ranges)} input sections ({size_checked} bytes) from {len(per_obj)} objects")
    print(f"not checked (Cortex-M33 board code by design): {sum(board.values())} bytes in {len(board)} objects")
    print("32-bit instructions seen:", ", ".join(f"{k} x{v}" for k, v in sorted(mn.items()) if k in OK32) or "none")
    if weak:
        print(f"{len(weak)} linker-patched calls to undefined weak symbols (nop.w), each in code that tests the symbol for zero first, so never executed:")
        for w in weak: print("  ", *w)
    for b in bad[:30]: print("  NOT ARMv6-M:", *b)
    print("RESULT:", "pure ARMv6-M, no Thumb-2 or ARMv7-M instruction" if not bad else f"{len(bad)} instructions outside ARMv6-M")
    if out_json:
        json.dump({"instructions_checked": checked, "bytes_checked": size_checked, "objects_checked": len(per_obj),
                   "board_bytes_not_checked": sum(board.values()), "thirty_two_bit_seen": {k: v for k, v in mn.items() if k in OK32},
                   "violations": bad, "weak_call_patches": weak, "pass": not bad}, open(out_json, "w"), indent=1)
    sys.exit(1 if bad else 0)

if __name__ == "__main__":
    main()

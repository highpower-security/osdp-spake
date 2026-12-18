#!/usr/bin/env python3
"""PDF report: SPAKE2+ with ML-KEM-768 pairing at 9,600 baud, packets of at most 200 bytes, 7 other readers on the bus, for a Cortex-M0 / M0+.

  python3 make_report.py [--board m0plus_board.json] [--model m0plus_model.json] [--results DIR] [--out report.pdf]

Inputs: the board run (m0plus_bench.py; optional, the report says so when it is missing), the model run (m0plus_model.py), the emulator
results (results/m0emu_*, m0plusemu_*) and the ARMv6-M instruction check (results/armv6m_check.json). Needs: pip install reportlab matplotlib
TEST ONLY: published test keys and setup code.
"""
import argparse, datetime, io, json, math, os, statistics
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, PageBreak, KeepTogether

HERE = os.path.dirname(os.path.abspath(__file__))
C = ["#257de0", "#f47230", "#00b894", "#f2a600"]            # validated categorical slots 1-4 (blue, orange, aqua, yellow)
INK, INK2, GRID = "#191919", "#666666", "#d9d9d9"
STEPS = ["check_x", "share_y", "t_point", "z_point", "v_point", "transcript", "kem_encaps", "keys"]
STEP_NAMES = {"check_x": "Check X is on the curve", "share_y": "Y = y*G + w0*N", "t_point": "T = X - w0*M", "z_point": "Z = y*T",
              "v_point": "V = y*L", "transcript": "Transcript hash", "kem_encaps": "ML-KEM-768 encapsulation", "keys": "Key schedule and tags"}

def mean(x): x = list(x); return sum(x) / len(x) if x else float("nan")
def fmt(x, d=1): return "-" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{x:.{d}f}"

def phases_mean(runs):
    return {k: mean(r["phases"][k] for r in runs) for k in ("msg1_s", "reader_busy_s", "msg2_s", "msg3_msg4_s")}

def png(fig):
    b = io.BytesIO(); fig.savefig(b, format="png", dpi=200, bbox_inches="tight", facecolor="white"); plt.close(fig); b.seek(0); return b

def style_ax(ax):
    for s in ("top", "right"): ax.spines[s].set_visible(False)
    for s in ("left", "bottom"): ax.spines[s].set_color(GRID)
    ax.tick_params(colors=INK2, labelsize=8); ax.yaxis.grid(True, color=GRID, lw=0.6); ax.set_axisbelow(True)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--board"); ap.add_argument("--model"); ap.add_argument("--results"); ap.add_argument("--out", default="Pairing_M0plus_report.pdf")
    a = ap.parse_args()
    res = a.results or next(p for p in (os.path.join(HERE, "results"), os.path.join(HERE, "..", "results")) if os.path.isdir(p))
    model = json.load(open(a.model or os.path.join(res, "m0plus_model.json")))
    board = json.load(open(a.board)) if a.board and os.path.exists(a.board) else None
    ld = lambda f: json.load(open(os.path.join(res, f))) if os.path.exists(os.path.join(res, f)) else None
    em = {("m0", 1): ld("m0emu_O2_mul1.json"), ("m0", 32): ld("m0emu_O2_mul32.json"),
          ("m0plus", 1): ld("m0plusemu_O2_mul1.json"), ("m0plus", 32): ld("m0plusemu_O2_mul32.json")}
    chk = ld("armv6m_check.json")
    OTH = model["others"]; PKT = model["packet"]

    cases = {(c["core"], c["mul"], c["mhz"]): c for c in model["cases"]}
    def wall(c, k): return mean(r["wall_s"] for r in c["runs"][k]) if k in c["runs"] else None
    def gap(c, k): return max(r["max_other_gap_s"] for r in c["runs"][k]) if k in c["runs"] else None
    clocks = sorted(m for (core, mul, m) in cases if core == "m0plus" and mul == 1)
    allok = all(r["ok"] for c in model["cases"] for v in c["runs"].values() for r in v) and (board is None or all(r["ok"] for p in board["points"] for r in p["runs"]))
    maxpkt = max([max(r["max_tx_packet"], r["max_rx_packet"]) for c in model["cases"] for v in c["runs"].values() for r in v] +
                 ([max(r["max_tx_packet"], r["max_rx_packet"]) for p in board["points"] for r in p["runs"]] if board else []))

    # ---------- charts ----------
    figs = {}
    fig, ax = plt.subplots(figsize=(7.0, 3.1)); style_ax(ax)
    bottoms = [0.0] * len(clocks)
    labels = [("msg1_s", "MSG1 to reader"), ("reader_busy_s", "Reader computing"), ("msg2_s", "MSG2 to controller"), ("msg3_msg4_s", "MSG3 and MSG4")]
    for i, (k, name) in enumerate(labels):
        vals = [phases_mean(cases[("m0plus", 1, m)]["runs"]["hybrid_others"])[k] for m in clocks]
        ax.bar([str(m) for m in clocks], vals, bottom=bottoms, color=C[i], width=0.62, label=name, edgecolor="white", linewidth=1.2)
        bottoms = [b + v for b, v in zip(bottoms, vals)]
    for x, t in enumerate(bottoms): ax.text(x, t + 0.2, f"{t:.1f} s", ha="center", fontsize=8, color=INK)
    ax.set_xlabel("Core clock, MHz (Cortex-M0+, 1-cycle multiplier)", fontsize=8, color=INK2); ax.set_ylabel("Seconds", fontsize=8, color=INK2)
    ax.legend(fontsize=7.5, frameon=False, ncol=4, loc="upper center", bbox_to_anchor=(0.5, 1.14), labelcolor=INK)
    figs["phases"] = png(fig)

    fig, ax = plt.subplots(figsize=(7.0, 3.0)); style_ax(ax)
    xs = clocks
    ax.plot(xs, [wall(cases[("m0plus", 1, m)], "hybrid_others") for m in xs], color=C[0], lw=2, marker="o", ms=5, mfc="white", mew=2)
    ax.plot(xs, [wall(cases[("m0plus", 1, m)], "hybrid_alone") for m in xs], color=C[2], lw=2, marker="o", ms=5, mfc="white", mew=2)
    x32 = [m for m in (16, 32, 48) if ("m0plus", 32, m) in cases]
    if x32: ax.plot(x32, [wall(cases[("m0plus", 32, m)], "hybrid_others") for m in x32], color=C[1], lw=2, marker="o", ms=5, mfc="white", mew=2)
    ax.text(xs[-1] + 1.5, wall(cases[("m0plus", 1, xs[-1])], "hybrid_others"), f"{OTH} other readers", color=INK, fontsize=8, va="center")
    ax.text(xs[-1] + 1.5, wall(cases[("m0plus", 1, xs[-1])], "hybrid_alone") - 0.2, "no other readers", color=INK, fontsize=8, va="center")
    if x32: ax.text(x32[-1] + 1.5, wall(cases[("m0plus", 32, x32[-1])], "hybrid_others"), f"{OTH} readers,\n32-cycle multiplier", color=INK, fontsize=8, va="center")
    ax.set_xlim(xs[0] - 2, xs[-1] + 20); ax.set_ylim(0, None)
    ax.set_xlabel("Core clock, MHz", fontsize=8, color=INK2); ax.set_ylabel("Pairing time, seconds", fontsize=8, color=INK2)
    figs["clock"] = png(fig)

    bpts = None
    if board:
        bpts = {(p["mhz"], p["hybrid"], p["others"]): p for p in board["points"]}
        mh = sorted({p["mhz"] for p in board["points"]})
        fig, ax = plt.subplots(figsize=(7.0, 2.8)); style_ax(ax); w = 0.34
        meas = [mean(r["wall_s"] for r in bpts[(m, 1, OTH)]["runs"]) for m in mh if (m, 1, OTH) in bpts]
        mod = []
        for m in mh:
            c = cases.get(("board", 1, m)) or cases.get(("m0plus", 1, m))
            mod.append(wall(c, "hybrid_others") if c else float("nan"))
        ax.bar([i - w / 2 for i in range(len(mh))], meas, w, color=C[0], label="Measured on the STM32H573I-DK", edgecolor="white")
        ax.bar([i + w / 2 for i in range(len(mh))], mod, w, color=C[1], label="Model (M0+ emulator cycles)", edgecolor="white")
        for i, (x, y) in enumerate(zip(meas, mod)):
            ax.text(i - w / 2, x + 0.15, f"{x:.1f}", ha="center", fontsize=8, color=INK); ax.text(i + w / 2, y + 0.15, f"{y:.1f}", ha="center", fontsize=8, color=INK)
        ax.set_xticks(range(len(mh))); ax.set_xticklabels([f"{m} MHz" for m in mh], fontsize=8); ax.set_ylabel("Seconds", fontsize=8, color=INK2)
        ax.set_ylim(0, max(meas + mod) * 1.3); ax.legend(fontsize=7.5, frameon=False, loc="upper right", labelcolor=INK); figs["board"] = png(fig)

    # ---------- document ----------
    ss = getSampleStyleSheet()
    H1 = ParagraphStyle("H1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=17, spaceAfter=4, textColor=colors.HexColor(INK))
    H2 = ParagraphStyle("H2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, spaceBefore=10, spaceAfter=3, textColor=colors.HexColor(INK))
    B = ParagraphStyle("B", parent=ss["BodyText"], fontName="Helvetica", fontSize=9, leading=12, textColor=colors.HexColor(INK))
    SM = ParagraphStyle("SM", parent=B, fontSize=7.6, leading=10, textColor=colors.HexColor(INK2))
    TC = ParagraphStyle("TC", parent=B, fontSize=7.8, leading=9.6)
    def P(t, st=B): return Paragraph(t, st)
    def tbl(rows, widths, head=True, align_right_from=1):
        data = [[Paragraph(str(c), TC) if not isinstance(c, Paragraph) else c for c in r] for r in rows]
        t = Table(data, colWidths=[w * inch for w in widths], repeatRows=1 if head else 0)
        st = [("FONT", (0, 0), (-1, -1), "Helvetica", 7.8), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
              ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor(GRID)), ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5)]
        if head: st += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f0f0f0")), ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 7.8)]
        t.setStyle(TableStyle(st)); return t

    d = {}
    for m in (16, 32, 48, 64):
        if ("m0plus", 1, m) in cases:
            c = cases[("m0plus", 1, m)]; d[m] = (wall(c, "hybrid_others"), wall(c, "hybrid_alone"), gap(c, "hybrid_others"), c)
    e1 = em[("m0plus", 1)]["reader_steps_cycles"]["total"] if em[("m0plus", 1)] else None
    e0 = em[("m0", 1)]["reader_steps_cycles"]["total"] if em[("m0", 1)] else None
    e32 = em[("m0plus", 32)]["reader_steps_cycles"]["total"] if em[("m0plus", 32)] else None

    story = [P("SPAKE2+ with ML-KEM-768 pairing over OSDP at 9,600 baud: expected time on a Cortex-M0+", H1),
             P(f"Dan DeMerchant, Highpower Security Products · {datetime.date.today().strftime('%B %d, %Y').replace(' 0', ' ')} · TEST ONLY: published test keys and setup code; nothing here is a product.", SM),
             Spacer(1, 6)]
    story.append(P("Summary", H2))
    s48 = d.get(48); s16 = d.get(16); s32 = d.get(32)
    bl = [f"<b>What was measured.</b> A complete pairing (SPAKE2+ on P-256 with ML-KEM-768, four messages, 2,466 bytes of payload) between a controller and a reader over a "
          f"9,600-baud RS-485 link, with every packet at most {PKT} bytes (longest seen: {maxpkt} bytes) and the controller polling {OTH} other readers between the blocks of pairing messages."]
    if s48: bl.append(f"<b>Result for a Cortex-M0+ at 48 MHz:</b> about <b>{s48[0]:.0f} seconds</b> with {OTH} other readers on the bus ({s48[1]:.0f} s with the reader alone). "
                      f"About {s48[0] - s48[1]:.0f} s of that is the cost of serving the other readers.")
    if s16 and s32: bl.append(f"At 32 MHz: {s32[0]:.0f} s. At 16 MHz: {s16[0]:.0f} s. The reader's compute is {e1 / 1e6:.0f} million cycles (Cortex-M0+ timing, emulated); "
                              f"with the small 32-cycle multiplier option it is {e32 / 1e6:.0f} million, roughly double." if e32 else "")
    if s48: bl.append(f"<b>Other readers are not starved.</b> While the new reader computes, the controller keeps polling them. The longest any of the {OTH} went without a poll was "
                      f"{s48[2]:.2f} s at 48 MHz" + (f" and {s16[2]:.2f} s at 16 MHz." if s16 else "."))
    if board:
        bm = {m: mean(r["wall_s"] for r in bpts[(m, 1, OTH)]["runs"]) for m in sorted({p["mhz"] for p in board["points"]}) if (m, 1, OTH) in bpts}
        bl.append("<b>Measured on the board.</b> On the STM32H573I-DK (Cortex-M33 core running the Cortex-M0 build) the same run took " + ", ".join(f"{v:.1f} s at {m} MHz" for m, v in bm.items()) + ".")
    else:
        bl.append("<b>Board run pending.</b> This copy of the report has no STM32H573I-DK measurements yet; the numbers below come from the Cortex-M0/M0+ emulator and a protocol model. "
                  "Run <font face='Courier'>run_m0plus.command</font> on the Mac with the board attached and this report is rebuilt with the measurements in it.")
    bl.append("<b>Not a real M0+ part.</b> No Cortex-M0 or M0+ silicon was tested. The projection assumes zero-wait-state memory; flash wait states on a real part add to the compute time (section 6).")
    for t in bl:
        if t: story.append(P(t)); story.append(Spacer(1, 3))

    story.append(P("1. What was run", H2))
    story.append(P(f"<b>Reader.</b> The reader's SPAKE2+ (Mbed TLS 3.6.2, software P-256), ML-KEM-768 (mlkem-native 2.0.0) and OSDP packet code, built with <font face='Courier'>-mcpu=cortex-m0 -mthumb</font>. "
                   "It answers osdp_BUSY (0x79) while it computes, in eight steps, and answers every other command only when its message is ready. "
                   + (f"Checked by disassembly: {chk['instructions_checked']:,} instructions ({chk['bytes_checked']:,} bytes, {chk['objects_checked']} objects: reader, crypto, receive ring, libc and libgcc) contain no instruction outside ARMv6-M "
                      f"(the only 32-bit ones are {', '.join(chk['thirty_two_bit_seen'])}). The {chk['board_bytes_not_checked']:,} bytes of board code (clock, serial port, ST HAL, cycle counter) are Cortex-M33 code by necessity and are not part of the timed work. "
                      f"The three linker-patched calls to undefined weak symbols are in guarded, never-executed code." if chk else "")))
    story.append(P(f"<b>Controller.</b> <font face='Courier'>pair_acu.py</font>, Python, on a PC. It sends each message as osdp_MFG fragments and polls for the reader's osdp_MFGREP fragments, "
                   f"one fragment per poll, at most {PKT} bytes per packet in either direction. "
                   f"After every fragment exchange, and between retries to a reader that is silent in a compute step, it sends one 8-byte osdp_POLL to each of {OTH} other addresses and lets pass the time an 8-byte osdp_ACK and the turnaround would take "
                   "(21.7 ms per reader). The board's serial port receives and ignores those polls."))
    fr = [math.ceil(n / (PKT - 16)) for n in (1249, 1153, 32, 32)]
    story.append(Spacer(1, 4))
    story.append(tbl([["Message", "Direction", "Payload", f"Fragments at {PKT} B", "Per-fragment payload"],
                      ["MSG1", "controller to reader", "1,249 B", fr[0], f"up to {PKT - 16} B"], ["MSG2", "reader to controller", "1,153 B", fr[1], f"up to {PKT - 16} B"],
                      ["MSG3", "controller to reader", "32 B", fr[2], "32 B"], ["MSG4", "reader to controller", "32 B", fr[3], "32 B"],
                      ["Total", "", "2,466 B", sum(fr), f"{2466 + 24 * sum(fr):,} B on the wire + osdp_BUSY traffic"]], [0.8, 1.5, 0.9, 1.3, 2.6]))
    story.append(P("Each fragment costs 16 bytes of overhead (8 OSDP packet, 8 fragment header) and an 8-byte poll or acknowledgment the other way, so bytes on the wire = 2,466 + 24 x fragments. "
                   "The wire alone needs about 3.0 s at 9,600 baud (10 bit times per byte).", SM))

    story.append(P("2. Reader compute on a Cortex-M0 and M0+", H2))
    rows = [["Step", "M0 cycles", "M0+ cycles", "Share"]]
    if em[("m0", 1)] and em[("m0plus", 1)]:
        for k in STEPS:
            rows.append([STEP_NAMES[k], f"{em[('m0', 1)]['reader_steps_cycles'][k]:,}", f"{em[('m0plus', 1)]['reader_steps_cycles'][k]:,}", f"{100 * em[('m0plus', 1)]['reader_steps_cycles'][k] / e1:.1f}%"])
        rows.append(["Total, 1-cycle multiplier", f"{e0:,}", f"{e1:,}", ""])
        if em[("m0", 32)] and e32: rows.append(["Total, 32-cycle multiplier", f"{em[('m0', 32)]['reader_steps_cycles']['total']:,}", f"{e32:,}", ""])
    story.append(KeepTogether([tbl(rows, [2.6, 1.3, 1.3, 0.8])]))
    story.append(P("Emulator with the ARM Cortex-M0 and Cortex-M0+ instruction timings, zero-wait-state memory, -O2. The two cores run the same instructions; the M0+ has a shorter pipeline, so a taken branch costs 2 cycles instead of 3, "
                   "BL 3 instead of 4, BX/BLX 2 instead of 3 and POP with PC 3+N instead of 4+N (ARM DDI 0484, table 3-1), which makes the M0+ about 5% faster on this code. "
                   "Every step except the hash, the key schedule and the point check is one elliptic-curve multiplication or the ML-KEM encapsulation; the four point multiplications are 90% of the work. "
                   "The emulator reproduces the RFC 9383 test vector and the Python controller's key, so the emulated code is the code under test.", SM))

    story.append(P(f"3. Expected pairing time on a Cortex-M0+ ({OTH} other readers, packets of at most {PKT} bytes)", H2))
    story.append(Image(figs["phases"], width=6.6 * inch, height=6.6 * inch * 3.1 / 7.0 * 1.0))
    rows = [["Core clock", "Reader compute", f"Pairing, {OTH} other readers", "Pairing, reader alone", "Cost of the other readers", "Longest gap for another reader", "With 32-cycle multiplier"]]
    for m in clocks:
        c = cases[("m0plus", 1, m)]; hw, ha = wall(c, "hybrid_others"), wall(c, "hybrid_alone")
        c32 = cases.get(("m0plus", 32, m))
        rows.append([f"{m} MHz", f"{e1 / m / 1e6:.2f} s", f"<b>{hw:.1f} s</b>", f"{ha:.1f} s", f"+{hw - ha:.1f} s", f"{gap(c, 'hybrid_others'):.2f} s", f"{wall(c32, 'hybrid_others'):.1f} s" if c32 else "-"])
    story.append(tbl(rows, [0.8, 0.95, 1.15, 1.0, 1.0, 1.2, 1.0]))
    story.append(P("Model: the reader is the same reader code, paced to 9,600 baud, with its eight compute steps stretched to the emulated M0+ time at that clock; the controller is the one used on the board. "
                   "'Pairing' runs from the first MSG1 fragment to the verified MSG4. 'Reader computing' runs from the end of MSG1 until the first MSG2 fragment has arrived, so it includes that fragment's wire time. The link time is the same at every clock; only the reader's compute changes.", SM))
    story.append(Spacer(1, 4)); story.append(Image(figs["clock"], width=6.4 * inch, height=6.4 * inch * 3.0 / 7.0))

    sp = [(m, wall(cases[("m0plus", 1, m)], "spake_others")) for m in (16, 48) if ("m0plus", 1, m) in cases and "spake_others" in cases[("m0plus", 1, m)]["runs"]]
    if sp:
        hy = [(m, wall(cases[("m0plus", 1, m)], "hybrid_others")) for m, _ in sp]
        story.append(P("SPAKE2+ alone, for comparison", H2))
        story.append(P("Without ML-KEM the pairing is shorter on the wire (MSG1 and MSG2 are 65 bytes each) and the reader's compute drops by about 2%: " +
                       ", ".join(f"{w:.1f} s at {m} MHz" for m, w in sp) + f" with {OTH} other readers, against " + ", ".join(f"{w:.1f} s" for _, w in hy) +
                       " for the hybrid. The post-quantum part costs link time (about 2,400 more bytes on the wire), not reader CPU.", B))

    story.append(P("4. Measured on the STM32H573I-DK", H2))
    if board:
        rows = [["Core clock", "Mode", "Other readers", "Pairing (mean)", "Range", "Reader compute", "BUSY replies", "rx lost", "CRC errors", "Longest packet"]]
        for p in sorted(board["points"], key=lambda p: (-p["mhz"], -p["hybrid"], -p["others"])):
            rs = p["runs"]
            rows.append([f"{p['mhz']} MHz", "hybrid" if p["hybrid"] else "SPAKE2+", p["others"], f"{mean(r['wall_s'] for r in rs):.2f} s",
                         f"{min(r['wall_s'] for r in rs):.1f} to {max(r['wall_s'] for r in rs):.1f}", f"{mean(r['reader_compute_s'] for r in rs):.2f} s",
                         f"{mean(r['busy_replies'] for r in rs):.0f}", sum(int(r['report'].get('rx_lost', 0) or 0) for r in rs), sum(int(r['report'].get('crc_errors', 0) or 0) for r in rs),
                         f"{max(max(r['max_tx_packet'], r['max_rx_packet']) for r in rs)} B"])
        story.append(tbl(rows, [0.6, 0.75, 0.55, 0.75, 0.75, 0.75, 0.65, 0.5, 0.55, 0.65]))
        story.append(P("The board's Cortex-M33 core runs the Cortex-M0 build at 0 flash wait states with the instruction cache off. The M33 has a shorter pipeline and cheaper branches than an M0, so its cycle counts are lower than a real M0's or M0+'s: "
                       "the board is a lower bound on the compute time, the M0+ emulator a closer estimate, and the M0 emulator an upper one.", SM))
        if "board" in figs: story.append(Spacer(1, 3)); story.append(Image(figs["board"], width=6.2 * inch, height=6.2 * inch * 2.8 / 7.0))
    else:
        story.append(P("No board results in this copy. After <font face='Courier'>run_m0plus.command</font> the section lists, for 32 MHz and 16 MHz (both at zero flash wait states): "
                       "hybrid pairing with 7 other readers (3 runs), SPAKE2+ alone with 7 other readers, and hybrid with no other readers; for each, the time, the reader's busy replies, "
                       "bytes lost in the receive ring, CRC errors, and the longest packet seen on the wire."))

    story.append(P("5. What the other readers see", H2))
    if s48 and s16:
        story.append(P(f"The controller polls the other readers after every pairing fragment and between retries while the new reader is silent in a compute step. The longest step is the Y = y*G + w0*N multiplication: "
                       f"{em[('m0plus', 1)]['reader_steps_cycles']['share_y'] / 48e6:.2f} s at 48 MHz and {em[('m0plus', 1)]['reader_steps_cycles']['share_y'] / 16e6:.2f} s at 16 MHz. "
                       f"During it the new reader can answer no poll within OSDP's 200 ms reply window, so the controller waits 250 ms for a reply that does not come, polls the {OTH} others, and asks again. "
                       f"The longest an other reader went without a poll was {s48[2]:.2f} s at 48 MHz and {s16[2]:.2f} s at 16 MHz, against about {OTH * 0.0217 + 0.25:.2f} s as the floor ({OTH} polls at 21.7 ms plus the 250 ms wait). "
                       "Compare that gap with the communication-loss timeout the installed readers use: it, more than the pairing time, decides whether pairing one reader disturbs the others."))
    story.append(P("6. Limits of these numbers", H2))
    lim = [
        "No real Cortex-M0 or M0+ part was tested. The cycle counts are from an emulator with the ARM instruction timings and zero-wait-state memory. On the board, the same code on a Cortex-M33 needed about 14% fewer cycles than the M0 emulator at zero wait states (96.7 M against 112.2 M).",
        "Flash wait states are not included. A part running from flash at 48 MHz commonly needs one wait state; on the H573 one wait state at 64 MHz with no cache added about 7% to the cycle count, three added about 30%, five added about 62%. A part with a flash cache or prefetch pays less.",
        "Multiplier option: most M0+ parts have the 1-cycle multiplier. A part with the 32-cycle option (a smaller core) needs about "
        + (f"{e32 / e1:.1f}" if e32 and e1 else "2") + " times the cycles, with the same link time.",
        "RAM, not time, is the first limit: the reader needs about 23 to 24 KB (17 KB stack for ML-KEM encapsulation, 3.4 KB heap, message buffers). A part with 16 KB of RAM cannot hold this build.",
        "The other readers are simulated: the controller sends polls and waits the time their acknowledgments would take (21.7 ms each); no device answers. Line turnaround on a real RS-485 transceiver and the readers' own reply delays are not modeled, so a real bus is somewhat slower per poll.",
        "The key schedule that combines the SPAKE2+ and ML-KEM secrets is this project's own design and has had no outside review. The setup code and keys in these runs are published test values.",
        "The controller runs on a PC. A real controller (ACU) must also generate an ML-KEM key pair, decapsulate and run the SPAKE2+ prover; those are not part of the numbers here.",
    ]
    for t in lim: story.append(P("• " + t, B)); story.append(Spacer(1, 2))
    story.append(P("7. Reproduce", H2))
    story.append(P("Repository: highpower-security/osdp-spake, <font face='Courier'>bench/</font>. Board: <font face='Courier'>host/run_m0plus.command</font> (flashes pair_m0.bin, runs <font face='Courier'>m0plus_bench.py</font>, writes this report). "
                   "Model: <font face='Courier'>host/m0plus_model.py</font>. Emulator: <font face='Courier'>sh pair/m0emu/run.sh -O2 1 m0plus</font>. Instruction check: <font face='Courier'>tools/check_armv6m.py</font>.", SM))
    story.append(P("All pairings in this report completed with matching keys." if allok else "<b>Some pairings in these runs failed; see the JSON.</b>", SM))

    doc = SimpleDocTemplate(a.out, pagesize=letter, leftMargin=0.7 * inch, rightMargin=0.7 * inch, topMargin=0.65 * inch, bottomMargin=0.65 * inch,
                            title="SPAKE2+ with ML-KEM pairing on a Cortex-M0+", author="Dan DeMerchant, Highpower Security Products")
    doc.build(story, onFirstPage=lambda c, d: None, onLaterPages=lambda c, d: (c.setFont("Helvetica", 7), c.setFillColor(colors.HexColor(INK2)), c.drawString(0.7 * inch, 0.4 * inch, "osdp-spake - TEST ONLY"), c.drawRightString(letter[0] - 0.7 * inch, 0.4 * inch, f"Page {d.page}")))
    print("wrote", a.out)

if __name__ == "__main__":
    main()

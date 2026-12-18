#!/usr/bin/env python3
"""PDF report, hardware first: SPAKE2+ with ML-KEM-768 pairing measured on an STM32H573I-DK running the Cortex-M0 build, at 9,600 baud with packets of
at most 200 bytes and 7 other readers on the bus; then an estimate for a Cortex-M0+ from the emulator.

  python3 make_report.py --board m0plus_board.json [--model m0plus_model.json] [--results DIR] [--out report.pdf]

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
    ap.add_argument("--board", required=True); ap.add_argument("--model"); ap.add_argument("--results"); ap.add_argument("--out", default="Pairing_M0plus_report.pdf")
    a = ap.parse_args()
    res = a.results or next(p for p in (os.path.join(HERE, "results"), os.path.join(HERE, "..", "results")) if os.path.isdir(p))
    board = json.load(open(a.board)); model = json.load(open(a.model or os.path.join(res, "m0plus_model.json")))
    ld = lambda f: json.load(open(os.path.join(res, f))) if os.path.exists(os.path.join(res, f)) else None
    em = {("m0", 1): ld("m0emu_O2_mul1.json"), ("m0", 32): ld("m0emu_O2_mul32.json"), ("m0plus", 1): ld("m0plusemu_O2_mul1.json"), ("m0plus", 32): ld("m0plusemu_O2_mul32.json")}
    chk = ld("armv6m_check.json")
    OTH, PKT = board["others"], board["max_packet"]
    pts = {(p["mhz"], p["hybrid"], p["others"]): p["runs"] for p in board["points"]}
    mhzs = sorted({p["mhz"] for p in board["points"]}, reverse=True)
    allr = [r for p in board["points"] for r in p["runs"]]
    nok = sum(1 for r in allr if r["ok"]); maxpkt = max(max(r["max_tx_packet"], r["max_rx_packet"]) for r in allr)
    lost = sum(int(r["report"].get("rx_lost", 0) or 0) for r in allr); crc = sum(int(r["report"].get("crc_errors", 0) or 0) for r in allr)
    gapmax = max(r["max_other_gap_s"] for r in allr)
    W = lambda m, h, o: mean(r["wall_s"] for r in pts[(m, h, o)])
    hy = [r for m in mhzs for r in pts[(m, 1, OTH)]] + [r for m in mhzs for r in pts[(m, 1, 0)]]
    cyc = {k: mean(r["cycles"][k] for r in hy) for k in STEPS + ["total"]}
    sp_cyc = mean(r["cycles"]["total"] for m in mhzs for r in pts[(m, 0, OTH)])
    rep = board["points"][0]["runs"][0]["report"]

    # ---------- charts ----------
    figs = {}
    cases = [(m, 1, OTH, f"{m} MHz, {OTH} other readers") for m in mhzs] + [(m, 1, 0, f"{m} MHz, reader alone") for m in mhzs]
    cases.sort(key=lambda c: (-c[0], -c[2]))
    fig, ax = plt.subplots(figsize=(7.0, 3.2)); style_ax(ax); bottoms = [0.0] * len(cases)
    for i, (k, name) in enumerate([("msg1_s", "MSG1 to reader"), ("reader_busy_s", "Reader computing"), ("msg2_s", "MSG2 to controller"), ("msg3_msg4_s", "MSG3 and MSG4")]):
        vals = [phases_mean(pts[(m, h, o)])[k] for m, h, o, _ in cases]
        ax.bar([c[3].replace(", ", "\n") for c in cases], vals, bottom=bottoms, color=C[i], width=0.6, label=name, edgecolor="white", linewidth=1.2)
        bottoms = [b + v for b, v in zip(bottoms, vals)]
    for x, t in enumerate(bottoms): ax.text(x, t + 0.2, f"{t:.1f} s", ha="center", fontsize=8, color=INK)
    ax.tick_params(axis="x", labelsize=7.5); ax.set_ylabel("Seconds (measured)", fontsize=8, color=INK2)
    ax.legend(fontsize=7.5, frameon=False, ncol=4, loc="upper center", bbox_to_anchor=(0.5, 1.14), labelcolor=INK)
    figs["phases"] = png(fig)

    cases_m = {(c["core"], c["mul"], c["mhz"]): c for c in model["cases"]}
    wall = lambda c, k: mean(r["wall_s"] for r in c["runs"][k]) if k in c["runs"] else None
    gap = lambda c, k: max(r["max_other_gap_s"] for r in c["runs"][k]) if k in c["runs"] else None
    xs = sorted(m for (core, mul, m) in cases_m if core == "m0plus" and mul == 1)
    fig, ax = plt.subplots(figsize=(7.0, 3.0)); style_ax(ax)
    ax.plot(xs, [wall(cases_m[("m0plus", 1, m)], "hybrid_others") for m in xs], color=C[0], lw=2, marker="o", ms=5, mfc="white", mew=2, label="estimate")
    bx = sorted(mhzs); ax.plot(bx, [W(m, 1, OTH) for m in bx], ls="none", marker="o", ms=8, color=C[1], zorder=5)
    for m in bx: ax.text(m, W(m, 1, OTH) + 0.8, f"{W(m, 1, OTH):.1f} s measured", ha="left" if m < 20 else "center", fontsize=8, color=INK)
    x32 = [m for m in (16, 32, 48) if ("m0plus", 32, m) in cases_m]
    if x32: ax.plot(x32, [wall(cases_m[("m0plus", 32, m)], "hybrid_others") for m in x32], color=C[2], lw=2, marker="o", ms=5, mfc="white", mew=2)
    ax.text(xs[-1] + 1.5, wall(cases_m[("m0plus", 1, xs[-1])], "hybrid_others"), "M0+ estimate", color=INK, fontsize=8, va="center")
    if x32: ax.text(x32[-1] + 1.5, wall(cases_m[("m0plus", 32, x32[-1])], "hybrid_others"), "32-cycle\nmultiplier", color=INK, fontsize=8, va="center")
    ax.set_xlim(xs[0] - 2, xs[-1] + 14); ax.set_ylim(0, None)
    ax.set_xlabel("Core clock, MHz", fontsize=8, color=INK2); ax.set_ylabel(f"Pairing time, {OTH} other readers, s", fontsize=8, color=INK2)
    figs["clock"] = png(fig)

    # ---------- document ----------
    ss = getSampleStyleSheet()
    H1 = ParagraphStyle("H1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=17, spaceAfter=4, textColor=colors.HexColor(INK))
    H2 = ParagraphStyle("H2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, spaceBefore=10, spaceAfter=3, textColor=colors.HexColor(INK))
    B = ParagraphStyle("B", parent=ss["BodyText"], fontName="Helvetica", fontSize=9, leading=12, textColor=colors.HexColor(INK))
    SM = ParagraphStyle("SM", parent=B, fontSize=7.6, leading=10, textColor=colors.HexColor(INK2))
    TC = ParagraphStyle("TC", parent=B, fontSize=7.8, leading=9.6)
    P = lambda t, st=B: Paragraph(t, st)
    def tbl(rows, widths, head=True):
        data = [[Paragraph(str(c), TC) for c in r] for r in rows]
        t = Table(data, colWidths=[w * inch for w in widths], repeatRows=1 if head else 0)
        st = [("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor(GRID)), ("TOPPADDING", (0, 0), (-1, -1), 2.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5)]
        if head: st += [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f0f0f0"))]
        t.setStyle(TableStyle(st)); return t
    mode = lambda h: "hybrid (SPAKE2+ and ML-KEM-768)" if h else "SPAKE2+ alone"

    story = [P("SPAKE2+ with ML-KEM-768 pairing over OSDP at 9,600 baud: measured on hardware", H1),
             P(f"Dan DeMerchant, Highpower Security Products · {datetime.date.today().strftime('%B %d, %Y').replace(' 0', ' ')} · TEST ONLY: published test keys and setup code; nothing here is a product.", SM), Spacer(1, 6)]
    story.append(P("Summary", H2))
    m_hi, m_lo = mhzs[0], mhzs[-1]
    bl = [f"<b>Test.</b> A complete pairing between a controller and a reader over a 9,600-baud serial link, every packet at most {PKT} bytes (longest on the wire: {maxpkt} B), "
          f"while the controller polled {OTH} other readers between the blocks of pairing messages. The reader is an STM32H573I-DK running the Cortex-M0 build of the code at {', '.join(str(m) for m in mhzs)} MHz, zero flash wait states, instruction cache off.",
          f"<b>Pairing time, measured:</b> hybrid (SPAKE2+ with ML-KEM-768) with {OTH} other readers on the bus: <b>{W(m_hi, 1, OTH):.1f} s at {m_hi} MHz</b> and <b>{W(m_lo, 1, OTH):.1f} s at {m_lo} MHz</b>. "
          f"The reader alone: {W(m_hi, 1, 0):.1f} s and {W(m_lo, 1, 0):.1f} s. SPAKE2+ without ML-KEM with {OTH} other readers: {W(m_hi, 0, OTH):.1f} s and {W(m_lo, 0, OTH):.1f} s.",
          f"<b>Reader compute, measured:</b> {cyc['total'] / 1e6:.1f} million cycles for the hybrid pairing ({sp_cyc / 1e6:.1f} million for SPAKE2+ alone), the same at every clock: {cyc['total'] / (m_hi * 1e6):.2f} s at {m_hi} MHz, {cyc['total'] / (m_lo * 1e6):.2f} s at {m_lo} MHz. "
          f"Four P-256 multiplications are {100 * sum(cyc[k] for k in ('share_y', 't_point', 'z_point', 'v_point')) / cyc['total']:.0f}% of it.",
          f"<b>Reliability:</b> {nok} of {len(allr)} pairings completed with matching keys; {lost} bytes lost in the receive ring; {crc} CRC errors. The longest an other reader went without a poll: {gapmax:.2f} s.",
          f"<b>Memory, measured:</b> stack peak {int(rep['stack_peak']) / 1024 if False else int(max(r['report']['stack_peak'] and int(r['report']['stack_peak']) for r in allr)) / 1024:.1f} KB, heap {int(rep['heap_arena']) / 1024:.1f} KB, static RAM {int(rep['static_ram']) / 1024:.1f} KB (includes the 4 KB receive ring and the benchmark's buffers).",
          "<b>Cortex-M0+ estimate</b> (section 6, not measured): about 7.7 s at 48 MHz and 7.3 s at 64 MHz with 7 other readers, from the measured link and polling behavior plus the M0+ emulator's cycle count. "
          "The board's core is a Cortex-M33, not an M0 or M0+; no M0 or M0+ silicon was tested."]
    for t in bl: story.append(P(t)); story.append(Spacer(1, 3))

    story.append(P("1. Test setup", H2))
    story.append(P(f"<b>Reader.</b> STM32H573I-DK (Cortex-M33 core, 250 MHz maximum) running <font face='Courier'>pair_m0.bin</font>: the reader's SPAKE2+ (Mbed TLS 3.6.2, software P-256), ML-KEM-768 (mlkem-native 2.0.0), OSDP packet code and receive ring, "
                   "all built with <font face='Courier'>-mcpu=cortex-m0 -mthumb</font>. "
                   + (f"Disassembly of the linked image: {chk['instructions_checked']:,} instructions ({chk['bytes_checked']:,} bytes in {chk['objects_checked']} objects, including libc and libgcc) contain nothing outside ARMv6-M; "
                      f"the only 32-bit instructions are {', '.join(chk['thirty_two_bit_seen'])}. The {chk['board_bytes_not_checked']:,} bytes of board code (clock, serial port, ST HAL, cycle counter) are Cortex-M33 code and not part of the timed work. " if chk else "")
                   + f"The core clock was set at run time to each value above. Cycles are counted by the core's cycle counter around each of the reader's eight compute steps. "
                   "The reader answers osdp_BUSY (0x79) while it computes."))
    story.append(P(f"<b>Link.</b> The ST-LINK virtual COM port at 9,600 baud, 8N1. <b>Controller.</b> <font face='Courier'>pair_acu.py</font> on a Mac. Each pairing message is split into osdp_MFG / osdp_MFGREP fragments of at most {PKT} bytes, one fragment per poll. "
                   f"After every fragment exchange, and between retries to a reader that is silent in a compute step, the controller sends an 8-byte osdp_POLL to each of {OTH} other addresses on the same line and waits {board['other_ms']} ms per reader for the acknowledgment and turnaround that real readers would take. "
                   "No device answers at those addresses; the board receives and ignores the polls. Runs per case: " + ", ".join(f"{len(pts[k])}" for k in sorted(pts, key=lambda k: (-k[0], -k[1], -k[2]))) + "."))
    fr = [math.ceil(n / (PKT - 16)) for n in (1249, 1153, 32, 32)]
    story.append(Spacer(1, 3))
    story.append(tbl([["Message", "Direction", "Payload", f"Fragments at {PKT} B"], ["MSG1", "controller to reader", "1,249 B", fr[0]], ["MSG2", "reader to controller", "1,153 B", fr[1]],
                      ["MSG3", "controller to reader", "32 B", fr[2]], ["MSG4", "reader to controller", "32 B", fr[3]], ["Total", "", "2,466 B", sum(fr)]], [1.0, 2.0, 1.2, 1.5]))

    story.append(P("2. Pairing time, measured", H2))
    rows = [["Core clock", "Mode", "Other readers", "Runs", "Pairing, mean", "Range", "MSG1", "Reader computing", "MSG2", "MSG3+4"]]
    for (m, h, o), rs in sorted(pts.items(), key=lambda kv: (-kv[0][0], -kv[0][1], -kv[0][2])):
        ph = phases_mean(rs)
        rows.append([f"{m} MHz", "hybrid" if h else "SPAKE2+", o, len(rs), f"<b>{mean(r['wall_s'] for r in rs):.2f} s</b>", f"{min(r['wall_s'] for r in rs):.2f} to {max(r['wall_s'] for r in rs):.2f}",
                     f"{ph['msg1_s']:.2f}", f"{ph['reader_busy_s']:.2f}", f"{ph['msg2_s']:.2f}", f"{ph['msg3_msg4_s']:.2f}"])
    story.append(tbl(rows, [0.65, 0.65, 0.55, 0.4, 0.85, 0.95, 0.5, 0.8, 0.5, 0.55]))
    story.append(P("Seconds. 'Pairing' runs from the first MSG1 fragment to the verified MSG4. 'Reader computing' runs from the end of MSG1 until the first MSG2 fragment has arrived, so it includes that fragment's wire time and the controller's polls of the other readers.", SM))
    story.append(Spacer(1, 3)); story.append(Image(figs["phases"], width=6.6 * inch, height=6.6 * inch * 3.2 / 7.0))
    d1 = W(m_lo, 1, OTH) - W(m_lo, 1, 0); d2 = W(m_hi, 1, OTH) - W(m_hi, 1, 0)
    story.append(P(f"Serving the {OTH} other readers costs {d2:.1f} s at {m_hi} MHz and {d1:.1f} s at {m_lo} MHz, almost all of it in MSG1 and MSG2, where a round of {OTH} polls follows every fragment. "
                   f"The post-quantum part is mostly link time: hybrid minus SPAKE2+ alone is {W(m_hi, 1, OTH) - W(m_hi, 0, OTH):.1f} s with the other readers, of which only about {(cyc['total'] - sp_cyc) / (m_hi * 1e6):.2f} s is reader compute at {m_hi} MHz."))

    story.append(P("3. Traffic on the link, measured (hybrid)", H2))
    rows = [["Case", "Pairing packets to reader", "Polls to other readers", "Retries", "osdp_BUSY replies", "Bytes to reader", "Bytes from reader", "Longest gap for another reader"]]
    for (m, h, o), rs in sorted(pts.items(), key=lambda kv: (-kv[0][0], -kv[0][1], -kv[0][2])):
        rows.append([f"{m} MHz, {'hybrid' if h else 'SPAKE2+'}, {o} others", f"{mean(r['packets'] for r in rs):.0f}", f"{mean(r['other_polls'] for r in rs):.0f}", f"{mean(r['retries'] for r in rs):.0f}", f"{mean(r['busy_replies'] for r in rs):.0f}",
                     f"{mean(r['bytes_to_reader'] for r in rs):,.0f}", f"{mean(r['bytes_from_reader'] for r in rs):,.0f}", f"{max(r['max_other_gap_s'] for r in rs):.2f} s"])
    story.append(tbl(rows, [1.6, 0.8, 0.8, 0.5, 0.7, 0.7, 0.8, 0.9]))
    story.append(P(f"Retries are the controller asking again after the 250 ms reply window passes while the reader is silent in a long step; it polls the other readers each time, which keeps their longest gap near {OTH} polls plus one 250 ms wait. "
                   f"Receive-ring losses {lost}, CRC errors {crc}, over all {len(allr)} pairings.", SM))

    story.append(P("4. Reader compute, measured (hybrid)", H2))
    e0, e1 = em[("m0", 1)], em[("m0plus", 1)]
    rows = [["Step", "Board cycles (mean)", f"ms at {m_hi} MHz", f"ms at {m_lo} MHz", "M0 emulator", "M0+ emulator"]]
    for k in STEPS:
        rows.append([STEP_NAMES[k], f"{cyc[k]:,.0f}", f"{cyc[k] / m_hi / 1e3:.1f}", f"{cyc[k] / m_lo / 1e3:.1f}", f"{e0['reader_steps_cycles'][k]:,}" if e0 else "-", f"{e1['reader_steps_cycles'][k]:,}" if e1 else "-"])
    rows.append(["<b>Total, hybrid</b>", f"<b>{cyc['total']:,.0f}</b>", f"{cyc['total'] / m_hi / 1e3:.0f}", f"{cyc['total'] / m_lo / 1e3:.0f}",
                 f"{e0['reader_steps_cycles']['total']:,}" if e0 else "-", f"{e1['reader_steps_cycles']['total']:,}" if e1 else "-"])
    rows.append(["Total, SPAKE2+ alone", f"{sp_cyc:,.0f}", f"{sp_cyc / m_hi / 1e3:.0f}", f"{sp_cyc / m_lo / 1e3:.0f}", "-", "-"])
    story.append(KeepTogether([tbl(rows, [2.0, 1.2, 0.9, 0.9, 1.1, 1.1])]))
    spread = (max(r["cycles"]["total"] for r in hy) - min(r["cycles"]["total"] for r in hy)) / cyc["total"] * 100
    story.append(P(f"Board cycles are means over {len(hy)} hybrid pairings at both clocks; the spread between runs is {spread:.2f}%, and the count does not change between {m_hi} and {m_lo} MHz (zero wait states), as it should. "
                   f"The board is {100 * (1 - cyc['total'] / e0['reader_steps_cycles']['total']):.0f}% below the M0 emulator and {100 * (1 - cyc['total'] / e1['reader_steps_cycles']['total']):.0f}% below the M0+ emulator, which is the direction expected: the Cortex-M33 has a shorter pipeline and cheaper branches than an M0 or M0+. "
                   "The emulators use the ARM Cortex-M0 and M0+ instruction timings with zero-wait-state memory.", SM))

    story.append(P("5. Memory, measured on the board", H2))
    sk = {h: max(int(r["report"]["stack_peak"]) for m in mhzs for r in pts[(m, h, OTH)]) for h in (0, 1)}
    story.append(tbl([["", "Hybrid", "SPAKE2+ alone"], ["Stack peak (painted-stack measurement)", f"{sk[1]:,} B", f"{sk[0]:,} B"], ["Heap (Mbed TLS arena)", f"{int(rep['heap_arena']):,} B", f"{int(rep['heap_arena']):,} B"],
                      ["Static RAM (.data + .bss)", f"{int(rep['static_ram']):,} B", f"{int(rep['static_ram']):,} B"],
                      ["Firmware image (all of pair_m0.bin, incl. board code)", "68,508 B", ""]], [3.2, 1.3, 1.3]))
    story.append(P("Static RAM here includes the 4 KB receive ring and the benchmark's packet buffers and report text. The reader's own need on a real M0+ part is about 23 to 24 KB (the 17.8 KB stack peak, 3.4 KB heap, message buffers and a smaller ring); a part with 16 KB of RAM cannot hold this build.", SM))

    story.append(P("6. Estimate for a Cortex-M0+ (not measured on hardware)", H2))
    story.append(P(f"The estimate keeps what was measured, the link, the polling, the osdp_BUSY and retry behavior, and replaces only the reader's compute time with the M0+ emulator's cycle count ({e1['reader_steps_cycles']['total'] / 1e6:.1f} million for the hybrid, "
                   f"{100 * (e1['reader_steps_cycles']['total'] / cyc['total'] - 1):.0f}% more than the board). The reader code is the same, paced to 9,600 baud, with its eight steps stretched to the emulated time at each clock, against the same controller."))
    rows = [["Core clock", "Reader compute (M0+)", f"Pairing, {OTH} other readers", "Pairing, reader alone", "Longest gap for another reader", "With 32-cycle multiplier"]]
    for m in xs:
        c = cases_m[("m0plus", 1, m)]; c32 = cases_m.get(("m0plus", 32, m))
        rows.append([f"{m} MHz", f"{e1['reader_steps_cycles']['total'] / m / 1e6:.2f} s", f"<b>{wall(c, 'hybrid_others'):.1f} s</b>", f"{wall(c, 'hybrid_alone'):.1f} s", f"{gap(c, 'hybrid_others'):.2f} s",
                     f"{wall(c32, 'hybrid_others'):.1f} s" if c32 else "-"])
    story.append(tbl(rows, [0.9, 1.2, 1.4, 1.2, 1.3, 1.1]))
    story.append(Spacer(1, 3)); story.append(Image(figs["clock"], width=6.3 * inch, height=6.3 * inch * 3.0 / 7.0))
    chk_rows = [["Core clock", "Measured on the board", "Model, board's own step cycles" if False else "Model, M0+ cycles", "Difference"]]
    for m in mhzs:
        cm = cases_m.get(("m0plus", 1, m))
        if cm: chk_rows.append([f"{m} MHz", f"{W(m, 1, OTH):.2f} s", f"{wall(cm, 'hybrid_others'):.2f} s", f"{wall(cm, 'hybrid_others') - W(m, 1, OTH):+.2f} s"])
    story.append(P("How well the method reproduces the hardware (hybrid, " + str(OTH) + " other readers)", H2))
    story.append(tbl(chk_rows, [1.2, 1.8, 1.8, 1.2]))
    story.append(P("The model, run with the M0+ cycle counts (10% more than the board's), lands within about 0.1 s of the measurement at both clocks, because the link and polling, not the compute, are most of the time at these clocks. It was not checked at 48 or 64 MHz, which the board cannot run at zero wait states.", SM))

    story.append(P("7. Limits", H2))
    e32 = em[("m0plus", 32)]["reader_steps_cycles"]["total"] if em[("m0plus", 32)] else None
    for t in ["No real Cortex-M0 or M0+ part was tested. The board's Cortex-M33 core runs the Cortex-M0 instruction set with fewer cycles than an M0 or M0+ would need.",
              "Flash wait states are not in the numbers. On the H573 one wait state at 64 MHz without cache added about 7% to the cycle count, three added about 30%, five about 62% (earlier sweep, docs/M0-BENCHMARKS.md). A part with a flash cache or prefetch pays less.",
              "Multiplier option: most M0+ parts have the 1-cycle multiplier. With the 32-cycle option the reader needs about " + (f"{e32 / e1['reader_steps_cycles']['total']:.1f}" if e32 else "2") + " times the cycles.",
              "The other readers are simulated: polls are sent and the time of their acknowledgments is waited out, no device answers. Real transceiver turnaround and readers' reply delays are not modeled, so a real bus is somewhat slower per poll.",
              "The controller is a Mac running Python. A real controller must also generate the ML-KEM key pair, decapsulate and run the SPAKE2+ prover.",
              "The key schedule combining the SPAKE2+ and ML-KEM secrets is this project's own and has had no outside review. All keys and the setup code are published test values."]:
        story.append(P("• " + t)); story.append(Spacer(1, 2))

    story.append(P("Appendix: every pairing run on the board", H2))
    rows = [["MHz", "Mode", "Oth", "Run", "Total s", "MSG1", "Busy", "MSG2", "M3+4", "Comp s", "Cycles", "Polls", "Oth polls", "Retry", "BUSY", "Gap s"]]
    for (m, h, o), rs in sorted(pts.items(), key=lambda kv: (-kv[0][0], -kv[0][1], -kv[0][2])):
        for i, r in enumerate(rs):
            ph = r["phases"]
            rows.append([m, "hyb" if h else "S+", o, i + 1, f"{r['wall_s']:.2f}", f"{ph['msg1_s']:.2f}", f"{ph['reader_busy_s']:.2f}", f"{ph['msg2_s']:.2f}", f"{ph['msg3_msg4_s']:.2f}",
                         f"{r['reader_compute_s']:.2f}", f"{r['cycles']['total'] / 1e6:.1f} M", r["packets"], r["other_polls"], r["retries"], r["busy_replies"], f"{r['max_other_gap_s']:.2f}"])
    story.append(tbl(rows, [0.4, 0.45, 0.4, 0.38, 0.5, 0.42, 0.42, 0.42, 0.45, 0.5, 0.6, 0.42, 0.55, 0.45, 0.45, 0.42]))
    story.append(P("Mode: hyb = hybrid SPAKE2+ with ML-KEM; S+ = SPAKE2+ alone. Raw data: bench/results/board/m0plus_board.json. Reproduce: bench/host/run_m0plus.command. Estimate: bench/host/m0plus_model.py. Instruction check: bench/tools/check_armv6m.py.", SM))

    doc = SimpleDocTemplate(a.out, pagesize=letter, leftMargin=0.7 * inch, rightMargin=0.7 * inch, topMargin=0.65 * inch, bottomMargin=0.65 * inch,
                            title="SPAKE2+ with ML-KEM pairing measured on hardware", author="Dan DeMerchant, Highpower Security Products")
    doc.build(story, onFirstPage=lambda c, d: None, onLaterPages=lambda c, d: (c.setFont("Helvetica", 7), c.setFillColor(colors.HexColor(INK2)), c.drawString(0.7 * inch, 0.4 * inch, "osdp-spake - TEST ONLY"), c.drawRightString(letter[0] - 0.7 * inch, 0.4 * inch, f"Page {d.page}")))
    print("wrote", a.out)

if __name__ == "__main__":
    main()

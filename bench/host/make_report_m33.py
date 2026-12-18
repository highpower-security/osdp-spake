#!/usr/bin/env python3
"""PDF report for the Cortex-M33 benchmark (m33_bench.py): SPAKE2+ with ML-KEM-768 pairing on the STM32H573I-DK's native Cortex-M33 build, software P-256
and the on-chip PKA accelerator, 9,600 or 38,400 baud, packets of at most 200 bytes, 7 other readers. Hardware numbers only.

  python3 make_report_m33.py --board m33_board.json --out Pairing_M33_report.pdf      Needs: pip install reportlab matplotlib
TEST ONLY: published test keys and setup code.
"""
import argparse, datetime, json, math, os
import matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Image, KeepTogether
from make_report import mean, phases_mean, png, style_ax, C, INK, INK2, GRID, STEPS, STEP_NAMES

BN = {0: "Software (Mbed TLS)", 1: "PKA accelerator"}

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--board", required=True); ap.add_argument("--out", default="Pairing_M33_report.pdf"); a = ap.parse_args()
    b = json.load(open(a.board)); OTH, PKT = b["others"], b["max_packet"]; BD = f"{b['baud']:,}"
    pts = {(p["mhz"], p["icache"], p["backend"], p["hybrid"], p["others"]): p["runs"] for p in b["points"]}
    allr = [r for p in b["points"] for r in p["runs"]]
    pairs = sorted({(k[0], k[1]) for k in pts}, key=lambda t: (-t[0], -t[1]))
    backs = sorted({k[2] for k in pts})
    lab = lambda m, ic: f"{m} MHz" + (", cache" if ic else "")
    W = lambda m, ic, be, h, o: mean(r["wall_s"] for r in pts[(m, ic, be, h, o)]) if (m, ic, be, h, o) in pts else None
    CY = lambda m, ic, be, h: mean(r["cycles"]["total"] for o in (OTH, 0) for r in pts.get((m, ic, be, h, o), []))
    ok = sum(1 for r in allr if r["ok"]); maxpkt = max(max(r["max_tx_packet"], r["max_rx_packet"]) for r in allr)
    lost = sum(int(r["report"].get("rx_lost", 0) or 0) for r in allr); crc = sum(int(r["report"].get("crc_errors", 0) or 0) for r in allr)
    gapmax = max(r["max_other_gap_s"] for r in allr)
    top = pairs[0]; low = pairs[-1]

    figs = {}
    fig, ax = plt.subplots(figsize=(7.0, 3.0)); style_ax(ax); w = 0.38; x = range(len(pairs))
    for i, be in enumerate(backs):
        vals = [W(m, ic, be, 1, OTH) for m, ic in pairs]
        ax.bar([j + (i - (len(backs) - 1) / 2) * w for j in x], vals, w, color=C[i], label=BN[be], edgecolor="white", linewidth=1.2)
        for j, v in zip(x, vals): ax.text(j + (i - (len(backs) - 1) / 2) * w, v + 0.15, f"{v:.1f}", ha="center", fontsize=7.5, color=INK)
    ax.set_xticks(list(x)); ax.set_xticklabels([lab(m, ic) for m, ic in pairs], fontsize=7.5); ax.set_ylabel(f"Pairing time, {OTH} other readers, s", fontsize=8, color=INK2)
    ax.legend(fontsize=7.5, frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2, labelcolor=INK); ax.set_ylim(0, None); figs["time"] = png(fig)

    fig, ax = plt.subplots(figsize=(7.0, 2.8)); style_ax(ax)
    for i, be in enumerate(backs):
        vals = [CY(m, ic, be, 1) / (m * 1e6) * 1000 for m, ic in pairs]
        ax.bar([j + (i - (len(backs) - 1) / 2) * w for j in x], vals, w, color=C[i], label=BN[be], edgecolor="white", linewidth=1.2)
        for j, v in zip(x, vals): ax.text(j + (i - (len(backs) - 1) / 2) * w, v * 1.15, f"{v:.0f}" if v >= 10 else f"{v:.1f}", ha="center", fontsize=7.5, color=INK)
    ax.set_yscale("log"); ax.set_xticks(list(x)); ax.set_xticklabels([lab(m, ic) for m, ic in pairs], fontsize=7.5)
    ax.set_ylabel("Reader compute, ms (log scale)", fontsize=8, color=INK2); ax.legend(fontsize=7.5, frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0), ncol=2, labelcolor=INK); figs["compute"] = png(fig)

    ss = getSampleStyleSheet()
    H1 = ParagraphStyle("H1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=17, spaceAfter=4, textColor=colors.HexColor(INK))
    H2 = ParagraphStyle("H2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=11.5, spaceBefore=10, spaceAfter=3, textColor=colors.HexColor(INK))
    B = ParagraphStyle("B", parent=ss["BodyText"], fontName="Helvetica", fontSize=9, leading=12, textColor=colors.HexColor(INK))
    SM = ParagraphStyle("SM", parent=B, fontSize=7.6, leading=10, textColor=colors.HexColor(INK2))
    TC = ParagraphStyle("TC", parent=B, fontSize=7.8, leading=9.6)
    P = lambda t, st=B: Paragraph(t, st)
    def tbl(rows, widths):
        t = Table([[Paragraph(str(c), TC) for c in r] for r in rows], colWidths=[x * inch for x in widths], repeatRows=1)
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LINEBELOW", (0, 0), (-1, -1), 0.4, colors.HexColor(GRID)), ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f0f0f0"))])); return t

    rep0 = b["points"][0]["runs"][0]["report"]
    story = [P(f"SPAKE2+ with ML-KEM-768 pairing over OSDP at {BD} baud: Cortex-M33 benchmark", H1),
             P(f"Dan DeMerchant, Highpower Security Products · {datetime.date.today().strftime('%B %d, %Y').replace(' 0', ' ')} · TEST ONLY: published test keys and setup code; nothing here is a product.", SM), Spacer(1, 6), P("Summary", H2)]
    sw = lambda m, ic: W(m, ic, 0, 1, OTH); pk = lambda m, ic: W(m, ic, 1, 1, OTH) if 1 in backs else None
    bl = [f"<b>Test.</b> A complete pairing over a {BD}-baud serial link, every packet at most {PKT} bytes (longest on the wire: {maxpkt} B), with the controller polling {OTH} other readers between the blocks of pairing messages. "
          f"The reader is an STM32H573I-DK (Cortex-M33) running its native build, at {len(pairs)} clock and cache settings, with software P-256 (Mbed TLS) and with the on-chip PKA accelerator.",
          f"<b>Pairing time, measured</b> (hybrid, {OTH} other readers): software {sw(*top):.1f} s at {lab(*top)} and {sw(*low):.1f} s at {lab(*low)}"
          + (f"; PKA {pk(*top):.1f} s and {pk(*low):.1f} s." if pk(*top) else "."),
          f"<b>Reader compute, measured</b> (hybrid): " + "; ".join(f"{BN[be].lower()} {CY(*top, be, 1) / 1e6:.1f} million cycles = {CY(*top, be, 1) / (top[0] * 1e6) * 1000:.0f} ms at {lab(*top)}" for be in backs) + ".",
          f"<b>Reliability:</b> {ok} of {len(allr)} pairings completed with matching keys; {lost} bytes lost in the receive ring; {crc} CRC errors. The longest an other reader went without a poll: {gapmax:.2f} s."]
    if 1 in backs:
        bl.append(f"<b>What the accelerator buys.</b> At {lab(*top)} the PKA cuts the reader's compute by {100 * (1 - CY(*top, 1, 1) / CY(*top, 0, 1)):.0f}% in cycles. The pairing itself is {sw(*top) - pk(*top):.1f} s shorter "
                  f"({sw(*top):.1f} s to {pk(*top):.1f} s with {OTH} other readers), because the rest of the time is the {BD}-baud link and the polling of the other readers; with no other readers the PKA pairing takes {W(top[0], top[1], 1, 1, 0):.1f} s.")
    for t in bl: story.append(P(t)); story.append(Spacer(1, 3))

    story.append(P("1. Test setup", H2))
    story.append(P(f"<b>Reader.</b> STM32H573I-DK, Cortex-M33 core, <font face='Courier'>pair.bin</font>: the reader's SPAKE2+ (Mbed TLS 3.6.2), ML-KEM-768 (mlkem-native 2.0.0), OSDP packet code and a 4 KB interrupt receive ring, built for the Cortex-M33 (Thumb-2, hardware floating point). "
                   "Backend 0 is Mbed TLS P-256 in software; backend 1 uses the on-chip PKA for the P-256 multiplications (the SPAKE2+ logic, ML-KEM and hashes stay software). The core clock and flash wait states were set at run time: 0 wait states up to 38 MHz, 1 at 64, 3 at 120, 5 at 250. "
                   "'cache' means the instruction cache was on. Cycles come from the core's cycle counter around each of the reader's compute steps; the reader answers osdp_BUSY (0x79) while it computes."))
    story.append(P(f"<b>Link and controller.</b> The ST-LINK virtual COM port at {BD} baud, 8N1; <font face='Courier'>pair_acu.py</font> on a Mac. Messages are split into osdp_MFG / osdp_MFGREP fragments of at most {PKT} bytes (16 fragments in all: MSG1 7, MSG2 7, MSG3 1, MSG4 1; 2,466 bytes of payload). "
                   f"After every fragment exchange the controller polls each of {OTH} other addresses with an 8-byte osdp_POLL and waits {b['other_ms']} ms per reader for the acknowledgment and turnaround; no device answers, the board receives and ignores the polls."))

    story.append(P("2. Pairing time, measured", H2))
    rows = [["Clock / cache", "P-256 backend", f"Hybrid, {OTH} other readers", "Range", "Hybrid, reader alone", f"SPAKE2+ alone, {OTH} other readers", "Runs"]]
    for m, ic in pairs:
        for be in backs:
            rs = pts[(m, ic, be, 1, OTH)]
            rows.append([lab(m, ic), BN[be], f"<b>{W(m, ic, be, 1, OTH):.2f} s</b>", f"{min(r['wall_s'] for r in rs):.2f} to {max(r['wall_s'] for r in rs):.2f}", f"{W(m, ic, be, 1, 0):.2f} s", f"{W(m, ic, be, 0, OTH):.2f} s", len(rs)])
    story.append(tbl(rows, [1.0, 1.25, 1.15, 0.95, 1.0, 1.1, 0.55]))
    story.append(Spacer(1, 3)); story.append(Image(figs["time"], width=6.4 * inch, height=6.4 * inch * 3.0 / 7.0))
    story.append(P("Phases of the hybrid pairing with other readers, seconds (MSG1 to reader / reader computing / MSG2 to controller / MSG3+MSG4). 'Reader computing' runs from the end of MSG1 to the first MSG2 fragment, so it includes that fragment's wire time and the polls of the other readers.", SM))
    rows = [["Clock / cache", "Backend", "MSG1", "Reader computing", "MSG2", "MSG3+4", "Total"]]
    for m, ic in pairs:
        for be in backs:
            ph = phases_mean(pts[(m, ic, be, 1, OTH)]); rows.append([lab(m, ic), BN[be], f"{ph['msg1_s']:.2f}", f"{ph['reader_busy_s']:.2f}", f"{ph['msg2_s']:.2f}", f"{ph['msg3_msg4_s']:.2f}", f"{sum(ph.values()):.2f}"])
    story.append(tbl(rows, [1.2, 1.4, 0.8, 1.2, 0.8, 0.8, 0.8]))

    story.append(P("3. Reader compute, measured (hybrid)", H2))
    story.append(Image(figs["compute"], width=6.4 * inch, height=6.4 * inch * 2.8 / 7.0))
    rows = [["Clock / cache", "Flash wait states"] + [f"{BN[be]} cycles" for be in backs] + [f"{BN[be]} ms" for be in backs]]
    for m, ic in pairs:
        ws = pts[(m, ic, backs[0], 1, OTH)][0]["report"].get("flash_ws", "?")
        rows.append([lab(m, ic), ws] + [f"{CY(m, ic, be, 1):,.0f}" for be in backs] + [f"{CY(m, ic, be, 1) / m / 1e3:,.1f}" for be in backs])
    story.append(tbl(rows, [1.3, 0.9] + [1.3] * len(backs) + [1.1] * len(backs)))
    z = (top[0], 0 if (top[0], 0) in pairs else top[1])
    story.append(P(f"Cycle counts rise with the flash wait states when the instruction cache is off: the same code needs {CY(*z, 0, 1) / CY(*low, 0, 1):.2f} times the cycles at {lab(*z)} that it needs at {lab(*low)}; the cache removes most of that. "
                   "The PKA's time is mostly its own fixed latency, so its cycle count is steadier.", SM))
    step_pt = (top[0], top[1])
    rows = [["Step"] + [f"{BN[be]}, cycles at {lab(*step_pt)}" for be in backs]]
    for k in STEPS:
        rows.append([STEP_NAMES[k]] + [f"{mean(r['cycles'][k] for r in pts[(*step_pt, be, 1, OTH)]):,.0f}" for be in backs])
    rows.append(["<b>Total, hybrid</b>"] + [f"<b>{mean(r['cycles']['total'] for r in pts[(*step_pt, be, 1, OTH)]):,.0f}</b>" for be in backs])
    story.append(KeepTogether([P("Cycles per step at " + lab(*step_pt), H2), tbl(rows, [2.4] + [2.0] * len(backs))]))

    story.append(P("4. Traffic on the link and what the other readers see", H2))
    rows = [["Case", "Pairing packets", "Polls to others", "Retries", "osdp_BUSY", "Longest gap for another reader"]]
    for m, ic in pairs:
        for be in backs:
            rs = pts[(m, ic, be, 1, OTH)]
            rows.append([f"{lab(m, ic)}, {BN[be]}", f"{mean(r['packets'] for r in rs):.0f}", f"{mean(r['other_polls'] for r in rs):.0f}", f"{mean(r['retries'] for r in rs):.0f}", f"{mean(r['busy_replies'] for r in rs):.0f}", f"{max(r['max_other_gap_s'] for r in rs):.2f} s"])
    story.append(tbl(rows, [2.3, 0.9, 0.9, 0.6, 0.7, 1.6]))
    story.append(P("Hybrid, with other readers. The more compute the reader hides behind osdp_BUSY and retries, the more retries; a PKA reader that answers inside the 250 ms reply window needs few or none.", SM))

    story.append(P("5. Memory, measured", H2))
    sk = {h: max(int(r["report"]["stack_peak"]) for k, rs in pts.items() if k[3] == h for r in rs) for h in (0, 1)}
    story.append(tbl([["", "Hybrid", "SPAKE2+ alone"], ["Stack peak", f"{sk[1]:,} B", f"{sk[0]:,} B"], ["Heap (Mbed TLS arena)", f"{int(rep0['heap_arena']):,} B", f"{int(rep0['heap_arena']):,} B"],
                      ["Static RAM (.data + .bss)", f"{int(rep0['static_ram']):,} B", f"{int(rep0['static_ram']):,} B"], ["Firmware image (pair.bin, whole image)", "66,332 B", ""]], [3.2, 1.3, 1.3]))
    story.append(P("Static RAM includes the 4 KB receive ring and the benchmark's packet buffers and report text. The H573 has 640 KB of RAM, so none of this is a limit here.", SM))

    story.append(P("6. Limits", H2))
    for t in ["These are Cortex-M33 numbers on one board. They are not Cortex-M0 or M0+ numbers; for those see the Cortex-M0+ report, which runs the Cortex-M0 build on this same board and adds an emulator estimate.",
              "The other readers are simulated: polls are sent and the time of their acknowledgments is waited out; no device answers. Real transceiver turnaround is not modeled.",
              "The controller is a Mac running Python. A real controller must also generate the ML-KEM key pair, decapsulate and run the SPAKE2+ prover.",
              "The PKA accelerates only the P-256 multiplications; its use in a product also means the key operations leave the software's constant-time guarantees to the hardware block, which this benchmark does not assess.",
              "The key schedule combining the SPAKE2+ and ML-KEM secrets is this project's own and has had no outside review. All keys and the setup code are published test values."]:
        story.append(P("• " + t)); story.append(Spacer(1, 2))

    story.append(P("Appendix: every pairing run", H2))
    rows = [["MHz", "Cache", "P-256", "Mode", "Oth", "Run", "Total s", "MSG1", "Busy", "MSG2", "M3+4", "Comp ms", "Polls", "Oth polls", "Retry", "BUSY", "Gap s"]]
    for (m, ic, be, h, o), rs in sorted(pts.items(), key=lambda kv: (-kv[0][0], -kv[0][1], kv[0][2], -kv[0][3], -kv[0][4])):
        for i, r in enumerate(rs):
            ph = r["phases"]
            rows.append([m, "on" if ic else "off", "PKA" if be else "sw", "hyb" if h else "S+", o, i + 1, f"{r['wall_s']:.2f}", f"{ph['msg1_s']:.2f}", f"{ph['reader_busy_s']:.2f}", f"{ph['msg2_s']:.2f}",
                         f"{ph['msg3_msg4_s']:.2f}", f"{r['reader_compute_s'] * 1000:.0f}", r["packets"], r["other_polls"], r["retries"], r["busy_replies"], f"{r['max_other_gap_s']:.2f}"])
    story.append(tbl(rows, [0.38, 0.42, 0.42, 0.42, 0.36, 0.34, 0.48, 0.42, 0.4, 0.42, 0.42, 0.52, 0.42, 0.52, 0.42, 0.42, 0.42]))
    story.append(P("Mode: hyb = hybrid SPAKE2+ with ML-KEM; S+ = SPAKE2+ alone. Raw data: m33_board.json (bench/results/board/m33_board.json in the repository). Reproduce: bench/host/run_m33.command.", SM))
    doc = SimpleDocTemplate(a.out, pagesize=letter, leftMargin=0.7 * inch, rightMargin=0.7 * inch, topMargin=0.65 * inch, bottomMargin=0.65 * inch,
                            title="SPAKE2+ with ML-KEM pairing on a Cortex-M33", author="Dan DeMerchant, Highpower Security Products")
    doc.build(story, onFirstPage=lambda c, d: None, onLaterPages=lambda c, d: (c.setFont("Helvetica", 7), c.setFillColor(colors.HexColor(INK2)), c.drawString(0.7 * inch, 0.4 * inch, "osdp-spake - TEST ONLY"), c.drawRightString(letter[0] - 0.7 * inch, 0.4 * inch, f"Page {d.page}")))
    print("wrote", a.out)

if __name__ == "__main__":
    main()

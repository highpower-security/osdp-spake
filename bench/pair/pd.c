/*
 * Reader (PD) side of the 9600-baud pairing benchmark. See pd.h, and host/pair_acu.py for the other side.
 *
 * Packet:  SOM 0x53 | ADDR (bit 7 set in replies) | LEN lo hi (whole packet) | CTRL (seq 0-3, bit 2 = CRC)
 *          | CMD or REPLY | DATA | CRC-16 lo hi           (CRC-16/AUG-CCITT: poly 0x1021, init 0x1D0F)
 * Commands: osdp_POLL 0x60, osdp_MFG 0x80.  Replies: osdp_ACK 0x40, osdp_NAK 0x41, osdp_MFGREP 0x90.
 * MFG / MFGREP data: vendor code 'H' 'P' 'S' | type | offset lo hi | total lo hi | chunk
 *
 * Message types, controller -> reader (in osdp_MFG; the reader ACKs each fragment):
 *   0x01 CFG       backend (0 software, 1 PKA) | hybrid (0/1) | max packet lo hi
 *   0x02 MSG1      shareP (65) [| ML-KEM-768 public key (1184)]
 *   0x03 MSG3      confirmP (32)
 *   0x04 BLOB      any bytes (throughput test; discarded)
 *   0x05 BLOBREQ   length lo hi: the reader queues a BLOB of that length
 *   0x06 REPORT    the reader queues its text report
 *   0x07 SETCLK    core clock in MHz lo hi (250, 120, 64, 32, 16, 8 or 4) | instruction cache on (0/1); the serial
 *                  port keeps its baud rate (its clock is the 64 MHz HSI, not the core clock). ACK, or NAK if refused.
 * Reader -> controller (in osdp_MFGREP, one fragment per osdp_POLL; ACK when nothing is queued):
 *   0x82 MSG2      shareV (65) [| ML-KEM-768 ciphertext (1088)]
 *   0x84 MSG4      confirmV (32), sent only after confirmP verified; one zero byte if the reader refused confirmP
 *   0x85 BLOB, 0x86 REPORT (text)
 * The reader answers the last fragment of MSG1 only after computing MSG2, so that reply comes late by
 * the computation time; a product would answer osdp_BUSY meanwhile. A repeated sequence number gets the
 * previous reply again (lost-reply recovery), as OSDP requires.
 */
#include <string.h>
#include <stdio.h>
#include "pd.h"
#include "spake2p.h"

#define SOM 0x53
#define MAXPKT 1024
static const uint8_t VC[3] = { 'H', 'P', 'S' };

static uint16_t crc16(const uint8_t *p, size_t n)
{
  uint16_t c = 0x1D0F;
  while (n--) { c ^= (uint16_t)(*p++) << 8; for (int i = 0; i < 8; i++) c = (c & 0x8000) ? (uint16_t)((c << 1) ^ 0x1021) : (uint16_t)(c << 1); }
  return c;
}

static pd_env *E;
static uint16_t max_packet = 128;
static int backend_hw = 0, hybrid = 1;
static uint8_t last_reply[MAXPKT]; static size_t last_reply_len; static int last_seq = -1;

/* incoming message being assembled */
static uint8_t in_buf[2048]; static uint8_t in_type; static uint16_t in_total, in_have;
/* outgoing message queued for polls */
static uint8_t out_buf[2048]; static uint8_t out_type; static uint16_t out_total, out_sent; static int out_ready, out_generated;

/* pairing state */
static spake2p_result result; static spake2p_timing timing; static int paired = -1, last_error;
/* Exchange state: a MSG3 is judged only while an exchange is pending (MSG1 accepted and answered, MSG3 not yet seen).
   CFG, a failed MSG1 and any MSG3 end it; the result is wiped then. */
static int pending;
static int clk_status;
static uint32_t rx_bytes, tx_bytes, packets_in, packets_out, crc_errors;

static void send_reply(uint8_t seq, uint8_t reply, const uint8_t *data, size_t n)
{
  uint8_t *p = last_reply; size_t len = 6 + n + 2;
  p[0] = SOM; p[1] = PD_ADDR | 0x80; p[2] = (uint8_t)len; p[3] = (uint8_t)(len >> 8);
  p[4] = (uint8_t)(seq & 3) | 0x04; p[5] = reply; if (n) memcpy(p + 6, data, n);
  uint16_t c = crc16(p, len - 2); p[len - 2] = (uint8_t)c; p[len - 1] = (uint8_t)(c >> 8);
  last_reply_len = len;
  E->write(p, len); tx_bytes += (uint32_t)len; packets_out++;
}

static void queue_out(uint8_t type, const uint8_t *data, size_t n)
{
  if (data && data != out_buf) memcpy(out_buf, data, n);
  out_type = type; out_total = (uint16_t)n; out_sent = 0; out_ready = 1; out_generated = data == NULL;
}

static void report(void)
{
  char *s = (char *)out_buf; size_t n = 0, cap = sizeof out_buf;
#define R(...) do { int w_ = snprintf(s + n, cap - n, __VA_ARGS__); if (w_ > 0) n = ((size_t)w_ < cap - n) ? n + (size_t)w_ : cap - 1; } while (0)
  R("platform=%s\nmhz=%lu\nbackend=%s\nhybrid=%d\nmax_packet=%u\n", E->platform, (unsigned long)E->mhz,
    backend_hw && E->ec_hw ? E->ec_hw->name : E->ec_sw->name, hybrid, max_packet);
  R("selftest_sw=%d\nselftest_hw=%d\nbuild=%s\n", E->selftest_sw, E->selftest_hw, E->build ? E->build : "native");
  if (E->hw_status) { uint32_t ws, ic; E->hw_status(&ws, &ic); R("flash_ws=%lu\nicache=%lu\n", (unsigned long)ws, (unsigned long)ic); }
  if (E->mem_stats) {
    uint32_t sp, hp, st; E->mem_stats(&sp, &hp, &st);
    R("stack_peak=%lu\nheap_arena=%lu\nstatic_ram=%lu\n", (unsigned long)sp, (unsigned long)hp, (unsigned long)st);
  }
  R("paired=%d\nlast_error=%d\n", paired, last_error);
  R("cyc_check_x=%lu\ncyc_share_y=%lu\ncyc_t_point=%lu\ncyc_z_point=%lu\ncyc_v_point=%lu\ncyc_transcript=%lu\ncyc_kem_encaps=%lu\ncyc_keys=%lu\ncyc_total=%lu\n",
    (unsigned long)timing.check_x, (unsigned long)timing.share_y, (unsigned long)timing.t_point, (unsigned long)timing.z_point,
    (unsigned long)timing.v_point, (unsigned long)timing.transcript, (unsigned long)timing.kem_encaps, (unsigned long)timing.keys,
    (unsigned long)timing.total);
  R("keypad_pbkdf2_iterations=%lu\ncyc_keypad_pbkdf2=%lu\ncyc_keypad_L=%lu\n", (unsigned long)E->pbkdf2_iterations,
    (unsigned long)E->pbkdf2_cycles, (unsigned long)E->l_cycles);
  R("rx_bytes=%lu\ntx_bytes=%lu\npackets_in=%lu\npackets_out=%lu\ncrc_errors=%lu\n", (unsigned long)rx_bytes,
    (unsigned long)tx_bytes, (unsigned long)packets_in, (unsigned long)packets_out, (unsigned long)crc_errors);
  if (paired == 1) { R("k_shared_check="); for (int i = 0; i < 4; i++) R("%02x", result.k_shared[i]); R("\n"); }  /* first 4 bytes only: test build */
#undef R
  queue_out(0x86, out_buf, n);
}

static void handle_message(void)
{
  switch (in_type) {
  case 0x01:   /* CFG */
    if (in_have >= 4) {
      backend_hw = in_buf[0] && E->ec_hw; hybrid = in_buf[1] != 0; max_packet = (uint16_t)(in_buf[2] | in_buf[3] << 8);
      if (max_packet < 32) max_packet = 32;
      if (max_packet > MAXPKT) max_packet = MAXPKT;
    }
    rx_bytes = tx_bytes = packets_in = packets_out = crc_errors = 0;     /* counters start at CFG */
    paired = -1; out_ready = 0; memset(&timing, 0, sizeof timing);
    pending = 0; last_error = 0; memset(&result, 0, sizeof result);        /* a new configuration starts clean */
    if (E->mem_paint) E->mem_paint();                                    /* stack and heap peaks count from here */
    break;
  case 0x07:   /* SETCLK */
    clk_status = (in_have >= 3 && E->set_clock) ? E->set_clock((uint32_t)(in_buf[0] | in_buf[1] << 8), in_buf[2] != 0) : -1;
    break;
  case 0x02: { /* MSG1 */
    const char *ctx = hybrid ? PAIR_REC_CONTEXT_HYBRID : PAIR_REC_CONTEXT_PLAIN;      /* the mode is part of the context */
    spake2p_record rec = { (const uint8_t *)ctx, strlen(ctx), (const uint8_t *)PAIR_REC_ID_PROVER,
                           strlen(PAIR_REC_ID_PROVER), (const uint8_t *)PAIR_REC_ID_VERIFIER, strlen(PAIR_REC_ID_VERIFIER), {0}, {0} };
    memcpy(rec.w0, PAIR_REC_W0, 32); memcpy(rec.L, PAIR_REC_L, 64);
    size_t need = SPAKE2P_PT + (hybrid ? MLKEM768_EK : 0);
    pending = 0; memset(&result, 0, sizeof result);                       /* a new MSG1 replaces any earlier exchange */
    if (in_have != need) { last_error = -100; paired = 0; break; }
    const pair_ec *ec = backend_hw && E->ec_hw ? E->ec_hw : E->ec_sw;
    last_error = spake2p_verifier_respond(ec, &rec, in_buf, hybrid ? in_buf + SPAKE2P_PT : NULL, NULL, &result, &timing);
    if (last_error) { paired = 0; break; }
    pending = 1;
    uint8_t *o = out_buf; size_t n = 0;
    memcpy(o + n, result.shareV, SPAKE2P_PT); n += SPAKE2P_PT;
    if (hybrid) { memcpy(o + n, result.kem_ct, MLKEM768_CT); n += MLKEM768_CT; }
    queue_out(0x82, out_buf, n);
    break; }
  case 0x03:   /* MSG3: confirmP */
    paired = pending && in_have == 32 && spake2p_check_confirmP(&result, in_buf);
    pending = 0;                                          /* one try per exchange: a repeated MSG3 is refused */
    if (paired != 1) memset(&result, 0, sizeof result);   /* a refused exchange leaves no keys behind */
    /* MSG4: the reader's tag goes out only after the controller's tag has verified; a refusal is one zero byte */
    if (paired == 1) queue_out(0x84, result.confirmV, 32); else { uint8_t st = 0; queue_out(0x84, &st, 1); }
    break;
  case 0x04: break;   /* BLOB: discarded */
  case 0x05: if (in_have >= 2) queue_out(0x85, NULL, (uint16_t)(in_buf[0] | in_buf[1] << 8)); break;   /* BLOB of any length, made as it is sent */
  case 0x06: report(); break;
  }
}

static void handle_packet(const uint8_t *p, size_t len)
{
  uint8_t seq = p[4] & 3, cmd = p[5]; const uint8_t *d = p + 6; size_t dn = len - 8;
  packets_in++; rx_bytes += (uint32_t)len;
  if (seq != 0 && seq == last_seq && last_reply_len) { E->write(last_reply, last_reply_len); tx_bytes += (uint32_t)last_reply_len; packets_out++; return; }
  last_seq = seq;
  if (cmd == 0x60) {                                       /* osdp_POLL */
    if (out_ready && out_sent < out_total) {
      size_t room = max_packet - 6 - 2 - 8, n = out_total - out_sent; if (n > room) n = room;
      static uint8_t r[MAXPKT]; memcpy(r, VC, 3);   /* static: not part of the measured stack */ r[3] = out_type; r[4] = (uint8_t)out_sent; r[5] = (uint8_t)(out_sent >> 8);
      r[6] = (uint8_t)out_total; r[7] = (uint8_t)(out_total >> 8);
      if (out_generated) for (size_t i = 0; i < n; i++) r[8 + i] = (uint8_t)(out_sent + i); else memcpy(r + 8, out_buf + out_sent, n);
      out_sent = (uint16_t)(out_sent + n); if (out_sent >= out_total) out_ready = 0;
      send_reply(seq, 0x90, r, 8 + n);
    } else send_reply(seq, 0x40, NULL, 0);
    return;
  }
  if (cmd == 0x80 && dn >= 8 && !memcmp(d, VC, 3)) {        /* osdp_MFG fragment */
    uint8_t type = d[3]; uint16_t off = (uint16_t)(d[4] | d[5] << 8), total = (uint16_t)(d[6] | d[7] << 8); size_t n = dn - 8;
    int blob = type == 0x04;                                  /* BLOB: any length, not stored */
    if ((!blob && total > sizeof in_buf) || off + n > total || (off != 0 && (type != in_type || off != in_have || total != in_total))) { uint8_t why = 1; send_reply(seq, 0x41, &why, 1); return; }
    if (off == 0) { in_type = type; in_total = total; in_have = 0; }
    if (!blob) memcpy(in_buf + off, d + 8, n);
    in_have = (uint16_t)(off + n);
    if (in_have == in_total) handle_message();               /* MSG1: computes before the ACK below */
    if (in_have == in_total && type == 0x07 && clk_status) { uint8_t why = 4; send_reply(seq, 0x41, &why, 1); return; }
    send_reply(seq, 0x40, NULL, 0);
    return;
  }
  { uint8_t why = 3; send_reply(seq, 0x41, &why, 1); }      /* unknown command */
}

void pd_run(pd_env *env)
{
  E = env;
  static uint8_t p[MAXPKT]; size_t have = 0, want = 0;
  for (;;) {
    int c = E->getc(have ? 50 : 1000);
    if (c < 0) { have = 0; continue; }                        /* inter-byte timeout: drop the partial packet */
    if (have == 0 && c != SOM) continue;
    p[have++] = (uint8_t)c;
    if (have == 4) { want = (size_t)(p[2] | p[3] << 8); if (want < 8 || want > MAXPKT) { have = 0; continue; } }
    if (have >= 4 && have == want) {
      have = 0;
      if ((p[1] & 0x7f) != PD_ADDR && p[1] != 0x7f) continue;
      uint16_t c16 = crc16(p, want - 2);
      if ((p[want - 2] | p[want - 1] << 8) != c16) { crc_errors++; continue; }
      handle_packet(p, want);
    }
  }
}

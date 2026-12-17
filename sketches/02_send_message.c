/* SKETCH ONLY: illustrative, not compiled or tested. See docs/PAIRING.md, section 9 (known limits). */
#define FRAG_HDR_LEN 7
#define MAX_PKT      256
#define OSDP_OVERHEAD 8   /* SOM, address, length (2), control, command, CRC (2) */
#define BUSY_POLL_MAX 400 /* osdp_BUSY polls allowed per fragment: sized for the slowest reader's P-256 time */

/* Controller side: send one logical message as fragments, one per poll.
   Fragment header: vendor code (3), type (1), index (2, little-endian), last-fragment flag (1). */
int send_message(uint8_t addr, uint8_t type, const uint8_t *msg, size_t n, size_t max_data)
{
    uint8_t buf[MAX_PKT], body[MAX_PKT - OSDP_OVERHEAD];
    /* max_data = the reader's ReceiveBufferSize from osdp_PDCAP (a whole packet) minus OSDP_OVERHEAD */
    if (max_data > sizeof body || max_data <= FRAG_HDR_LEN + 1) return -1;
    size_t chunk = max_data - FRAG_HDR_LEN;                                  /* payload bytes per fragment */
    uint16_t idx = 0;
    for (size_t off = 0; off < n; off += chunk, idx++) {
        size_t m = (n - off < chunk) ? (n - off) : chunk;
        body[0] = 0xAA; body[1] = 0xBB; body[2] = 0xCC;      /* test vendor code */
        body[3] = type;
        body[4] = (uint8_t)idx; body[5] = (uint8_t)(idx >> 8);
        body[6] = (off + m >= n);                            /* last fragment */
        memcpy(body + FRAG_HDR_LEN, msg + off, m);
        uint8_t ctrl = next_seq();                           /* new sequence number for a new packet only */
        size_t len = osdp_frame(buf, sizeof buf, addr, ctrl, CMD_MFG, body, FRAG_HDR_LEN + m);
        if (len == 0) return -1;
        int tries = 0, busy = 0;
        for (;;) {
            uart_write(buf, len);                            /* a retry resends the same bytes and sequence number */
            int r = wait_reply(idx);                         /* REPLY_OK, REPLY_BUSY, or REPLY_BAD (timeout, bad CRC) */
            if (r == REPLY_OK) break;
            if (r == REPLY_BUSY) { if (++busy > BUSY_POLL_MAX) return -3; continue; }   /* working: poll again; not a retry */
            if (++tries > 3) return -2;                      /* give up; counts as a failed pairing */
        }
    }
    return 0;
}

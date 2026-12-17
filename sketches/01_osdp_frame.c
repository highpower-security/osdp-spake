/* SKETCH ONLY: illustrative, not compiled or tested. See docs/PAIRING.md, section 9 (known limits). */
#define OSDP_SOM      0x53
#define CMD_MFG       0x80   /* controller -> reader */
#define REPLY_MFGREP  0x90   /* reader -> controller */
#define REPLY_BUSY    0x79   /* reader: still working, poll again */

/* CRC-16, polynomial 0x1021, initial value 0x1D0F (check against the OSDP spec) */
static uint16_t osdp_crc16(const uint8_t *p, size_t n)
{
    uint16_t c = 0x1D0F;
    while (n--) {
        c ^= (uint16_t)(*p++) << 8;
        for (int i = 0; i < 8; i++)
            c = (c & 0x8000) ? (uint16_t)((c << 1) ^ 0x1021) : (uint16_t)(c << 1);
    }
    return c;
}

/* Build one packet. Returns its length, or 0 if it does not fit in cap bytes.
   Clear-text only: no secure channel exists yet. */
size_t osdp_frame(uint8_t *out, size_t cap, uint8_t addr, uint8_t ctrl, uint8_t cmd,
                  const uint8_t *data, size_t n)
{
    size_t len = 5 + 1 + n + 2;          /* header + command + data + CRC */
    if (len > cap || len > 0xFFFF) return 0;
    out[0] = OSDP_SOM;
    out[1] = addr;
    out[2] = (uint8_t)len;               /* length, low byte first */
    out[3] = (uint8_t)(len >> 8);
    out[4] = ctrl | 0x04;                /* ctrl = sequence number (bits 0-1); bit 2 = CRC-16 */
    out[5] = cmd;
    if (n) memcpy(&out[6], data, n);
    uint16_t crc = osdp_crc16(out, 6 + n);
    out[6 + n] = (uint8_t)crc;
    out[7 + n] = (uint8_t)(crc >> 8);
    return len;
}

#include "maxcom_link.h"

#include <stdio.h>
#include <string.h>

/* ---------- init ---------- */

void maxcom_link_init(maxcom_link_t *lnk, transport_t *tp)
{
    memset(lnk, 0, sizeof(*lnk));
    lnk->tp            = tp;
    lnk->seq           = 0;
    lnk->meter_id      = 0;
    lnk->timeout_ms    = MAXCOM_DEFAULT_TIMEOUT_MS;
    lnk->interbyte_ms  = MAXCOM_INTERBYTE_GAP_MS;
    lnk->ack_delay_ms  = MAXCOM_ACK_DELAY_MS;
}

/* ---------- CRC-16/BUYPASS (poly 0x8005, init 0, no reflection, no xorout) ---------- */

uint16_t maxcom_crc16(const uint8_t *data, size_t len)
{
    uint16_t crc = 0x0000;
    for (size_t i = 0; i < len; i++) {
        crc ^= (uint16_t)((uint16_t)data[i] << 8);
        for (int b = 0; b < 8; b++) {
            if (crc & 0x8000)
                crc = (uint16_t)((crc << 1) ^ 0x8005);
            else
                crc = (uint16_t)(crc << 1);
        }
    }
    return crc;
}

/* ---------- frame build ---------- */

int maxcom_build_short_frame(uint8_t func, const uint8_t *data, size_t data_len,
                             uint8_t *out, size_t out_max)
{
    /* STX + FUNC + data + CRC(2) */
    size_t wlen = 2 + data_len + 2;
    if (wlen > out_max) return -1;

    /* CRC covers FUNC..end of data (everything after STX, before the CRC). */
    uint8_t logical[MAXCOM_MAX_FRAME];
    if (1 + data_len > sizeof(logical)) return -1;
    logical[0] = func;
    if (data_len) memcpy(logical + 1, data, data_len);
    uint16_t crc = maxcom_crc16(logical, 1 + data_len);

    size_t w = 0;
    out[w++] = MAXCOM_STX;
    out[w++] = func;
    if (data_len) { memcpy(out + w, data, data_len); w += data_len; }
    out[w++] = (uint8_t)((crc >> 8) & 0xFF);   /* big-endian */
    out[w++] = (uint8_t)(crc & 0xFF);

    return (int)w;
}

/* ---------- frame parse ---------- */

int maxcom_parse_short_frame(const uint8_t *raw, size_t raw_len,
                             uint8_t *out_func, uint8_t *out_data, size_t out_max)
{
    /* Need at least STX FUNC CRC_HI CRC_LO. */
    if (raw_len < 4 || raw[0] != MAXCOM_STX) return -1;

    size_t data_len = raw_len - 4;   /* excludes STX, FUNC and the 2 CRC bytes */
    uint16_t rx_crc = (uint16_t)(((uint16_t)raw[raw_len - 2] << 8) | raw[raw_len - 1]);
    uint16_t calc = maxcom_crc16(raw + 1, 1 + data_len);
    if (calc != rx_crc) {
        fprintf(stderr, "maxcom: short-frame CRC mismatch (got %04x, want %04x)\n",
                calc, rx_crc);
        return -1;
    }

    if (out_func) *out_func = raw[1];
    if (out_data && data_len) {
        size_t copy = (data_len < out_max) ? data_len : out_max;
        memcpy(out_data, raw + 2, copy);
    }
    return (int)data_len;
}

int maxcom_parse_block_frame(const uint8_t *raw, size_t raw_len,
                             uint32_t *out_meter_id, uint8_t *out_block,
                             uint8_t *out_trailer,
                             uint8_t *out_payload, size_t out_max)
{
    /* STX FUNC METERID(4) PAD(1) BLOCKIDX(1) payload... CRC_HI CRC_LO TRAILER */
    /* Header (STX,FUNC,4xID,PAD,BLOCKIDX) = 8 bytes; footer (CRC,CRC,TRAILER) = 3 bytes. */
    if (raw_len < 11 || raw[0] != MAXCOM_STX || raw[1] != MAXCOM_FUNC_BLOCK) return -1;

    size_t payload_len = raw_len - 11;
    uint16_t rx_crc = (uint16_t)(((uint16_t)raw[raw_len - 3] << 8) | raw[raw_len - 2]);
    /* CRC covers FUNC..end of payload, i.e. everything except STX, the CRC
     * bytes themselves and the trailing continuation marker. */
    uint16_t calc = maxcom_crc16(raw + 1, raw_len - 1 - 2 - 1);
    if (calc != rx_crc) {
        fprintf(stderr, "maxcom: block-frame CRC mismatch (got %04x, want %04x)\n",
                calc, rx_crc);
        return -1;
    }

    uint32_t meter_id = ((uint32_t)raw[2] << 24) | ((uint32_t)raw[3] << 16)
                      | ((uint32_t)raw[4] << 8)  | (uint32_t)raw[5];
    if (out_meter_id) *out_meter_id = meter_id;
    if (out_block)    *out_block    = raw[7];
    if (out_trailer)  *out_trailer  = raw[raw_len - 1];
    if (out_payload && payload_len) {
        size_t copy = (payload_len < out_max) ? payload_len : out_max;
        memcpy(out_payload, raw + 8, copy);
    }
    return (int)payload_len;
}

/* ---------- I/O ---------- */

int maxcom_read_raw_frame(maxcom_link_t *lnk, uint8_t *out, size_t out_max)
{
    uint8_t b;
    int n;
    size_t pos = 0;

    /* Sync on STX using the long "first byte" timeout; skip any stray bytes
     * left over from a previous, unrelated response. */
    for (;;) {
        n = transport_read(lnk->tp, &b, 1, lnk->timeout_ms);
        if (n <= 0) return -1;
        if (b == MAXCOM_STX) break;
    }
    if (pos >= out_max) return -1;
    out[pos++] = b;

    /* There is no length field in this protocol: keep collecting bytes until
     * the line goes quiet for lnk->interbyte_ms. */
    for (;;) {
        n = transport_read(lnk->tp, &b, 1, lnk->interbyte_ms);
        if (n <= 0) break;
        if (pos >= out_max) return -1;
        out[pos++] = b;
    }
    return (int)pos;
}

int maxcom_send_short(maxcom_link_t *lnk, uint8_t func, const uint8_t *data, size_t data_len)
{
    uint8_t wire[MAXCOM_MAX_FRAME];
    int wn = maxcom_build_short_frame(func, data, data_len, wire, sizeof(wire));
    if (wn < 0) return -1;
    return transport_write(lnk->tp, wire, (size_t)wn);
}

int maxcom_select_item(maxcom_link_t *lnk, uint8_t func,
                       const uint8_t tail[MAXCOM_TAIL_LEN])
{
    uint8_t data[1 + MAXCOM_TAIL_LEN];

    /* Drop anything still pending: a slow (or spontaneously retransmitting)
     * meter may still be delivering the tail of an earlier exchange, and that
     * must not be mistaken for the answer to this new command. */
    transport_flush_input(lnk->tp);

    lnk->seq++;
    data[0] = lnk->seq;
    memcpy(data + 1, tail, MAXCOM_TAIL_LEN);

    if (maxcom_send_short(lnk, func, data, sizeof(data)) < 0) return -1;

    /*
     * Some meters spontaneously re-send an earlier response (observed: Table 0,
     * seconds after it was already consumed) which can arrive right as we are
     * waiting for this command's echo. Discard anything that does not parse as
     * a matching short FUNC-0x06 echo and keep listening, up to MAXCOM_MAX_RESYNC
     * times, instead of failing on the first stray/malformed frame.
     */
    for (int attempt = 1; attempt <= MAXCOM_MAX_RESYNC; attempt++) {
        uint8_t raw[MAXCOM_MAX_FRAME];
        int rn = maxcom_read_raw_frame(lnk, raw, sizeof(raw));
        if (rn < 0) {
            fprintf(stderr, "maxcom: no response to select command %02x (seq %02x)\n",
                    func, lnk->seq);
            return -1;
        }

        uint8_t rfunc = 0, rdata[32];
        int dn = maxcom_parse_short_frame(raw, (size_t)rn, &rfunc, rdata, sizeof(rdata));
        if (dn < 6 || rfunc != MAXCOM_FUNC_ACK) {
            fprintf(stderr, "maxcom: discarding unexpected %d-byte frame while waiting for the "
                            "echo of select command %02x (seq %02x); retry %d/%d\n",
                    rn, func, lnk->seq, attempt, MAXCOM_MAX_RESYNC);
            continue;
        }

        /* Echo layout: METERID(4) PAD(1) SEQ(1) DATA(6). */
        uint32_t meter_id = ((uint32_t)rdata[0] << 24) | ((uint32_t)rdata[1] << 16)
                          | ((uint32_t)rdata[2] << 8)  | (uint32_t)rdata[3];
        if (lnk->meter_id == 0) lnk->meter_id = meter_id;
        else if (lnk->meter_id != meter_id)
            fprintf(stderr, "maxcom: meter ID changed mid-session (%08x -> %08x)\n",
                    lnk->meter_id, meter_id);

        if (dn >= 7 && rdata[5] != lnk->seq) {
            fprintf(stderr, "maxcom: echoed seq %02x does not match sent seq %02x while waiting "
                            "for select command %02x; retry %d/%d\n",
                    rdata[5], lnk->seq, func, attempt, MAXCOM_MAX_RESYNC);
            continue;
        }

        return 0;
    }

    fprintf(stderr, "maxcom: gave up waiting for the echo of select command %02x (seq %02x) "
                    "after %d stale/mismatched frame(s)\n",
            func, lnk->seq, MAXCOM_MAX_RESYNC);
    return -1;
}

int maxcom_read_item(maxcom_link_t *lnk, uint8_t *out, size_t out_max)
{
    uint8_t kickoff = MAXCOM_ACK_KICKOFF;
    if (lnk->ack_delay_ms > 0) transport_delay_ms(lnk->ack_delay_ms);
    if (maxcom_send_short(lnk, MAXCOM_FUNC_ACK, &kickoff, 1) < 0) return -1;

    size_t total = 0;
    for (;;) {
        uint8_t raw[MAXCOM_MAX_FRAME];
        int rn = maxcom_read_raw_frame(lnk, raw, sizeof(raw));
        if (rn < 0) {
            fprintf(stderr, "maxcom: item read timed out after %lu byte(s)\n",
                    (unsigned long)total);
            return (total > 0) ? (int)total : -1;
        }

        uint32_t meter_id = 0;
        uint8_t  block = 0, trailer = 0;
        uint8_t  payload[MAXCOM_MAX_FRAME];
        int pn = maxcom_parse_block_frame(raw, (size_t)rn, &meter_id, &block,
                                          &trailer, payload, sizeof(payload));
        if (pn < 0) {
            fprintf(stderr, "maxcom: malformed block frame while reading item\n");
            return (total > 0) ? (int)total : -1;
        }
        if (lnk->meter_id != 0 && meter_id != lnk->meter_id)
            fprintf(stderr, "maxcom: block meter ID %08x does not match session ID %08x\n",
                    meter_id, lnk->meter_id);

        size_t copy = (size_t)pn;
        if (total + copy > out_max) copy = out_max - total;
        if (copy) { memcpy(out + total, payload, copy); total += copy; }

        int is_final = (trailer == MAXCOM_TRAILER_FINAL);
        if (!is_final && trailer != MAXCOM_TRAILER_MORE)
            fprintf(stderr, "maxcom: unexpected trailer byte %02x (block %02x)\n",
                    trailer, block);

        if (!is_final && total >= out_max) {
            fprintf(stderr, "maxcom: item payload exceeds buffer (%lu bytes)\n",
                    (unsigned long)out_max);
            return -1;
        }

        /*
         * Ack every block, including the final one: a meter that does not see
         * its last block acknowledged has been observed to spontaneously
         * re-send it seconds later, colliding with whatever command comes
         * next. The extra ack after a final block is a no-op for meters that
         * do not expect one (matches the reference capture, which never sent
         * one and never needed to because the next command always followed
         * within well under a second).
         */
        if (lnk->ack_delay_ms > 0) transport_delay_ms(lnk->ack_delay_ms);
        if (maxcom_send_short(lnk, MAXCOM_FUNC_ACK, &block, 1) < 0) return -1;

        if (is_final) break;
    }
    return (int)total;
}

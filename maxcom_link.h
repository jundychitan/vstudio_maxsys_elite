#ifndef MAXCOM_LINK_H
#define MAXCOM_LINK_H

#include "transport.h"
#include <stdint.h>
#include <stddef.h>

/*
 * MAXCOM link layer (Landis+Gyr/PSI MaxSys Elite).
 *
 * This protocol is undocumented. Everything below was reverse-engineered from
 * one captured session between the MAXCOM software and unit F3475393
 *   E:\Dropbox\myNotes\Energy Meters\Landis+Gyr\ANSI\Maxys Elite\maxcom-maxsys-comm-log
 * cross-checked against the report MAXCOM produced from that same session
 *   E:\Dropbox\myNotes\Energy Meters\Landis+Gyr\ANSI\Maxys Elite\ngcp.pdf
 *
 * Frame layout (on the wire), no DLE-style byte stuffing was observed:
 *
 *   Short frame (either direction):
 *     STX(0x02) FUNC(1) DATA(N) CRC_HI CRC_LO
 *
 *   Block-data frame (meter -> master only, FUNC = 0x0C):
 *     STX(0x02) 0x0C METERID(4, big-endian) PAD(1) BLOCKIDX(1) PAYLOAD(N)
 *     CRC_HI CRC_LO TRAILER(1)
 *   TRAILER is 0x17 when more blocks follow this one, 0x04 on the final block
 *   of the transfer (cf. Jemstar's ETB/ETX, though here it is NOT covered by
 *   the CRC and is not escaped).
 *
 * CRC is CRC-16/BUYPASS: poly 0x8005, init 0x0000, no input/output reflection,
 * no final XOR, transmitted big-endian (high byte first). It is computed over
 * every byte from FUNC through the end of the data/payload field - i.e.
 * excluding STX, excluding the CRC bytes themselves, and (for block frames)
 * excluding the trailer byte. Verified byte-for-byte against 20+ frames of the
 * capture, including short 15/16-byte frames and 267-byte block frames.
 *
 * There is no explicit frame-length field anywhere in the capture, so frames
 * are read by syncing on STX and then collecting bytes until the line goes
 * quiet for a short inter-byte gap (maxcom_read_raw_frame), the same
 * technique real MAXCOM-compatible drivers must use for this protocol.
 *
 * Multi-block reads: the master requests a "select item" command (FUNC 0x58
 * for the very first one of a session, FUNC 0x59 for every one after), which
 * carries a live incrementing SEQ byte plus 6 opaque bytes and a 4-character
 * ASCII password, all replayed verbatim from the capture (see
 * maxcom_client.h). The meter replies with a 16-byte short echo (FUNC 0x06)
 * that repeats SEQ and reveals the meter's ID. The master then sends a 5-byte
 * "kickoff" ack (FUNC 0x06, data = 0xFF) which starts the block-data (0x0C)
 * stream; every non-final block is ACKed with a 5-byte FUNC 0x06 frame whose
 * data byte simply echoes the block index just received, until a block
 * arrives with the 0x04 (final) trailer.
 */

#define MAXCOM_STX             0x02
#define MAXCOM_FUNC_SELECT1    0x58   /* first "select item" of a session (logon step 1) */
#define MAXCOM_FUNC_SELECT2    0x59   /* every later "select item" (logon step 2 onward)  */
#define MAXCOM_FUNC_ACK        0x06   /* master's block ack; also the meter's short echo  */
#define MAXCOM_FUNC_BLOCK      0x0C   /* meter's block-data response                      */
#define MAXCOM_TRAILER_MORE    0x17   /* more blocks follow (cf. ETB)                     */
#define MAXCOM_TRAILER_FINAL   0x04   /* last block of the transfer (cf. ETX)             */
#define MAXCOM_ACK_KICKOFF     0xFF   /* sentinel block index for the very first ack      */

#define MAXCOM_DEFAULT_TIMEOUT_MS   5000   /* waiting for the first byte (STX) of a reply  */
#define MAXCOM_INTERBYTE_GAP_MS      150   /* end-of-frame: no further byte within this gap*/
#define MAXCOM_ACK_DELAY_MS          100   /* optional turnaround pause before each ack    */

#define MAXCOM_MAX_FRAME        512    /* largest single wire frame we build/parse        */
#define MAXCOM_TAIL_LEN           10   /* 6 opaque bytes + 4-character ASCII password      */

/*
 * Some meters have been observed to spontaneously re-send their previous
 * response (e.g. Table 0) seconds after it was already consumed, which then
 * collides with the next command's expected reply. MAXCOM_MAX_RESYNC bounds
 * how many unexpected/malformed frames maxcom_select_item() will discard
 * (each with its own maxcom_read_raw_frame() timeout) before giving up,
 * mirroring how jemstar2 tolerates stale frames from an earlier command.
 */
#define MAXCOM_MAX_RESYNC          5

typedef struct {
    transport_t *tp;
    uint8_t  seq;            /* live SEQ counter; incremented before each select command */
    uint32_t meter_id;       /* learned from the first response, 0 until known           */
    int      timeout_ms;     /* MAXCOM_DEFAULT_TIMEOUT_MS unless overridden              */
    int      interbyte_ms;   /* MAXCOM_INTERBYTE_GAP_MS unless overridden                */
    int      ack_delay_ms;   /* MAXCOM_ACK_DELAY_MS unless overridden                    */
} maxcom_link_t;

void maxcom_link_init(maxcom_link_t *lnk, transport_t *tp);

/* CRC-16/BUYPASS (poly 0x8005, init 0x0000, no reflection, no xorout). */
uint16_t maxcom_crc16(const uint8_t *data, size_t len);

/*
 * Build a short frame: STX FUNC DATA... CRC(2, big-endian).
 * Returns the wire length, or -1 if out_max is too small.
 */
int maxcom_build_short_frame(uint8_t func, const uint8_t *data, size_t data_len,
                             uint8_t *out, size_t out_max);

/*
 * Parse a short frame (no trailer byte): validates STX and the CRC.
 * On success, *out_func receives FUNC and out_data receives the data field
 * (clamped to out_max). Returns the data length, or -1 on a malformed frame
 * or CRC mismatch.
 */
int maxcom_parse_short_frame(const uint8_t *raw, size_t raw_len,
                             uint8_t *out_func, uint8_t *out_data, size_t out_max);

/*
 * Parse a block-data frame (FUNC 0x0C, ends CRC(2, big-endian) then a 1-byte
 * trailer). Validates STX, FUNC and the CRC. On success, *out_meter_id,
 * *out_block and *out_trailer are filled (any may be NULL) and out_payload
 * receives the payload (clamped to out_max). Returns the payload length, or
 * -1 on a malformed frame or CRC mismatch.
 */
int maxcom_parse_block_frame(const uint8_t *raw, size_t raw_len,
                             uint32_t *out_meter_id, uint8_t *out_block,
                             uint8_t *out_trailer,
                             uint8_t *out_payload, size_t out_max);

/*
 * Read one raw frame from the wire: waits up to lnk->timeout_ms for the first
 * byte (which must be STX), then keeps collecting bytes until none arrive
 * within lnk->interbyte_ms (there is no explicit length field in this
 * protocol, so the end of a frame is detected by the line going quiet).
 * Returns the number of raw bytes collected (>= 1), or -1 on timeout/error.
 */
int maxcom_read_raw_frame(maxcom_link_t *lnk, uint8_t *out, size_t out_max);

/* Send a short frame built from func/data (recomputes the CRC). Returns 0/-1. */
int maxcom_send_short(maxcom_link_t *lnk, uint8_t func, const uint8_t *data, size_t data_len);

/*
 * Send the next "select item" command (FUNC 0x58 or 0x59): increments
 * lnk->seq, sends FUNC SEQ <tail> CRC, then reads and validates the meter's
 * 16-byte short echo response (learning lnk->meter_id on the first call).
 * 'tail' is everything between SEQ and the CRC (6 opaque bytes + the 4-char
 * ASCII password), replayed verbatim from the capture - see maxcom_client.h.
 *
 * Any frame that does not parse as a matching FUNC-0x06 echo (e.g. a stray
 * retransmit of an earlier block) is discarded and another read is attempted,
 * up to MAXCOM_MAX_RESYNC times, before giving up.
 *
 * Returns 0 on success, -1 on error.
 */
int maxcom_select_item(maxcom_link_t *lnk, uint8_t func,
                       const uint8_t tail[MAXCOM_TAIL_LEN]);

/*
 * Read one item's full (possibly multi-block) payload after a successful
 * maxcom_select_item: sends the 0xFF kickoff ack, then loops reading 0x0C
 * blocks and ACKing every block (including the final one, so the meter never
 * has reason to think its last block went unacknowledged) with its own block
 * index, stopping after the final (0x04) block has been ACKed. Concatenates
 * the block payloads into out. Returns the total payload length, or -1 on
 * error.
 */
int maxcom_read_item(maxcom_link_t *lnk, uint8_t *out, size_t out_max);

#endif /* MAXCOM_LINK_H */

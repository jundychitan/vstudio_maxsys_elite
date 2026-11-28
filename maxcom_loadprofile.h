#ifndef MAXCOM_LOADPROFILE_H
#define MAXCOM_LOADPROFILE_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

/*
 * Parser for the MaxSys Elite load-profile image (Interval Storage, ngcp.pdf
 * Table 12) - the concatenation of every 0x0C block payload returned after
 * selecting tail "0c 00 00 00 <blocks> 00", where <blocks> is computed by
 * maxcom_lp_block_count() for the requested number of days (see
 * maxcom_read_load_profile_raw). The reference capture used tail byte
 * "2f" (47 blocks, ~2 days); other block counts are an untested
 * extrapolation - see MAXCOM_LP_DEFAULT_DAYS below.
 *
 * Calibrated against the sniffed serial log
 *   E:\Dropbox\myNotes\Energy Meters\Landis+Gyr\ANSI\Maxys Elite\lp-log.txt
 * and the matching MAXCOM export
 *   E:\Dropbox\myNotes\Energy Meters\Landis+Gyr\ANSI\Maxys Elite\load-profile.pdf
 * That capture requested tail byte "2f" (47 blocks, ~2 days); all 599
 * decoded interval records were checked against the PDF, including the
 * newest record, the first/last record of an arbitrary one-day sub-range,
 * and one arbitrary midday record, all matching the PDF's 8 channel values
 * exactly (verified with an offline Python re-derivation of this layout,
 * not just eyeballed).
 *
 * Image layout (all multi-byte fields big-endian, unlike the sibling
 * jemstar/jemstar2 images which are little-endian):
 *
 *   Header, 38 bytes:
 *     +0   32 bytes  unidentified, always zero in the reference capture
 *     +32  datetime  timestamp of the FIRST (i.e. most recent) interval
 *                    record that follows (BCD MM DD YY HH MI SS - see
 *                    maxcom_decode_datetime in maxcom_client.h)
 *
 *   Interval records follow the header back-to-back, NEWEST FIRST, with a
 *   fixed 20-byte stride. There is no per-record timestamp: each record is
 *   MAXCOM_LP_INTERVAL_SEC seconds before the one in front of it. Records
 *   are NOT aligned to 0x0C block boundaries - a record can straddle two
 *   blocks (confirmed in the reference capture), so every block payload
 *   must be concatenated (as maxcom_read_item already does) before this
 *   parser is used.
 *     +0   2 bytes  unidentified, always zero in the reference capture
 *     +2   2 bytes  unidentified, always zero in the reference capture
 *     +4   uint16   Chan 8
 *     +6   uint16   Chan 7
 *     +8   uint16   Chan 6
 *     +10  uint16   Chan 5
 *     +12  uint16   Chan 4
 *     +14  uint16   Chan 3
 *     +16  uint16   Chan 2
 *     +18  uint16   Chan 1
 *   i.e. the 8 channels are stored in DESCENDING order, right after the two
 *   unidentified reserved fields. Values are raw meter counts (no CT/PT
 *   multiplier applied), matching ngcp.pdf's Interval Storage report
 *   exactly - channels 3, 4 and 6 are unused and always read 0 on this unit.
 *
 * The interval period (5 minutes) and channel count (8) are NOT carried
 * anywhere in this image (the 32 reserved header bytes are always zero in
 * the one capture seen so far), so both are hardcoded from the reference
 * capture/report rather than read from the payload.
 */

#define MAXCOM_LP_CHANNELS      8
#define MAXCOM_LP_INTERVAL_SEC  300      /* 5 minutes, from the reference capture */
#define MAXCOM_LP_HDR_LEN       38
#define MAXCOM_LP_REC_LEN       20

/*
 * Observed block payload size for this table (every 0x0C block in the
 * reference capture carried exactly 256 bytes of payload, even the one that
 * split an interval record across the block boundary). Used only to work
 * out how many blocks to ask for - see maxcom_lp_block_count().
 */
#define MAXCOM_LP_BLOCK_BYTES   256

/*
 * How many days of history maxsys_elite.c requests by default. The
 * reference capture only ever asked for a ~2-day/47-block read (tail byte
 * "2f"): asking for 7 days (158 blocks, still well under the tail byte's
 * 0-255 range - see maxcom_lp_block_count) is an UNTESTED extrapolation of
 * that single data point. Verify live and adjust MAXCOM_LP_BLOCK_BYTES /
 * this constant if the meter truncates or rejects a request this size.
 */
#define MAXCOM_LP_DEFAULT_DAYS  2

/* Upper bound on the raw payload / decoded row count, sized for the largest
 * request the single-byte block-count tail field can express (255 blocks). */
#define MAXCOM_LP_MAX_PAYLOAD   (255 * MAXCOM_LP_BLOCK_BYTES)
#define MAXCOM_LP_MAX_ROWS      3300

typedef struct {
    time_t time;                            /* interval end time (meter wall clock) */
    double values[MAXCOM_LP_CHANNELS];      /* Chan 1..Chan 8, in that order */
} maxcom_lp_row_t;

typedef struct {
    time_t newest_time;     /* header timestamp: newest interval in the image */
    int    nrecords;        /* total records decoded, before any range filtering */
} maxcom_lp_header_t;

typedef struct {
    time_t start;
    time_t end;
} maxcom_lp_range_t;

/*
 * Number of 0x0C blocks (tail byte 4 of the select command) needed to cover
 * 'days' days of 5-minute records, i.e. ceil((HDR_LEN + days*288*REC_LEN) /
 * BLOCK_BYTES), clamped to 1..255 (the tail field is a single byte).
 */
uint8_t maxcom_lp_block_count(int days);

/*
 * Parse the concatenated block payload. Fills *hdr and up to max_rows rows
 * (newest first, same order as the image). Returns the number of rows
 * parsed, or -1 on error (payload too short / bad header timestamp).
 */
int maxcom_lp_parse(const uint8_t *payload, size_t len,
                    maxcom_lp_header_t *hdr,
                    maxcom_lp_row_t *rows, int max_rows);

/*
 * Parse "YYYY-MM-DD_HH:MM,YYYY-MM-DD_HH:MM" into a range (meter wall-clock,
 * end minute inclusive) - the same format and convention as jemstar2's -1/-2
 * range flags. Returns 0 / -1.
 */
int maxcom_lp_parse_range(const char *str, maxcom_lp_range_t *range);

/*
 * Keep only rows with start <= time <= end, compacting rows[] in place and
 * preserving their existing (newest-first) order. A zero range (start==end
 * ==0) keeps every row. Returns the retained count.
 */
int maxcom_lp_filter_range(maxcom_lp_row_t *rows, int nrows, const maxcom_lp_range_t *range);

#endif /* MAXCOM_LOADPROFILE_H */

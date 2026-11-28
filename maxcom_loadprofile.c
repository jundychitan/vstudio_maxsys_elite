#include "maxcom_loadprofile.h"
#include "maxcom_client.h"   /* maxcom_decode_datetime / maxcom_utc_epoch */

#include <stdio.h>
#include <string.h>

static uint16_t rd16be(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

int maxcom_lp_parse(const uint8_t *payload, size_t len,
                    maxcom_lp_header_t *hdr,
                    maxcom_lp_row_t *rows, int max_rows)
{
    if (!payload || len < MAXCOM_LP_HDR_LEN || !hdr || !rows || max_rows <= 0)
        return -1;
    memset(hdr, 0, sizeof(*hdr));

    if (maxcom_decode_datetime(payload + 32, &hdr->newest_time) != 0) {
        fprintf(stderr, "maxcom_lp: cannot decode the header timestamp\n");
        return -1;
    }

    int    nrows = 0;
    time_t t     = hdr->newest_time;
    for (size_t off = MAXCOM_LP_HDR_LEN;
         off + MAXCOM_LP_REC_LEN <= len && nrows < max_rows;
         off += MAXCOM_LP_REC_LEN) {

        const uint8_t *r   = payload + off;
        maxcom_lp_row_t *row = &rows[nrows];

        row->time = t;
        /* Channels are stored 8..1, right after 2 reserved 2-byte fields:
         * Chan k lives at byte offset (18 - 2*(k-1)) for k = 1..8. */
        for (int ch = 0; ch < MAXCOM_LP_CHANNELS; ch++)
            row->values[ch] = (double)rd16be(r + (18 - 2 * ch));

        nrows++;
        t -= MAXCOM_LP_INTERVAL_SEC;
    }

    hdr->nrecords = nrows;
    return nrows;
}

uint8_t maxcom_lp_block_count(int days)
{
    if (days < 1) days = 1;

    long records_per_day = 86400L / MAXCOM_LP_INTERVAL_SEC;
    long nrecords        = (long)days * records_per_day;
    long total_bytes     = MAXCOM_LP_HDR_LEN + nrecords * MAXCOM_LP_REC_LEN;
    long nblocks         = (total_bytes + MAXCOM_LP_BLOCK_BYTES - 1) / MAXCOM_LP_BLOCK_BYTES;

    if (nblocks < 1)   nblocks = 1;
    if (nblocks > 255) nblocks = 255;
    return (uint8_t)nblocks;
}

int maxcom_lp_parse_range(const char *str, maxcom_lp_range_t *range)
{
    int y1, mo1, d1, h1, mi1, y2, mo2, d2, h2, mi2;
    if (!str || !range) return -1;
    if (sscanf(str, "%d-%d-%d_%d:%d,%d-%d-%d_%d:%d",
               &y1, &mo1, &d1, &h1, &mi1, &y2, &mo2, &d2, &h2, &mi2) != 10) {
        fprintf(stderr, "maxcom_lp: invalid range. Use YYYY-MM-DD_HH:MM,YYYY-MM-DD_HH:MM\n");
        return -1;
    }
    range->start = maxcom_utc_epoch(y1, mo1, d1, h1, mi1, 0);
    range->end   = maxcom_utc_epoch(y2, mo2, d2, h2, mi2, 59);   /* include the end minute */
    return 0;
}

int maxcom_lp_filter_range(maxcom_lp_row_t *rows, int nrows, const maxcom_lp_range_t *range)
{
    if (!range || (range->start == 0 && range->end == 0)) return nrows;
    int k = 0;
    for (int i = 0; i < nrows; i++) {
        if (rows[i].time >= range->start && rows[i].time <= range->end) {
            if (k != i) rows[k] = rows[i];
            k++;
        }
    }
    return k;
}

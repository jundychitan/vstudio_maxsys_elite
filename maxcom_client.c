#include "maxcom_client.h"
#include "maxcom_loadprofile.h"   /* maxcom_lp_block_count */

#include <stdio.h>
#include <string.h>

/* ---------- init ---------- */

void maxcom_client_init(maxcom_client_t *c, transport_t *tp)
{
    memset(c, 0, sizeof(*c));
    maxcom_link_init(&c->link, tp);
    snprintf(c->password, sizeof(c->password), "0000");
}

/* ---------- date/time ---------- */

/*
 * Days-from-civil (Howard Hinnant's well-known proleptic-Gregorian algorithm),
 * used instead of timegm()/mktime() so the conversion has no dependency on
 * the host's time zone database.
 */
time_t maxcom_utc_epoch(int year, int mon, int mday, int hour, int min, int sec)
{
    int  y   = year - (mon <= 2 ? 1 : 0);
    long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);                          /* [0, 399] */
    unsigned mp  = (unsigned)(mon + (mon > 2 ? -3 : 9));                /* [0, 11]  */
    unsigned doy = (153 * mp + 2) / 5 + (unsigned)mday - 1;             /* [0, 365] */
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;               /* [0, 146096] */
    long     days = era * 146097 + (long)doe - 719468;                 /* since 1970-01-01 */

    return (time_t)days * 86400 + hour * 3600 + min * 60 + sec;
}

/* Each date/time byte is BCD: two decimal digits packed into one nibble each. */
static int bcd_valid(uint8_t b) { return (b & 0x0F) <= 9 && ((b >> 4) & 0x0F) <= 9; }
static int bcd_to_int(uint8_t b) { return ((b >> 4) & 0x0F) * 10 + (b & 0x0F); }

/*
 * MAXCOM date/time field: 6 BCD bytes MM DD YY HH MI SS (e.g. day 13 is
 * transmitted as the byte 0x13, NOT as the integer 13/0x0D). Verified twice
 * against the capture: the dedicated clock read decodes to 2026-08-16
 * 14:17:22 (ngcp.pdf Table 1) and the unit-info "begin record time" field
 * decodes to 2026-08-13 11:15:00 (ngcp.pdf Table 2) - both fail to match
 * ngcp.pdf if the bytes are read as plain binary integers instead of BCD.
 */
int maxcom_decode_datetime(const uint8_t p[6], time_t *out)
{
    for (int i = 0; i < 6; i++)
        if (!bcd_valid(p[i])) return -1;

    int mon = bcd_to_int(p[0]);
    int day = bcd_to_int(p[1]);
    int yy  = bcd_to_int(p[2]);
    int hh  = bcd_to_int(p[3]);
    int mi  = bcd_to_int(p[4]);
    int ss  = bcd_to_int(p[5]);

    if (mon < 1 || mon > 12 || day < 1 || day > 31 ||
        hh > 23 || mi > 59 || ss > 60)
        return -1;

    int year = (yy < 70) ? 2000 + yy : 1900 + yy;
    if (out) *out = maxcom_utc_epoch(year, mon, day, hh, mi, ss);
    return 0;
}

/*
 * BCD-decode the meter's on-wire ID into its plain decimal serial number
 * (see the doc comment in maxcom_client.h); falls back to plain hex if the
 * low 7 nibbles aren't all valid BCD digits.
 */
void maxcom_format_meter_serial(uint32_t meter_id, char *out, size_t out_max)
{
    char digits[8];
    int  n = 0;

    for (int shift = 24; shift >= 0; shift -= 4) {
        uint8_t nib = (uint8_t)((meter_id >> shift) & 0xF);
        if (nib > 9) { n = -1; break; }
        digits[n++] = (char)('0' + nib);
    }

    if (n == 7) {
        digits[n] = '\0';
        snprintf(out, out_max, "%s", digits);
    } else {
        snprintf(out, out_max, "%08X", meter_id);
    }
}

/* ---------- helpers ---------- */

/* Build the 10-byte request tail: 6 opaque bytes (replayed verbatim from the
 * capture) followed by the 4-character ASCII password. */
static void build_tail(uint8_t out[MAXCOM_TAIL_LEN], const uint8_t opaque[6],
                       const char *password)
{
    memcpy(out, opaque, 6);
    out[6] = out[7] = out[8] = out[9] = '0';
    for (int i = 0; i < 4 && password[i]; i++)
        out[6 + i] = (uint8_t)password[i];
}

/* Copy up to 'max' printable-ASCII bytes, trimming trailing spaces. */
static void copy_trimmed(char *dst, size_t dsz, const uint8_t *src, int max)
{
    size_t n = 0;
    if (!dst || dsz == 0) return;
    dst[0] = '\0';
    if (!src) return;

    for (int i = 0; i < max; i++) {
        uint8_t ch = src[i];
        if (ch < 0x20 || ch > 0x7e) break;
        if (n + 1 < dsz) dst[n++] = (char)ch;
    }
    while (n > 0 && dst[n - 1] == ' ') n--;
    dst[n] = '\0';
}

/* ---------- Table 0: constants (read as part of logon) ---------- */

/*
 * Payload observed in the capture (single block): 8 ASCII bytes "PSI 7760"
 * (3-char manufacturer, space, 4-char version), then 2 ASCII digits "19" for
 * the major revision number. The fractional part (".08" in ngcp.pdf's
 * "Revision Number 19.08") is present in the report but its on-wire encoding
 * was not identified from the capture, so it is left out here.
 */
static int decode_constants(maxcom_client_t *c, const uint8_t *p, int n)
{
    if (n < 10) return -1;

    snprintf(c->manufacturer, sizeof(c->manufacturer), "%.3s", p);
    snprintf(c->version, sizeof(c->version), "%.4s", p + 4);

    if (p[8] >= '0' && p[8] <= '9' && p[9] >= '0' && p[9] <= '9')
        snprintf(c->revision, sizeof(c->revision), "%c%c (partial)", p[8], p[9]);
    else
        c->revision[0] = '\0';

    return 0;
}

int maxcom_logon(maxcom_client_t *c, const char *password)
{
    if (password && password[0])
        snprintf(c->password, sizeof(c->password), "%.4s", password);
    else
        snprintf(c->password, sizeof(c->password), "0000");

    static const uint8_t opaque_step1[6] = { 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t opaque_step2[6] = { 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    uint8_t tail1[MAXCOM_TAIL_LEN], tail2[MAXCOM_TAIL_LEN];
    build_tail(tail1, opaque_step1, c->password);
    build_tail(tail2, opaque_step2, c->password);

    if (maxcom_select_item(&c->link, MAXCOM_FUNC_SELECT1, tail1) < 0) {
        fprintf(stderr, "maxcom: logon step 1 (0x58) failed\n");
        return -1;
    }
    if (maxcom_select_item(&c->link, MAXCOM_FUNC_SELECT2, tail2) < 0) {
        fprintf(stderr, "maxcom: logon step 2 (0x59) failed\n");
        return -1;
    }

    uint8_t payload[512];
    int n = maxcom_read_item(&c->link, payload, sizeof(payload));
    if (n < 10) {
        fprintf(stderr, "maxcom: constants (Table 0) read too short (%d bytes)\n", n);
        return -1;
    }

    return decode_constants(c, payload, n);
}

/* ---------- dedicated clock read ---------- */

int maxcom_read_clock(maxcom_client_t *c)
{
    static const uint8_t opaque[6] = { 0x01, 0x00, 0x00, 0x00, 0x00, 0x00 };
    uint8_t tail[MAXCOM_TAIL_LEN];
    build_tail(tail, opaque, c->password);

    if (maxcom_select_item(&c->link, MAXCOM_FUNC_SELECT2, tail) < 0) {
        fprintf(stderr, "maxcom: clock select failed\n");
        return -1;
    }

    uint8_t payload[64];
    int n = maxcom_read_item(&c->link, payload, sizeof(payload));
    if (n < 8) {
        fprintf(stderr, "maxcom: clock read too short (%d bytes)\n", n);
        return -1;
    }

    if (maxcom_decode_datetime(payload, &c->clock) != 0) {
        fprintf(stderr, "maxcom: cannot decode the clock payload\n");
        return -1;
    }
    c->clock_weekday = (n > 8) ? payload[8] : 0;
    c->clock_dst     = (n > 9) ? payload[9] : 0;
    return 0;
}

/* ---------- unit / customer info ---------- */

/*
 * Payload observed in the capture (single block), offsets confirmed against
 * ngcp.pdf's Table 2:
 *   @0   uint32 BE  unit ID (redundant with the frame header's meter ID)
 *   @10  ASCII      customer ID ("MAXsys Elite", space-padded to 20 bytes)
 *   @30  datetime   begin record time (2026-08-13 11:15:00 in the capture)
 *   @40  uint8      power fail seconds (5 in the capture)
 *   @46  uint8      battery operate minutes (24 in the capture)
 */
int maxcom_read_unit_info(maxcom_client_t *c)
{
    static const uint8_t opaque[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x00 };
    uint8_t tail[MAXCOM_TAIL_LEN];
    build_tail(tail, opaque, c->password);

    if (maxcom_select_item(&c->link, MAXCOM_FUNC_SELECT2, tail) < 0) {
        fprintf(stderr, "maxcom: unit-info select failed\n");
        return -1;
    }

    uint8_t payload[256];
    int n = maxcom_read_item(&c->link, payload, sizeof(payload));
    if (n < 47) {
        fprintf(stderr, "maxcom: unit-info read too short (%d bytes)\n", n);
        return -1;
    }

    copy_trimmed(c->customer_id, sizeof(c->customer_id), payload + 10, 20);

    if (maxcom_decode_datetime(payload + 30, &c->begin_record_time) != 0)
        c->begin_record_time = 0;

    c->power_fail_seconds      = payload[40];
    c->battery_operate_minutes = payload[46];
    return 0;
}

/* ---------- status header + rates array ---------- */

/*
 * Payload observed in the capture (multiple blocks, concatenated), offsets
 * confirmed against ngcp.pdf's Table 3:
 *   @10  datetime   Last Dump Date     (2026-08-16 14:15:00 in the capture)
 *   @16  datetime   Last Interval End  (same value in the capture)
 *   @28  float64[]  little-endian doubles, one per rate, until a run of
 *                   0x45 ('E') filler bytes is reached. rates[0]/[1]/[2]
 *                   decode to exactly 0.0000 / 0.0379 / 0.0379, matching
 *                   ngcp.pdf's "Latest Rate 1/2/3" bit-for-bit.
 * The exact index-to-name mapping for the rest of the 64 "Latest Rate" / 64
 * "Projected Rate" PDF entries has not been fully pinned down (Rate 21 = 1.0
 * and Rates 32/33 = 100.0 were also verified as exact bit-pattern matches
 * further into the array), so the values are exposed positionally as
 * c->rates[0..nrates-1] rather than with per-index names.
 */
int maxcom_read_rates(maxcom_client_t *c)
{
    static const uint8_t opaque[6] = { 0x03, 0x00, 0x00, 0x00, 0x00, 0x00 };
    uint8_t tail[MAXCOM_TAIL_LEN];
    build_tail(tail, opaque, c->password);

    if (maxcom_select_item(&c->link, MAXCOM_FUNC_SELECT2, tail) < 0) {
        fprintf(stderr, "maxcom: rates select failed\n");
        return -1;
    }

    uint8_t payload[8192];
    int n = maxcom_read_item(&c->link, payload, sizeof(payload));
    if (n < 22) {
        fprintf(stderr, "maxcom: rates read too short (%d bytes)\n", n);
        return -1;
    }

    if (maxcom_decode_datetime(payload + 10, &c->last_dump_date) != 0)
        c->last_dump_date = 0;
    if (maxcom_decode_datetime(payload + 16, &c->last_interval_end) != 0)
        c->last_interval_end = 0;

    const int rates_offset = 28;
    int count = 0;
    for (int off = rates_offset; off + 8 <= n && count < MAXCOM_MAX_RATES; off += 8) {
        int all_pad = 1;
        for (int k = 0; k < 8; k++)
            if (payload[off + k] != 0x45) { all_pad = 0; break; }
        if (all_pad) break;   /* reached the 'E' filler that follows the real values */

        double d;
        memcpy(&d, payload + off, 8);   /* little-endian float64 (host is little-endian) */
        c->rates[count++] = d;
    }
    c->nrates = count;
    return 0;
}

/* ---------- raw probe (reverse-engineering aid) ---------- */

int maxcom_read_table_raw(maxcom_client_t *c, uint8_t selector, uint8_t *out, size_t out_max)
{
    uint8_t opaque[6] = { selector, 0x00, 0x00, 0x00, 0x00, 0x00 };
    uint8_t tail[MAXCOM_TAIL_LEN];
    build_tail(tail, opaque, c->password);

    if (maxcom_select_item(&c->link, MAXCOM_FUNC_SELECT2, tail) < 0) {
        fprintf(stderr, "maxcom: probe select 0x%02x failed\n", selector);
        return -1;
    }
    return maxcom_read_item(&c->link, out, out_max);
}

/* ---------- customer register value store ---------- */

/*
 * Scan payload[0..n-1] for every occurrence of item ID 'id' (2-byte little-
 * endian) that is immediately preceded by 8 bytes decoding to a finite,
 * modest-magnitude double, and return the first NON-ZERO such value (the
 * live capture showed a real value's ID sometimes repeated with an
 * intervening zero placeholder before repeating the real value again).
 * Falls back to the first match at all (even 0.0) if no non-zero one exists.
 * Returns 0 / -1.
 */
static int find_value_by_id(const uint8_t *payload, int n, uint16_t id, double *out)
{
    int have_any = 0;
    double any_val = 0.0;

    for (int pos = 8; pos + 2 <= n; pos++) {
        uint16_t got = (uint16_t)payload[pos] | ((uint16_t)payload[pos + 1] << 8);
        if (got != id) continue;

        double v;
        memcpy(&v, payload + pos - 8, 8);
        if (v != v) continue;                 /* NaN */
        double a = v < 0 ? -v : v;
        if (a > 1.0e7) continue;               /* implausible magnitude */

        if (!have_any) { any_val = v; have_any = 1; }
        if (a > 1e-9) { *out = v; return 0; }   /* first non-zero wins */
    }

    if (have_any) { *out = any_val; return 0; }
    return -1;
}

int maxcom_read_customer_valuestore_raw(maxcom_client_t *c, uint8_t *out, size_t out_max)
{
    static const uint8_t opaque[6] = { 0x0f, 0x00, 0x08, 0x00, 0x32, 0x00 };
    uint8_t tail[MAXCOM_TAIL_LEN];
    build_tail(tail, opaque, c->password);

    if (maxcom_select_item(&c->link, MAXCOM_FUNC_SELECT2, tail) < 0) {
        fprintf(stderr, "maxcom: customer-values select failed\n");
        return -1;
    }
    return maxcom_read_item(&c->link, out, out_max);
}

/*
 * NOTE: a live A/B comparison against MAXCOM proved IDs 108-111 WRONG (they
 * do not hold MAX. KW DEL / KWH REC / KVARH REC / MAX. KW REC - the
 * sequential-ID assumption documented in maxcom_client.h does not hold
 * beyond 106/107). Only 106 (KWH DEL) and 107 (KVARH DEL) are populated;
 * the other four fields are left at 0 and customer_values_ok is always 0
 * until their real IDs are identified - see maxsys_elite.c's -X dump mode.
 */
int maxcom_read_customer_values(maxcom_client_t *c)
{
    static uint8_t payload[16384];
    int n = maxcom_read_customer_valuestore_raw(c, payload, sizeof(payload));
    if (n < 218) {
        fprintf(stderr, "maxcom: customer-values read too short (%d bytes)\n", n);
        return -1;
    }

    int ok_del = (find_value_by_id(payload, n, 106, &c->kwh_del)   == 0);
    int ok_var = (find_value_by_id(payload, n, 107, &c->kvarh_del) == 0);

    c->max_kw_del = 0.0;
    c->kwh_rec    = 0.0;
    c->kvarh_rec  = 0.0;
    c->max_kw_rec = 0.0;
    c->customer_values_ok = 0;   /* only 106/107 are trustworthy right now */

    if (!ok_del || !ok_var) {
        fprintf(stderr, "maxcom: could not find the verified customer value IDs "
                        "(106/107) in the response\n");
        return -1;
    }
    return 0;
}

/* ---------- load profile / Interval Storage (ngcp.pdf Table 12) ---------- */

/*
 * Selector byte 0x0c matches ngcp.pdf Table 12. Tail byte 4 (the block
 * count) was only ever verified with the reference capture's value 0x2f
 * (47 blocks, ~2 days) - see maxcom_lp_block_count() and the caveat in
 * maxcom_loadprofile.h for how other values are derived/untested. Block
 * indices in the response count down from <blocks>-1 to 0 (see
 * maxcom_read_item), and the meter has been observed to pad the last block
 * out to the full 256 bytes rather than sending a short final block.
 */
int maxcom_read_load_profile_raw(maxcom_client_t *c, int days, uint8_t *out, size_t out_max)
{
    uint8_t nblocks = maxcom_lp_block_count(days);
    uint8_t opaque[6] = { 0x0c, 0x00, 0x00, 0x00, nblocks, 0x00 };
    uint8_t tail[MAXCOM_TAIL_LEN];
    build_tail(tail, opaque, c->password);

    if (maxcom_select_item(&c->link, MAXCOM_FUNC_SELECT2, tail) < 0) {
        fprintf(stderr, "maxcom: load-profile select failed\n");
        return -1;
    }
    return maxcom_read_item(&c->link, out, out_max);
}

#ifndef MAXCOM_CLIENT_H
#define MAXCOM_CLIENT_H

#include "maxcom_link.h"
#include <time.h>

/*
 * MAXCOM session client for the Landis+Gyr/PSI MaxSys Elite meter.
 *
 * Each "select item" below replays the exact tail bytes (6 opaque bytes +
 * password) captured from one MAXCOM session against unit F3475393 - see
 * maxcom-maxsys-comm-log and the header comment in maxcom_link.h. The meaning
 * of the 6 opaque bytes is NOT understood; only the resulting payloads were
 * decoded, by cross-referencing against the MAXCOM-generated report
 * (ngcp.pdf) for that same session. Reading a different item therefore
 * requires a new capture containing that read.
 *
 * Read order used here (mirrors the capture):
 *   0x58 then 0x59  logon handshake -> Table 0 "constants" (manufacturer,
 *                   version) is read automatically as part of logon, exactly
 *                   as MAXCOM does.
 *   0x59 "01 00 00 00 00 00"  dedicated clock read (date/time).
 *   0x59 "02 00 00 00 00 00"  unit/customer info (customer ID, begin-record
 *                   time, power-fail seconds, battery operate minutes).
 *   0x59 "03 00 00 00 00 00"  status header + Latest/Projected Rates array.
 *   0x59 "0f 00 08 00 32 00"  customer register value store (ngcp.pdf Table
 *                   18 numeric values: KWH/KVARH DEL/REC, MAX. KW DEL/REC),
 *                   identified from a live capture of MAXCOM's Customer
 *                   Displays screen - see maxcom_read_customer_values.
 *   0x59 "0c 00 00 00 <blocks> 00"  load profile / Interval Storage
 *                   (ngcp.pdf Table 12), identified from a separate capture
 *                   of MAXCOM reading ~2 days of history (lp-log.txt) plus
 *                   the matching load-profile.pdf export - only read when
 *                   the caller asks for a date range (maxsys_elite.c's -1),
 *                   which also picks <blocks> via maxcom_lp_block_count -
 *                   see maxcom_read_load_profile_raw and maxcom_loadprofile.h
 *                   for the decoded record layout.
 *
 * The Utility Displays numeric values (ngcp.pdf Table 17) have not been
 * identified yet - Table 17/18 themselves only contain lists of display-item
 * index numbers pointing into a separate label catalog (Table 16), and only
 * the Customer Displays value store has been captured and decoded so far.
 */

#define MAXCOM_MAX_RATES   128   /* Latest Rates (64) + Projected Rates (64) */

typedef struct {
    maxcom_link_t link;
    char          password[8];   /* 4-character ASCII password, default "0000" */

    /* Table 0 - constants (read as part of logon) */
    char manufacturer[16];
    char version[16];
    char revision[16];

    /* dedicated clock read */
    time_t clock;
    int    clock_weekday;   /* 1 = Sunday, as reported by the meter */
    int    clock_dst;       /* 1 = DST in use, best-effort */

    /* unit / customer info */
    char   customer_id[32];
    time_t begin_record_time;
    int    power_fail_seconds;
    int    battery_operate_minutes;

    /* status header + rates array */
    time_t last_dump_date;
    time_t last_interval_end;
    double rates[MAXCOM_MAX_RATES];
    int    nrates;

    /* customer register value store (ngcp.pdf Table 18 numeric values) */
    double kwh_del;
    double kvarh_del;
    double max_kw_del;
    double kwh_rec;
    double kvarh_rec;
    double max_kw_rec;
    int    customer_values_ok;   /* 1 if the fields above were found */
} maxcom_client_t;

void maxcom_client_init(maxcom_client_t *c, transport_t *tp);

/*
 * Convert a calendar date/time (UTC) to the epoch value used for all meter
 * timestamps here. Pure function, no dependency on the host time zone.
 */
time_t maxcom_utc_epoch(int year, int mon, int mday, int hour, int min, int sec);

/*
 * Decode a 6-byte MAXCOM date/time field: BCD-encoded MM DD YY HH MI SS (each
 * byte's two nibbles are its two decimal digits, e.g. day 13 is byte 0x13).
 * 'year' 0-69 is taken as 2000-2069 (none of the reference data needs the
 * 1900s branch). Returns 0 / -1 on an implausible field.
 */
int maxcom_decode_datetime(const uint8_t p[6], time_t *out);

/*
 * Format the meter's on-wire ID (link.meter_id, from the block-frame header
 * / unit-info @0) as its plain numerical serial number, for use in output
 * files. Like the date/time fields, the on-wire ID is BCD-encoded: e.g.
 * 0xF3475393 decodes to "3475393", matching ngcp.pdf's "UNIT ID: 3475393"
 * exactly. The top nibble (0xF in every capture seen so far, meaning not
 * understood) is dropped; the remaining 7 nibbles are the serial's decimal
 * digits, taken verbatim (no leading-zero stripping). Falls back to the
 * plain 8-digit uppercase hex form (e.g. "F3475393") if any of those 7
 * nibbles is not a valid decimal digit (0-9), since the BCD assumption
 * would not hold for that meter.
 */
void maxcom_format_meter_serial(uint32_t meter_id, char *out, size_t out_max);

/*
 * Logon: sends the 0x58 then 0x59 handshake with the given password (NULL or
 * empty defaults to "0000", the value observed in the capture), then reads
 * and decodes the Table-0 constants block that follows it. Returns 0 / -1.
 */
int maxcom_logon(maxcom_client_t *c, const char *password);

/* Dedicated clock read; fills c->clock (+ weekday/dst). Returns 0 / -1. */
int maxcom_read_clock(maxcom_client_t *c);

/* Unit/customer info read; fills customer_id/begin_record_time/etc. Returns 0 / -1. */
int maxcom_read_unit_info(maxcom_client_t *c);

/* Status header + rates array read; fills c->rates[0..c->nrates-1]. Returns 0 / -1. */
int maxcom_read_rates(maxcom_client_t *c);

/*
 * Raw probe (reverse-engineering aid): selects item 'selector' using tail
 * {selector, 0, 0, 0, 0, 0} + the session password - the same tail shape as
 * the clock/unit-info/rates reads above, just with an untried leading byte -
 * and returns its raw, undecoded payload in out[]. Use this to try candidate
 * selector bytes for tables that have not been identified yet (e.g. Utility
 * Displays / Customer Displays, ngcp.pdf Tables 17/18). Returns the payload
 * length, or -1 on error.
 */
int maxcom_read_table_raw(maxcom_client_t *c, uint8_t selector, uint8_t *out, size_t out_max);

/*
 * Raw customer-register value-store read (reverse-engineering aid): sends
 * MAXCOM's select command with tail "0f 00 08 00 32 00" (opaque, meaning not
 * otherwise understood) and returns the raw, undecoded payload in out[]. The
 * payload is built from records that look like an 8-byte little-endian
 * double value followed by a 2-byte little-endian item ID, though the ID
 * spacing is NOT a simple sequential scheme (see maxcom_read_customer_values).
 * Returns the payload length, or -1 on error.
 */
int maxcom_read_customer_valuestore_raw(maxcom_client_t *c, uint8_t *out, size_t out_max);

/*
 * Customer register values (ngcp.pdf Table 18).
 *
 * Only c->kwh_del (item ID 106) and c->kvarh_del (item ID 107) are
 * populated: both were verified byte-for-byte against two independent live
 * captures. A live A/B comparison against MAXCOM proved that IDs 108-111 do
 * NOT hold MAX. KW DEL / KWH REC / KVARH REC / MAX. KW REC as originally
 * assumed, so those four fields are left at 0.0 and c->customer_values_ok is
 * always 0 until their real item IDs are identified (use the -X dump mode in
 * maxsys_elite.c to search for them: MAX. KW DEL should be the only nonzero
 * one of the remaining four, so it is the easiest to spot).
 * Returns 0 if kwh_del/kvarh_del were found, -1 on error.
 */
int maxcom_read_customer_values(maxcom_client_t *c);

/*
 * Load profile / Interval Storage (ngcp.pdf Table 12) raw read: sends
 * MAXCOM's select command with tail "0c 00 00 00 <blocks> 00", where
 * <blocks> = maxcom_lp_block_count(days) (see maxcom_loadprofile.h - the
 * reference capture only verified byte 0x2f/47 blocks for ~2 days; other
 * values are an untested extrapolation), and returns the raw, concatenated
 * block payload in out[]. Feed the result to maxcom_lp_parse()
 * (maxcom_loadprofile.h) to decode it into timestamped interval rows.
 * Returns the payload length, or -1 on error.
 */
int maxcom_read_load_profile_raw(maxcom_client_t *c, int days, uint8_t *out, size_t out_max);

#endif /* MAXCOM_CLIENT_H */

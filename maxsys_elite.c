/*
 * maxsys_elite - Landis+Gyr/PSI MaxSys Elite meter-reading tool.
 *
 * Speaks the undocumented MAXCOM protocol reverse-engineered from
 *   E:\Dropbox\myNotes\Energy Meters\Landis+Gyr\ANSI\Maxys Elite\maxcom-maxsys-comm-log
 * cross-checked against the MAXCOM-generated report for that same session
 *   E:\Dropbox\myNotes\Energy Meters\Landis+Gyr\ANSI\Maxys Elite\ngcp.pdf
 * See the header comments in maxcom_link.h and maxcom_client.h for the full
 * writeup of what was verified against the capture versus inferred.
 *
 * Read order (mirrors the capture):
 *   0x58 then 0x59  logon handshake -> Table 0 constants (manufacturer/version)
 *   0x59 "01 ..."   dedicated clock read
 *   0x59 "02 ..."   unit/customer info (customer ID, begin-record time, ...)
 *   0x59 "03 ..."   status header + Latest/Projected Rates array
 *   0x59 "0f ..."   customer register values (KWH_DEL/KVARH_DEL)
 *   0x59 "0c ..."   load profile / Interval Storage (ngcp.pdf Table 12);
 *                   only read when -1 <start,end> is given (mirroring
 *                   jemstar2's -1/-2 flags). MAXCOM_LP_DEFAULT_DAYS (7) days
 *                   are always requested from the meter, then the decoded
 *                   rows are filtered down to the requested range before
 *                   being written to their own CSV; -A also saves the full,
 *                   unfiltered 7-day read to a second CSV - see
 *                   maxcom_loadprofile.h
 * then the reading is written to a report file.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <getopt.h>

#include "transport.h"
#include "maxcom_link.h"
#include "maxcom_client.h"
#include "maxcom_loadprofile.h"
#include "data_output.h"
#include "runtime_config.h"

#define DEFAULT_BAUD       9600
#define DEFAULT_PASSWORD   "0000"

static void usage(const char *prog)
{
    printf("Usage: %s -s <serial_port> [options]\n"
           "  -s <serial_port>   Serial device (e.g. /dev/ttyUSB0, /dev/ttyS0)\n"
           "  -b <baud>          Baud rate (default: %d)\n"
           "  -d <7|8>           Data bits (default: 8)\n"
           "  -y <N|E|O>         Parity (default: N)\n"
           "  -w <password>      MAXCOM password (default: %s)\n"
           "  -o <output_dir>    Output directory (default: current dir)\n"
           "  -t <ms>            Turnaround pause before each ack (default: %d)\n"
           "  -g <ms>            Inter-byte gap that ends a frame read (default: %d)\n"
           "  -W <ms>            Timeout waiting for a reply to start (default: %d)\n"
           "  -x <hex,hex,...>   Reverse-engineering probe: after logon, select each\n"
           "                     given selector byte (e.g. 04,05,06) and dump its raw\n"
           "                     payload (hex + a scan for plausible doubles/floats/\n"
           "                     text) instead of doing the normal clock/unit-info/\n"
           "                     rates reads. For identifying not-yet-decoded tables.\n"
           "  -X                 Reverse-engineering dump of the customer/utility\n"
           "                     register value store (tail 0f 00 08 00 32 00):\n"
           "                     lists every plausible (item ID, value) record found,\n"
           "                     to help identify IDs beyond the confirmed 106/107.\n"
           "  -1 <start,end>     Read the load profile (ngcp.pdf Table 12) and write a\n"
           "                     CSV containing only rows in this range. Range:\n"
           "                     YYYY-MM-DD_HH:MM,YYYY-MM-DD_HH:MM (meter wall-clock).\n"
           "                     %d days are always requested from the meter; the\n"
           "                     range only selects which decoded rows are written.\n"
           "                     Without -1, the load profile is not read at all.\n"
           "  -A                 With -1: also write a second CSV with the complete,\n"
           "                     unfiltered %d-day load-profile read (tag \"full\").\n"
           "  -v                 Verbose (hex-dump frames)\n"
           "  -T                 Run built-in self-tests and exit\n"
           "  -h                 Show this help\n"
           "Runtime paths: /etc/maxsys_elite.cfg (override with MAXSYS_ELITE_CONFIG)\n"
           "  working_directory sets the base for relative output directories.\n",
           prog, DEFAULT_BAUD, DEFAULT_PASSWORD,
           MAXCOM_ACK_DELAY_MS, MAXCOM_INTERBYTE_GAP_MS, MAXCOM_DEFAULT_TIMEOUT_MS,
           MAXCOM_LP_DEFAULT_DAYS, MAXCOM_LP_DEFAULT_DAYS);
}

static parity_t parse_parity(const char *s)
{
    if (!s || !s[0]) return PARITY_NONE;
    if (s[0] == 'E' || s[0] == 'e') return PARITY_EVEN;
    if (s[0] == 'O' || s[0] == 'o') return PARITY_ODD;
    return PARITY_NONE;
}

static char parity_char(parity_t p)
{
    return p == PARITY_EVEN ? 'E' : (p == PARITY_ODD ? 'O' : 'N');
}

/* ---------------------------------------------------------------------
 * -x probe mode: dump an unidentified table's raw payload plus a scan for
 * plausible numeric/text content, to help pin down new selector bytes and
 * field offsets against a live meter (the same way clock/unit-info/rates
 * were identified from the reference capture).
 * --------------------------------------------------------------------- */

static void probe_hexdump(const uint8_t *p, int n)
{
    for (int i = 0; i < n; i += 16) {
        printf("  %04x: ", i);
        for (int j = i; j < i + 16; j++)
            printf(j < n ? "%02x " : "   ", j < n ? p[j] : 0);
        printf(" |");
        for (int j = i; j < i + 16 && j < n; j++) {
            uint8_t c = p[j];
            printf("%c", (c >= 0x20 && c < 0x7f) ? c : '.');
        }
        printf("|\n");
    }
}

/* Print every 8-byte-aligned offset that decodes to a plausible (finite,
 * modest-magnitude, non-zero) little-endian double - candidates for
 * kWh/kW/Volts/Amps-type register values. */
static void probe_scan_doubles(const uint8_t *p, int n)
{
    for (int off = 0; off + 8 <= n; off++) {
        double d;
        memcpy(&d, p + off, 8);
        if (d != d) continue;                 /* NaN */
        double a = d < 0 ? -d : d;
        if (a != 0.0 && a < 1.0e7 && a > 1.0e-6)
            printf("  f64 @%4d = %.6f\n", off, d);
    }
}

/* Same idea for 4-byte little-endian floats. */
static void probe_scan_floats(const uint8_t *p, int n)
{
    for (int off = 0; off + 4 <= n; off++) {
        float f;
        memcpy(&f, p + off, 4);
        if (f != f) continue;
        float a = f < 0 ? -f : f;
        if (a != 0.0f && a < 1.0e7f && a > 1.0e-6f)
            printf("  f32 @%4d = %.6f\n", off, (double)f);
    }
}

/* Print runs of 4+ printable ASCII characters (display labels, unit strings). */
static void probe_scan_text(const uint8_t *p, int n)
{
    int i = 0;
    while (i < n) {
        while (i < n && !(p[i] >= 0x20 && p[i] < 0x7f)) i++;
        int start = i;
        while (i < n && p[i] >= 0x20 && p[i] < 0x7f) i++;
        if (i - start >= 4)
            printf("  text @%4d = \"%.*s\"\n", start, i - start, p + start);
    }
}

static void run_probe(maxcom_client_t *c, const char *selectors)
{
    char list[256];
    snprintf(list, sizeof(list), "%s", selectors);

    for (char *tok = strtok(list, ","); tok; tok = strtok(NULL, ",")) {
        long sel = strtol(tok, NULL, 16);
        printf("\n=== Probe selector 0x%02lx ===\n", (unsigned long)(sel & 0xFF));

        uint8_t payload[8192];
        int n = maxcom_read_table_raw(c, (uint8_t)sel, payload, sizeof(payload));
        if (n < 0) {
            printf("  (select/read failed)\n");
            continue;
        }
        printf("  %d byte(s) payload\n", n);
        probe_hexdump(payload, n);
        probe_scan_text(payload, n);
        probe_scan_floats(payload, n);
        probe_scan_doubles(payload, n);
    }
}

/*
 * Dump every plausible (item ID, value) record in the customer/utility
 * register value store (see maxcom_read_customer_valuestore_raw): for each
 * offset where the 2 bytes right after an 8-byte double look like a small
 * item ID, print id + value. Only IDs 106/107 are confirmed so far; this is
 * meant to help spot the real IDs for the rest of ngcp.pdf's Table 17/18
 * registers by comparing the printed values against a MAXCOM export taken
 * at the same time.
 */
static void run_valuestore_dump(maxcom_client_t *c)
{
    uint8_t payload[16384];
    int n = maxcom_read_customer_valuestore_raw(c, payload, sizeof(payload));
    if (n < 0) {
        printf("(customer value-store select/read failed)\n");
        return;
    }
    printf("%d byte(s) payload\n", n);

    for (int off = 0; off + 10 <= n; off++) {
        double val;
        memcpy(&val, payload + off, 8);
        if (val != val || (val < 0 ? -val : val) > 1.0e6) continue;

        unsigned id = (unsigned)payload[off + 8] | ((unsigned)payload[off + 9] << 8);
        if (id == 0 || id > 4000) continue;

        printf("  off=%5d id=%5u value=%.6f%s\n", off, id, val,
               (id == 106 || id == 107) ? "   <- confirmed" : "");
    }
}

/* ---------------------------------------------------------------------
 * Self-test: replays real bytes captured from maxcom-maxsys-comm-log to
 * verify the CRC, frame build/parse and the field decoders, the same way
 * jem_link_selftest() does for the sibling jemstar2 project.
 * --------------------------------------------------------------------- */

static int hexparse(const char *hex, uint8_t *out, size_t out_max)
{
    size_t n = 0;
    const char *p = hex;
    while (*p) {
        while (*p == ' ' || *p == '\n' || *p == '\t') p++;
        if (!*p) break;
        unsigned v;
        if (sscanf(p, "%2x", &v) != 1) return -1;
        if (n >= out_max) return -1;
        out[n++] = (uint8_t)v;
        p += 2;
    }
    return (int)n;
}

/* 16/08/2026 14:16:02 session, unit F3475393, master->meter logon step 1 (0x58). */
#define REF_LOGON1_REQ  "02 58 49 00 0e 00 00 00 00 30 30 30 30 31 93"
/* Meter's short echo for that command. */
#define REF_LOGON1_RSP  "02 06 f3 47 53 93 00 49 f3 47 53 93 00 01 86 85"

/* Table-0 "constants" block (single block, final), re-read later in the same
 * session at 14:19:54 (SEQ 0x59) - identical content, cleanly isolated. */
#define REF_TABLE0_BLOCK \
    "02 0c f3 47 53 93 00 00 50 53 49 20 37 37 36 30 " \
    "31 39 9f ff df ff ff c7 9f 0f 41 3e ff ff ff ff " \
    "ff ff ff 0f 00 00 00 00 00 00 00 00 00 00 00 00 " \
    "00 00 64 00 10 00 28 00 10 00 28 00 40 00 04 00 " \
    "04 00 03 00 00 00 1e 00 10 00 19 00 0a 00 06 00 " \
    "68 01 03 00 ff 00 00 01 00 01 10 00 e0 00 c8 00 " \
    "01 00 01 00 01 00 3c 00 00 00 00 00 00 00 00 00 " \
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 " \
    "00 00 00 00 00 00 00 00 00 00 08 00 02 00 85 6d " \
    "cf fa 2b 83 9c 0d 01 3e ff c3 ba 02 00 40 00 00 " \
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 64 00 " \
    "ff 06 03 08 08 04 04 04 08 1e 03 04 3c 06 b0 10 " \
    "10 10 0d 08 00 08 1e 10 00 00 06 64 10 06 64 05 " \
    "00 01 ff 00 00 08 1e 00 ff 00 00 00 00 00 00 00 " \
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 " \
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 " \
    "00 00 00 00 00 00 00 00 32 5e 04"

/* Dedicated clock-read payload, 14:17:16 -> 2026-08-16 14:17:22, Sunday, no DST. */
#define REF_CLOCK_PAYLOAD  "08 16 26 14 17 22 00 00 01 00"

/* Unit/customer info payload (first 47 bytes are enough to cover every
 * decoded field), 14:19:53 read: customer ID "MAXsys Elite", begin record
 * time 2026-08-13 11:15:00, power-fail seconds 5, battery-operate minutes 24. */
#define REF_UNITINFO_PAYLOAD \
    "f3 47 53 93 00 00 00 00 00 00 4d 41 58 73 79 73 20 45 6c 69 74 65 20 20 " \
    "20 20 20 20 20 20 08 13 26 11 15 00 00 00 00 00 05 00 05 31 22 00 18"

/* First 56 bytes of the status/rates payload, 14:16:03 read: Last Dump Date
 * and Last Interval End both 2026-08-16 14:15:00, followed by Latest Rate
 * 1/2/3 = 0.0000 / 0.0379 / 0.0379. */
#define REF_RATES_PAYLOAD \
    "5d 00 00 00 00 00 00 00 00 04 08 16 26 14 15 00 08 16 26 14 15 00 00 04 " \
    "01 00 a0 00 00 00 00 00 00 00 00 00 91 1d a3 88 e0 64 a3 3f 91 1d a3 88 " \
    "e0 64 a3 3f 31 f9 90 34"

/* First (newest, 0x2e) load-profile block from lp-log.txt, 16/08/2026
 * 21:24:47 session, unit F3475393: header timestamp 2026-08-16 21:20:00,
 * followed by 10 interval records (21:20:00 down to 20:35:00) whose channel
 * values match load-profile.pdf exactly - see maxcom_loadprofile.h. */
#define REF_LOADPROFILE_BLOCK \
    "02 0c f3 47 53 93 00 2e 00 00 00 00 00 00 00 00 " \
    "00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 " \
    "00 00 00 00 00 00 00 00 08 16 26 21 20 00 00 a0 " \
    "00 00 00 8e 26 f5 00 00 26 f5 00 00 00 00 00 5e " \
    "01 2a 00 9d 00 00 00 8d 26 fc 00 00 26 fb 00 00 " \
    "00 00 00 5a 01 23 00 9c 00 00 00 8a 26 f5 00 00 " \
    "26 f6 00 00 00 00 00 5a 01 21 00 9f 00 00 00 8a " \
    "26 e1 00 00 26 e1 00 00 00 00 00 58 01 22 00 a3 " \
    "00 00 00 8d 26 dc 00 00 26 dc 00 00 00 00 00 56 " \
    "01 2c 00 a0 00 00 00 8d 26 dd 00 00 26 db 00 00 " \
    "00 00 00 58 01 26 00 96 00 00 00 86 26 db 00 00 " \
    "26 d9 00 00 00 00 00 57 01 18 00 93 00 00 00 84 " \
    "26 dc 00 00 26 dc 00 00 00 00 00 56 01 12 00 94 " \
    "00 00 00 88 26 e5 00 00 26 e4 00 00 00 00 00 55 " \
    "01 1b 00 9a 00 00 00 89 26 d3 00 00 26 d3 00 00 " \
    "00 00 00 54 01 20 00 9a 00 00 00 88 26 b8 00 00 " \
    "26 ba 00 00 00 00 00 54 45 eb 17"

static int approx(double a, double b, double tol)
{
    double d = a - b;
    if (d < 0) d = -d;
    return d <= tol;
}

static int selftest(void)
{
    int fails = 0;

    printf("maxsys_elite selftest (MAXCOM reference capture, unit F3475393)\n");

    /* --- CRC-16/BUYPASS over a real short-response's logical bytes --- */
    {
        uint8_t data[64];
        int dn = hexparse("06 f3 47 53 93 00 49 f3 47 53 93 00 01", data, sizeof(data));
        uint16_t crc = maxcom_crc16(data, (size_t)dn);
        int ok = (crc == 0x8685);
        printf("  [%s] crc16(logon-1 echo) = %04x (want 8685)\n", ok ? "PASS" : "FAIL", crc);
        if (!ok) fails++;
    }

    /* --- build the logon-1 (0x58) request frame --- */
    {
        uint8_t exp[64]; int en = hexparse(REF_LOGON1_REQ, exp, sizeof(exp));
        uint8_t data[64];
        int dn = hexparse("49 00 0e 00 00 00 00 30 30 30 30", data, sizeof(data));
        uint8_t got[64];
        int gn = maxcom_build_short_frame(0x58, data, (size_t)dn, got, sizeof(got));
        int ok = (gn == en && en > 0 && memcmp(exp, got, (size_t)en) == 0);
        printf("  [%s] build(0x58 logon step 1) len=%d\n", ok ? "PASS" : "FAIL", gn);
        if (!ok) fails++;
    }

    /* --- parse the logon-1 echo response --- */
    {
        uint8_t raw[64]; int rn = hexparse(REF_LOGON1_RSP, raw, sizeof(raw));
        uint8_t func = 0, data[32];
        int dn = maxcom_parse_short_frame(raw, (size_t)rn, &func, data, sizeof(data));
        int ok = (dn == 12 && func == 0x06 && data[5] == 0x49 &&
                  data[0] == 0xf3 && data[1] == 0x47 && data[2] == 0x53 && data[3] == 0x93);
        printf("  [%s] parse(logon-1 echo) datalen=%d func=%02x seq=%02x\n",
               ok ? "PASS" : "FAIL", dn, func, dn > 5 ? data[5] : 0);
        if (!ok) fails++;
    }

    /* --- parse the Table-0 constants block (single, final block) --- */
    {
        uint8_t raw[512]; int rn = hexparse(REF_TABLE0_BLOCK, raw, sizeof(raw));
        uint32_t meter_id = 0; uint8_t block = 0xAA, trailer = 0;
        uint8_t payload[300];
        int pn = maxcom_parse_block_frame(raw, (size_t)rn, &meter_id, &block, &trailer,
                                          payload, sizeof(payload));
        int ok = (pn == 256 && meter_id == 0xF3475393u && block == 0 &&
                  trailer == MAXCOM_TRAILER_FINAL &&
                  memcmp(payload, "PSI 7760", 8) == 0);
        printf("  [%s] parse(Table 0 block) wire=%d payloadlen=%d meter=%08x "
               "block=%02x trailer=%02x\n",
               ok ? "PASS" : "FAIL", rn, pn, meter_id, block, trailer);
        if (!ok) fails++;

        /* decode_constants() (static in maxcom_client.c) reads these same
         * offsets; check them directly here since it is not exported. */
        int cok = (pn >= 10 && memcmp(payload, "PSI", 3) == 0 &&
                   memcmp(payload + 4, "7760", 4) == 0 &&
                   payload[8] == '1' && payload[9] == '9');
        printf("  [%s] Table 0 payload holds \"PSI\"/\"7760\"/\"19\" at the expected offsets\n",
               cok ? "PASS" : "FAIL");
        if (!cok) fails++;
    }

    /* --- decode the dedicated clock payload --- */
    {
        uint8_t data[16]; int dn = hexparse(REF_CLOCK_PAYLOAD, data, sizeof(data));
        time_t t = 0;
        int rc = maxcom_decode_datetime(data, &t);
        time_t want = maxcom_utc_epoch(2026, 8, 16, 14, 17, 22);
        int ok = (dn == 10 && rc == 0 && t == want && data[8] == 1 && data[9] == 0);
        printf("  [%s] decode(clock) = %lu (want %lu), weekday=%d dst=%d\n",
               ok ? "PASS" : "FAIL", (unsigned long)t, (unsigned long)want,
               data[8], data[9]);
        if (!ok) fails++;
    }

    /* --- decode the unit/customer info payload --- */
    {
        uint8_t data[64]; int dn = hexparse(REF_UNITINFO_PAYLOAD, data, sizeof(data));
        char cust[32]; size_t n = 0;
        for (int i = 0; i < 20 && dn > 10 + i; i++) {
            uint8_t ch = data[10 + i];
            if (ch < 0x20 || ch > 0x7e) break;
            if (n + 1 < sizeof(cust)) cust[n++] = (char)ch;
        }
        while (n > 0 && cust[n - 1] == ' ') n--;
        cust[n] = '\0';

        time_t t = 0;
        int rc = (dn >= 36) ? maxcom_decode_datetime(data + 30, &t) : -1;
        time_t want = maxcom_utc_epoch(2026, 8, 13, 11, 15, 0);

        int ok = (dn >= 47 && strcmp(cust, "MAXsys Elite") == 0 &&
                  rc == 0 && t == want &&
                  data[40] == 5 && data[46] == 24);
        printf("  [%s] decode(unit info) customer=\"%s\" begin=%lu (want %lu) "
               "pfail=%d batt_min=%d\n",
               ok ? "PASS" : "FAIL", cust, (unsigned long)t, (unsigned long)want,
               dn >= 41 ? data[40] : -1, dn >= 47 ? data[46] : -1);
        if (!ok) fails++;
    }

    /* --- decode the status/rates payload header + first 3 rates --- */
    {
        uint8_t data[64]; int dn = hexparse(REF_RATES_PAYLOAD, data, sizeof(data));
        time_t dump = 0, end = 0;
        int rc1 = (dn >= 16) ? maxcom_decode_datetime(data + 10, &dump) : -1;
        int rc2 = (dn >= 22) ? maxcom_decode_datetime(data + 16, &end) : -1;
        time_t want = maxcom_utc_epoch(2026, 8, 16, 14, 15, 0);

        double r1 = 0, r2 = 0, r3 = 0;
        int have_rates = (dn >= 28 + 24);
        if (have_rates) {
            memcpy(&r1, data + 28, 8);
            memcpy(&r2, data + 36, 8);
            memcpy(&r3, data + 44, 8);
        }
        int ok = (rc1 == 0 && rc2 == 0 && dump == want && end == want &&
                  have_rates && approx(r1, 0.0, 1e-9) &&
                  approx(r2, 0.0379, 1e-4) && approx(r3, 0.0379, 1e-4));
        printf("  [%s] decode(rates header) dump=%lu end=%lu (want %lu) "
               "rate1=%.4f rate2=%.4f rate3=%.4f\n",
               ok ? "PASS" : "FAIL", (unsigned long)dump, (unsigned long)end,
               (unsigned long)want, r1, r2, r3);
        if (!ok) fails++;
    }

    /* --- parse a real load-profile block and decode its interval records --- */
    {
        uint8_t raw[512]; int rn = hexparse(REF_LOADPROFILE_BLOCK, raw, sizeof(raw));
        uint32_t meter_id = 0; uint8_t block = 0xAA, trailer = 0;
        uint8_t payload[300];
        int pn = maxcom_parse_block_frame(raw, (size_t)rn, &meter_id, &block, &trailer,
                                          payload, sizeof(payload));
        int fok = (pn == 256 && meter_id == 0xF3475393u && block == 0x2e &&
                  trailer == MAXCOM_TRAILER_MORE);
        printf("  [%s] parse(load-profile block) wire=%d payloadlen=%d meter=%08x "
               "block=%02x trailer=%02x\n",
               fok ? "PASS" : "FAIL", rn, pn, meter_id, block, trailer);
        if (!fok) fails++;

        maxcom_lp_header_t hdr;
        maxcom_lp_row_t    rows[16];
        int nrows = fok ? maxcom_lp_parse(payload, (size_t)pn, &hdr, rows, 16) : -1;
        time_t want_newest = maxcom_utc_epoch(2026, 8, 16, 21, 20, 0);
        int dok = (nrows == 10 && hdr.newest_time == want_newest &&
                  approx(rows[0].values[0], 298, 0.5) && approx(rows[0].values[1], 94, 0.5) &&
                  approx(rows[0].values[4], 9973, 0.5) && approx(rows[0].values[6], 9973, 0.5) &&
                  approx(rows[0].values[7], 142, 0.5) &&
                  approx(rows[1].values[0], 291, 0.5) && approx(rows[1].values[4], 9979, 0.5) &&
                  approx(rows[1].values[6], 9980, 0.5));
        printf("  [%s] decode(load-profile) rows=%d newest=%lu (want %lu) "
               "row0=[%.0f,%.0f,...,%.0f,...,%.0f,%.0f] row1 chan5/7=[%.0f,%.0f]\n",
               dok ? "PASS" : "FAIL", nrows, (unsigned long)hdr.newest_time,
               (unsigned long)want_newest,
               nrows > 0 ? rows[0].values[0] : 0, nrows > 0 ? rows[0].values[1] : 0,
               nrows > 0 ? rows[0].values[4] : 0, nrows > 0 ? rows[0].values[6] : 0,
               nrows > 0 ? rows[0].values[7] : 0,
               nrows > 1 ? rows[1].values[4] : 0, nrows > 1 ? rows[1].values[6] : 0);
        if (!dok) fails++;
    }

    printf("maxsys_elite selftest: %s\n", fails ? "FAILURES" : "all passed");
    return fails;
}

/* ---------------------------------------------------------------------
 * main
 * --------------------------------------------------------------------- */

int main(int argc, char *argv[])
{
    const char *serial_port = NULL;
    const char *output_dir  = NULL;
    const char *password    = DEFAULT_PASSWORD;
    int      baud     = DEFAULT_BAUD;
    int      databits = 8;
    parity_t parity   = PARITY_NONE;
    int      verbose  = 0;
    int      ack_delay_ms  = -1;   /* < 0: keep the built-in default */
    int      interbyte_ms  = -1;
    int      timeout_ms    = -1;
    const char *probe_selectors = NULL;
    int      dump_valuestore = 0;
    const char *lp_range_str = NULL;
    int      save_full_lp = 0;

    int opt;
    while ((opt = getopt(argc, argv, "s:b:d:y:w:o:t:g:W:x:X1:AvTh")) != -1) {
        switch (opt) {
            case 's': serial_port = optarg; break;
            case 'b': baud = atoi(optarg); break;
            case 'd': databits = atoi(optarg); break;
            case 'y': parity = parse_parity(optarg); break;
            case 'w': password = optarg; break;
            case 'o': output_dir = optarg; break;
            case 't': ack_delay_ms = atoi(optarg); break;
            case 'g': interbyte_ms = atoi(optarg); break;
            case 'W': timeout_ms = atoi(optarg); break;
            case 'x': probe_selectors = optarg; break;
            case 'X': dump_valuestore = 1; break;
            case '1': lp_range_str = optarg; break;
            case 'A': save_full_lp = 1; break;
            case 'v': verbose = 1; break;
            case 'T': return selftest();
            case 'h': usage(argv[0]); return 0;
            default:  usage(argv[0]); return 1;
        }
    }

    if (maxsys_elite_runtime_initialize() != 0) return 1;

    if (!serial_port) {
        fprintf(stderr, "Error: specify -s <serial_port> (or -T for self-tests)\n");
        usage(argv[0]);
        return 1;
    }

    /* Load profile is only read when -1 <start,end> is given, mirroring
     * jemstar2's -1/-2 flags. Parse it up front so a bad range is reported
     * before opening the serial port. */
    maxcom_lp_range_t lp_range = { 0, 0 };
    int do_lp = 0;
    if (lp_range_str) {
        if (maxcom_lp_parse_range(lp_range_str, &lp_range) < 0)
            return 1;
        do_lp = 1;
    }

    transport_t tp;
    memset(&tp, 0, sizeof(tp));
    tp.verbose = verbose;

    serial_params_t sp = { baud, databits, parity, 1 };
    if (transport_open_serial(&tp, serial_port, &sp) < 0) {
        fprintf(stderr, "Failed to open serial port %s\n", serial_port);
        return 1;
    }
    printf("Opened %s at %d baud %d%c1\n", serial_port, baud, databits, parity_char(parity));

    maxcom_client_t c;
    maxcom_client_init(&c, &tp);
    if (ack_delay_ms >= 0) c.link.ack_delay_ms = ack_delay_ms;
    if (interbyte_ms >= 0) c.link.interbyte_ms = interbyte_ms;
    if (timeout_ms   >= 0) c.link.timeout_ms   = timeout_ms;

    int rc = 0;
    if (maxcom_logon(&c, password) < 0) {
        fprintf(stderr, "Logon failed\n");
        transport_close(&tp);
        return 1;
    }
    printf("Logon OK. Meter ID: %08X\n", c.link.meter_id);
    if (c.manufacturer[0])
        printf("Manufacturer: %s  Version: %s  Revision: %s\n",
               c.manufacturer, c.version, c.revision);

    if (probe_selectors) {
        run_probe(&c, probe_selectors);
        transport_close(&tp);
        return 0;
    }
    if (dump_valuestore) {
        run_valuestore_dump(&c);
        transport_close(&tp);
        return 0;
    }

    if (maxcom_read_clock(&c) != 0) {
        printf("Warning: clock read failed\n");
        rc = 1;
    }
    if (maxcom_read_unit_info(&c) != 0) {
        printf("Warning: unit/customer info read failed\n");
        rc = 1;
    }
    if (maxcom_read_rates(&c) != 0) {
        printf("Warning: rates/status read failed\n");
        rc = 1;
    } else {
        printf("Decoded %d rate value(s)\n", c.nrates);
    }
    if (maxcom_read_customer_values(&c) != 0) {
        printf("Warning: customer register values read failed\n");
        rc = 1;
    } else {
        /* Only KWH_DEL/KVARH_DEL (item IDs 106/107) are verified; the other
         * four Table 18 registers are not reported until their real item
         * IDs are found (see -X and maxcom_read_customer_values). */
        printf("KWH_DEL=%.3f KVARH_DEL=%.3f\n", c.kwh_del, c.kvarh_del);
    }

    if (maxcom_write_reading(output_dir, &c) < 0)
        rc = 1;

    /* ---- load profile (ngcp.pdf Table 12): only when -1 <start,end> was given ---- */
    if (do_lp) {
        static uint8_t lp_payload[MAXCOM_LP_MAX_PAYLOAD];
        int lp_len = maxcom_read_load_profile_raw(&c, MAXCOM_LP_DEFAULT_DAYS,
                                                  lp_payload, sizeof(lp_payload));
        if (lp_len < MAXCOM_LP_HDR_LEN + MAXCOM_LP_REC_LEN) {
            printf("Warning: load-profile read failed or too short (%d bytes)\n", lp_len);
            rc = 1;
        } else {
            static maxcom_lp_row_t lp_rows[MAXCOM_LP_MAX_ROWS];
            maxcom_lp_header_t     lp_hdr;
            int n = maxcom_lp_parse(lp_payload, (size_t)lp_len, &lp_hdr, lp_rows, MAXCOM_LP_MAX_ROWS);
            if (n <= 0) {
                printf("Warning: load-profile parse failed\n");
                rc = 1;
            } else {
                printf("Load profile: %d record(s) decoded (%d day(s) requested)\n",
                       n, MAXCOM_LP_DEFAULT_DAYS);

                char meter_id[16];
                maxcom_format_meter_serial(c.link.meter_id, meter_id, sizeof(meter_id));

                /* Write the full, unfiltered read first (-A): filtering the
                 * range below compacts lp_rows[] in place. */
                if (save_full_lp) {
                    if (maxcom_write_loadprofile_csv(output_dir, meter_id, c.clock, "full",
                                                     lp_rows, n) < 0)
                        rc = 1;
                }

                int kept = maxcom_lp_filter_range(lp_rows, n, &lp_range);
                printf("Load profile: %d record(s) in the requested range\n", kept);
                if (maxcom_write_loadprofile_csv(output_dir, meter_id, c.clock, NULL,
                                                 lp_rows, kept) < 0)
                    rc = 1;
            }
        }
    }

    transport_close(&tp);
    return rc;
}

#include "data_output.h"

#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/stat.h>
#include <errno.h>

/*
 * Checked recursive directory creation (like `mkdir -p`). Reject an
 * oversized path before creating anything; tolerate existing directories.
 */
static int mkdir_recursive(const char *path)
{
    char buf[512];
    if (!path || !path[0]) return 0;
    size_t length = strlen(path);
    if (length >= sizeof(buf)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(buf, path, length + 1);

    for (char *p = buf + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(buf, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST) return -1;
    struct stat status;
    if (stat(buf, &status) != 0) return -1;
    if (!S_ISDIR(status.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    return 0;
}

/* Filename-safe copy (the customer/meter ID may contain spaces). */
static void fs_safe(char *out, size_t out_max, const char *src)
{
    size_t n = 0;
    if (!out || out_max == 0) return;
    out[0] = '\0';
    for (const char *p = src; p && *p && n + 1 < out_max; p++) {
        unsigned char ch = (unsigned char)*p;
        int keep = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z')
                || (ch >= 'a' && ch <= 'z') || ch == '-' || ch == '_' || ch == '.';
        if (keep) out[n++] = (char)ch;
    }
    out[n] = '\0';
    if (n == 0) snprintf(out, out_max, "unknown");
}

/* Format a meter timestamp (the stored Unix value is treated as UTC, so the
 * printed time is the meter's own wall clock regardless of the host zone). */
static void fmt_time(time_t t, char *out, size_t out_max)
{
    if (!out || out_max == 0) return;
    out[0] = '\0';
    if (t <= 0) return;
    struct tm *tmv = gmtime(&t);
    if (tmv && strftime(out, out_max, "%Y-%m-%d %H:%M:%S", tmv) == 0)
        out[0] = '\0';
}

int maxcom_write_reading(const char *output_dir, const maxcom_client_t *c)
{
    char meter_id[16];
    maxcom_format_meter_serial(c->link.meter_id, meter_id, sizeof(meter_id));

    char ts[32] = "time";
    {
        time_t now = time(NULL);
        struct tm *t = localtime(&now);
        if (t && strftime(ts, sizeof(ts), "%Y%m%d_%H%M%S", t) == 0)
            snprintf(ts, sizeof(ts), "time");
    }

    char fid[32];
    fs_safe(fid, sizeof(fid), meter_id);

    char filename[512];
    int filename_length;
    if (output_dir && output_dir[0]) {
        filename_length = snprintf(filename, sizeof(filename), "%s/%s_reading_%s.txt", output_dir, fid, ts);
    } else {
        filename_length = snprintf(filename, sizeof(filename), "%s_reading_%s.txt", fid, ts);
    }
    if (filename_length < 0 || (size_t)filename_length >= sizeof(filename)) {
        fprintf(stderr, "Maxsys reading output filename is too long\n");
        return -1;
    }
    if (mkdir_recursive(output_dir) != 0) {
        perror(output_dir);
        return -1;
    }

    FILE *f = fopen(filename, "w");
    if (!f) { perror(filename); return -1; }

    fprintf(f, "Meter_ID=%s\n", meter_id);
    if (c->manufacturer[0]) fprintf(f, "Manufacturer=%s\n", c->manufacturer);
    if (c->version[0])      fprintf(f, "Version=%s\n", c->version);
    if (c->revision[0])     fprintf(f, "Revision=%s\n", c->revision);
    if (c->customer_id[0])  fprintf(f, "Customer_ID=%s\n", c->customer_id);

    char buf[32];
    fmt_time(c->clock, buf, sizeof(buf));
    if (buf[0]) fprintf(f, "Meter_Time=%s\n", buf);
    if (c->clock_weekday) fprintf(f, "Weekday=%d\n", c->clock_weekday);   /* 1 = Sunday */
    fprintf(f, "DST_In_Use=%s\n", c->clock_dst ? "YES" : "NO");

    fmt_time(c->begin_record_time, buf, sizeof(buf));
    if (buf[0]) fprintf(f, "Begin_Record_Time=%s\n", buf);
    fprintf(f, "Power_Fail_Seconds=%d\n", c->power_fail_seconds);
    fprintf(f, "Battery_Operate_Minutes=%d\n", c->battery_operate_minutes);

    fmt_time(c->last_dump_date, buf, sizeof(buf));
    if (buf[0]) fprintf(f, "Last_Dump_Date=%s\n", buf);
    fmt_time(c->last_interval_end, buf, sizeof(buf));
    if (buf[0]) fprintf(f, "Last_Interval_End=%s\n", buf);

    /*
     * Positional dump of the decoded Latest/Projected Rates doubles (see the
     * caveat in maxcom_client.c: the exact index-to-name mapping for these
     * slots has not been fully pinned down against ngcp.pdf).
     */
    for (int i = 0; i < c->nrates; i++)
        fprintf(f, "Rate_%d=%.4f\n", i + 1, c->rates[i]);

    /*
     * Customer register values (ngcp.pdf Table 18). Only KWH_DEL/KVARH_DEL
     * (item IDs 106/107) are verified byte-for-byte against live captures;
     * MAX_KW_DEL/KWH_REC/KVARH_REC/MAX_KW_REC are intentionally NOT written
     * here because a live A/B test showed the assumed IDs (108-111) are
     * wrong - see maxcom_read_customer_values.
     */
    if (c->kwh_del != 0.0 || c->kvarh_del != 0.0) {
        fprintf(f, "KWH_DEL=%.3f\n", c->kwh_del);
        fprintf(f, "KVARH_DEL=%.3f\n", c->kvarh_del);
    }

    fclose(f);
    printf("Meter reading written to %s\n", filename);
    return 0;
}

int maxcom_write_loadprofile_csv(const char *output_dir, const char *meter_id,
                                 time_t meter_time, const char *tag,
                                 const maxcom_lp_row_t *rows, int nrows)
{
    const char *mid = (meter_id && meter_id[0]) ? meter_id : "unknown";

    /* Filename date: the newest row actually written (rows[] is newest
     * first), matching jemstar2's jem_write_loadprofile_csv (which also
     * names the file after the newest interval in the file). */
    char date_str[16] = "unknown";
    if (nrows > 0) {
        struct tm *tmv = gmtime(&rows[0].time);
        if (tmv && strftime(date_str, sizeof(date_str), "%Y-%m-%d", tmv) == 0)
            snprintf(date_str, sizeof(date_str), "unknown");
    }

    char tagpart[32] = "";
    if (tag && tag[0]) {
        int tag_length = snprintf(tagpart, sizeof(tagpart), "_%s", tag);
        if (tag_length < 0 || (size_t)tag_length >= sizeof(tagpart)) {
            fprintf(stderr, "Maxsys load-profile tag is too long\n");
            return -1;
        }
    }

    char fid[32];
    fs_safe(fid, sizeof(fid), mid);

    char filename[512];
    int filename_length;
    if (output_dir && output_dir[0]) {
        filename_length = snprintf(filename, sizeof(filename), "%s/%s_LP1%s_%s.csv",
                                   output_dir, fid, tagpart, date_str);
    } else {
        filename_length = snprintf(filename, sizeof(filename), "%s_LP1%s_%s.csv", fid, tagpart, date_str);
    }
    if (filename_length < 0 || (size_t)filename_length >= sizeof(filename)) {
        fprintf(stderr, "Maxsys load-profile output filename is too long\n");
        return -1;
    }
    if (mkdir_recursive(output_dir) != 0) {
        perror(output_dir);
        return -1;
    }

    FILE *f = fopen(filename, "w");
    if (!f) { perror(filename); return -1; }

    /* Metadata header, mirroring jemstar2's prometer100_dlms load-survey
     * layout (Company Number has no MAXCOM equivalent and is left blank). */
    fprintf(f, "Meter Serial No. : %s\n", mid);
    fprintf(f, "Company Number :\n");
    {
        time_t now = time(NULL);
        struct tm *tmv = localtime(&now);
        if (tmv)
            fprintf(f, "Modem Time : %04d-%02d-%02d %02d:%02d:%02d\n",
                    tmv->tm_year + 1900, tmv->tm_mon + 1, tmv->tm_mday,
                    tmv->tm_hour, tmv->tm_min, tmv->tm_sec);
        else
            fprintf(f, "Modem Time :\n");
    }
    {
        char mt[32];
        /* Prefer the caller's own clock read; fall back to the newest row
         * in this file when that read failed or was not done. */
        fmt_time(meter_time > 0 ? meter_time : (nrows > 0 ? rows[0].time : 0),
                mt, sizeof(mt));
        fprintf(f, "Meter Time : %s\n", mt);
    }
    fprintf(f, "\n");

    /* Column header. No channel-descriptor suffix (jemstar2's "(type
     * quantity phase direction)"): MAXCOM does not carry that metadata. */
    fprintf(f, "Date,Event");
    for (int c = 0; c < MAXCOM_LP_CHANNELS; c++)
        fprintf(f, ",Ch%d", c + 1);
    fprintf(f, "\n");

    /* Data rows, oldest to newest (rows[] itself is newest-first). No
     * Totals row. "Midnight" replaces "Data" for the 00:00:00 row, the only
     * jemstar2 event with an obvious MAXCOM equivalent. */
    for (int i = nrows - 1; i >= 0; i--) {
        const maxcom_lp_row_t *row = &rows[i];
        char ts[32];
        fmt_time(row->time, ts, sizeof(ts));

        struct tm *tmv = gmtime(&row->time);
        const char *event = (tmv && tmv->tm_hour == 0 && tmv->tm_min == 0 && tmv->tm_sec == 0)
                            ? "Midnight" : "Data";

        fprintf(f, "%s,%s", ts, event);
        for (int c = 0; c < MAXCOM_LP_CHANNELS; c++)
            fprintf(f, ",%.0f", row->values[c]);
        fprintf(f, "\n");
    }

    fclose(f);
    printf("Load profile written to %s (%d rows)\n", filename, nrows);
    return 0;
}

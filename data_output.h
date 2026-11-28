#ifndef DATA_OUTPUT_H
#define DATA_OUTPUT_H

#include "maxcom_client.h"
#include "maxcom_loadprofile.h"

/*
 * Write one meter reading to
 *   <output_dir>/<meter_id>_reading_<YYYYMMDD_HHMMSS>.txt
 * (output_dir may be NULL for the current directory), with one "Name=Value"
 * line per decoded field (identity, clock, unit info, rates array).
 * Returns 0 on success, -1 on error.
 */
int maxcom_write_reading(const char *output_dir, const maxcom_client_t *c);

/*
 * Write a load-profile CSV to
 *   <output_dir>/<meter_id>_LP1[_<tag>]_<YYYY-MM-DD>.csv
 * where <YYYY-MM-DD> is the date of the newest row actually written, and
 * <tag> (may be NULL/empty) distinguishes multiple CSVs from the same read,
 * e.g. "full" for the complete unfiltered read vs. NULL for the range
 * requested with -1. This mirrors jemstar2's jem_write_loadprofile_csv
 * naming ("<serial>_LP<n>_<enddate>.csv") and file layout:
 *
 *   Meter Serial No. : <meter_id>
 *   Company Number :
 *   Modem Time : <host local clock at write time>
 *   Meter Time : <meter_time, or the newest row's time if meter_time <= 0>
 *   <blank line>
 *   Date,Event,Ch1,Ch2,...,Ch8
 *   <YYYY-MM-DD HH:MM:SS>,<Data|Midnight>,v1,v2,...,v8   (oldest to newest)
 *
 * Event is "Midnight" for a row whose interval-end time is exactly 00:00:00
 * and "Data" otherwise (jemstar2's other event names - Register Freeze,
 * Billing Reset - have no MAXCOM equivalent here). There is no channel
 * descriptor suffix (jemstar2's "(type quantity phase direction)") since
 * MAXCOM does not carry that metadata, and no Totals row.
 *
 * rows[] must be newest first, the order produced by
 * maxcom_lp_parse()/maxcom_lp_filter_range(); nrows may be 0 (an
 * empty-but-valid file, with just the header rows, is still written).
 * Returns 0 on success, -1 on error.
 */
int maxcom_write_loadprofile_csv(const char *output_dir, const char *meter_id,
                                 time_t meter_time, const char *tag,
                                 const maxcom_lp_row_t *rows, int nrows);

#endif /* DATA_OUTPUT_H */

#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "runtime_config.h"
#include "maxcom_client.h"
#include "maxcom_loadprofile.h"
#include "data_output.h"

static void join(char *out, size_t capacity, const char *base, const char *name)
{
    int n = snprintf(out, capacity, "%s/%s", base, name);
    assert(n >= 0 && (size_t)n < capacity);
}

static void write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    assert(f);
    assert(fputs(text, f) >= 0);
    assert(fclose(f) == 0);
}

static void check_csv(const char *path, int expected_rows, const char *oldest)
{
    FILE *f = fopen(path, "r");
    char line[1024];
    int rows = 0, saw_midnight = 0, saw_meter_time = 0;
    assert(f);
    while (fgets(line, sizeof(line), f)) {
        if (!strcmp(line, "Meter Time : 2026-08-17 00:05:00\n"))
            saw_meter_time = 1;
        if (strstr(line, ",Midnight,")) saw_midnight = 1;
        if (line[0] >= '0' && line[0] <= '9') {
            if (rows == 0) assert(strncmp(line, oldest, strlen(oldest)) == 0);
            rows++;
        }
    }
    fclose(f);
    assert(rows == expected_rows && saw_midnight && saw_meter_time);
}

int main(void)
{
    char directory[] = "/tmp/maxsys-tests-XXXXXX";
    char config[1024], missing[1024], working[1024], original_cwd[1024], current[1024];
    char text[3072], oversized[2048], report[1024], small[4];
    const char *old_env = getenv("MAXSYS_ELITE_CONFIG");
    char *saved_env = old_env ? strdup(old_env) : NULL;
    if (old_env) assert(saved_env);
    assert(getcwd(original_cwd, sizeof(original_cwd)));
    assert(mkdtemp(directory));
    join(config, sizeof(config), directory, "runtime.cfg");
    join(missing, sizeof(missing), directory, "missing.cfg");

    write_text(config, "working_directory = \"/projects\";");
    assert(maxsys_elite_runtime_load(config, 1, working, sizeof(working)) == 1);
    assert(strcmp(working, "/projects") == 0);
    write_text(config, "working_directory = \"/home/admin/projects///\";");
    assert(maxsys_elite_runtime_load(config, 1, working, sizeof(working)) == 1);
    assert(strcmp(working, "/home/admin/projects") == 0);
    assert(maxsys_elite_runtime_load(config, 1, small, sizeof(small)) == -1);
    assert(getcwd(current, sizeof(current)));
    assert(strcmp(current, original_cwd) == 0);

    const char *invalid[] = {
        "working_directory = ",
        "working_directory = 17;",
        "unrelated = \"value\";",
        "working_directory = \"relative\";",
        "working_directory = \"\";"
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        write_text(config, invalid[i]);
        assert(maxsys_elite_runtime_load(config, 1, working, sizeof(working)) == -1);
        assert(strcmp(working, "/home/admin/projects") == 0);
    }
    memset(oversized, 'x', sizeof(oversized) - 1);
    oversized[0] = '/';
    oversized[sizeof(oversized) - 1] = '\0';
    assert(snprintf(text, sizeof(text), "working_directory = \"%s\";", oversized) > 0);
    write_text(config, text);
    assert(maxsys_elite_runtime_load(config, 1, working, sizeof(working)) == -1);
    assert(maxsys_elite_runtime_load(missing, 0, working, sizeof(working)) == 0);
    assert(working[0] == '\0');
    assert(maxsys_elite_runtime_load(missing, 1, working, sizeof(working)) == -1);
    assert(maxsys_elite_runtime_load("relative.cfg", 1, working, sizeof(working)) == -1);
    assert(setenv("MAXSYS_ELITE_CONFIG", missing, 1) == 0);
    assert(maxsys_elite_runtime_initialize() == -1);
    assert(setenv("MAXSYS_ELITE_CONFIG", "", 1) == 0);
    assert(maxsys_elite_runtime_initialize() == -1);
    assert(snprintf(text, sizeof(text), "working_directory = \"%s/missing\";", directory) > 0);
    write_text(config, text);
    assert(setenv("MAXSYS_ELITE_CONFIG", config, 1) == 0);
    assert(maxsys_elite_runtime_initialize() == -1);
    assert(getcwd(current, sizeof(current)));
    assert(strcmp(current, original_cwd) == 0);

    assert(snprintf(text, sizeof(text), "working_directory = \"%s\";", directory) > 0);
    write_text(config, text);
    assert(maxsys_elite_runtime_initialize() == 0);
    assert(getcwd(current, sizeof(current)));
    assert(strcmp(current, directory) == 0);

    maxcom_client_t client = {0};
    client.link.meter_id = 0xF3475393u;
    client.clock = maxcom_utc_epoch(2026, 8, 17, 0, 5, 0);
    strcpy(client.manufacturer, "PSI");
    client.rates[0] = 0.0379;
    client.nrates = 1;
    client.kwh_del = 123.456;
    client.kvarh_del = 78.9;
    assert(maxcom_write_reading("nested/reports", &client) == 0);
    DIR *dir = opendir("nested/reports");
    struct dirent *entry;
    int reports = 0;
    assert(dir);
    while ((entry = readdir(dir))) {
        if (!strncmp(entry->d_name, "3475393_reading_", 16)) {
            join(report, sizeof(report), "nested/reports", entry->d_name);
            reports++;
        }
    }
    closedir(dir);
    assert(reports == 1);
    FILE *file = fopen(report, "r");
    assert(file);
    size_t n = fread(text, 1, sizeof(text) - 1, file);
    text[n] = '\0';
    fclose(file);
    assert(strstr(text, "Meter_ID=3475393\n"));
    assert(strstr(text, "Meter_Time=2026-08-17 00:05:00\n"));
    assert(strstr(text, "Rate_1=0.0379\n"));
    assert(strstr(text, "KWH_DEL=123.456\n"));

    uint8_t payload[MAXCOM_LP_HDR_LEN + 4 * MAXCOM_LP_REC_LEN] = {0};
    uint8_t timestamp[] = {0x08, 0x17, 0x26, 0x00, 0x05, 0x00};
    memcpy(payload + 32, timestamp, sizeof(timestamp));
    for (int r = 0; r < 4; r++)
        for (int ch = 0; ch < MAXCOM_LP_CHANNELS; ch++)
            payload[MAXCOM_LP_HDR_LEN + r * MAXCOM_LP_REC_LEN + 19 - 2 * ch] = r * 10 + ch;
    maxcom_lp_row_t rows[4];
    maxcom_lp_header_t header;
    assert(maxcom_lp_parse(payload, sizeof(payload), &header, rows, 4) == 4);
    assert(rows[0].time == client.clock && rows[3].values[7] == 37);
    assert(maxcom_write_loadprofile_csv("nested/reports", "3475393", client.clock, "full", rows, 4) == 0);
    check_csv("nested/reports/3475393_LP1_full_2026-08-17.csv", 4, "2026-08-16 23:50:00,Data,30,31");
    maxcom_lp_range_t range;
    assert(maxcom_lp_parse_range("2026-08-16_23:55,2026-08-17_00:00", &range) == 0);
    assert(maxcom_lp_filter_range(rows, 4, &range) == 2);
    assert(maxcom_write_loadprofile_csv(directory, "3475393", client.clock, NULL, rows, 2) == 0);
    check_csv("3475393_LP1_2026-08-17.csv", 2, "2026-08-16 23:55:00,Data,20,21");
    assert(maxcom_write_loadprofile_csv(NULL, "empty", 0, NULL, rows, 0) == 0);

    char long_dir[1024];
    memset(long_dir, 'x', sizeof(long_dir) - 1);
    memcpy(long_dir, "should-not-exist/", strlen("should-not-exist/"));
    long_dir[sizeof(long_dir) - 1] = '\0';
    assert(maxcom_write_reading(long_dir, &client) == -1);
    assert(maxcom_write_loadprofile_csv(long_dir, "3475393", 0, NULL, rows, 2) == -1);
    assert(access("should-not-exist", F_OK) != 0);
    assert(maxcom_write_loadprofile_csv("should-not-exist", "3475393", 0, oversized, rows, 2) == -1);
    assert(access("should-not-exist", F_OK) != 0);
    write_text("not-a-directory", "test");
    assert(maxcom_write_reading("not-a-directory", &client) == -1);

    assert(unlink(report) == 0);
    assert(unlink("nested/reports/3475393_LP1_full_2026-08-17.csv") == 0);
    assert(unlink("3475393_LP1_2026-08-17.csv") == 0);
    assert(unlink("empty_LP1_unknown.csv") == 0);
    assert(unlink("not-a-directory") == 0);
    assert(rmdir("nested/reports") == 0);
    assert(rmdir("nested") == 0);
    assert(chdir(original_cwd) == 0);
    assert(unlink(config) == 0);
    assert(rmdir(directory) == 0);
    if (saved_env) {
        assert(setenv("MAXSYS_ELITE_CONFIG", saved_env, 1) == 0);
        free(saved_env);
    } else {
        assert(unsetenv("MAXSYS_ELITE_CONFIG") == 0);
    }
    puts("Maxsys runtime, report, directory and load-profile CSV tests passed");
    return 0;
}

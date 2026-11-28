#include "runtime_config.h"

#include <errno.h>
#include <libconfig.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int maxsys_elite_runtime_load(const char *filename, int required,
                         char *working_directory, size_t capacity)
{
    struct stat status;
    config_t config;
    const char *value;

    if (!working_directory || capacity == 0 || !filename ||
        filename[0] != '/' || strlen(filename) >= MAXSYS_ELITE_PATH_CAPACITY) {
        fprintf(stderr, "maxsys_elite: config filename must be an absolute, bounded path\n");
        return -1;
    }
    if (stat(filename, &status) != 0) {
        if (!required && errno == ENOENT) {
            working_directory[0] = '\0';
            return 0;
        }
        fprintf(stderr, "maxsys_elite: cannot access config %s: %s\n", filename, strerror(errno));
        return -1;
    }

    config_init(&config);
    if (!config_read_file(&config, filename)) {
        fprintf(stderr, "maxsys_elite: invalid config %s, line %d: %s\n",
                filename, config_error_line(&config), config_error_text(&config));
        config_destroy(&config);
        return -1;
    }
    if (!config_lookup_string(&config, "working_directory", &value) || value[0] != '/') {
        fprintf(stderr, "maxsys_elite: working_directory must be an absolute path string\n");
        config_destroy(&config);
        return -1;
    }
    size_t length = strlen(value);
    if (length >= capacity || length >= MAXSYS_ELITE_PATH_CAPACITY) {
        fprintf(stderr, "maxsys_elite: working_directory is too long\n");
        config_destroy(&config);
        return -1;
    }
    memcpy(working_directory, value, length + 1);
    while (length > 1 && working_directory[length - 1] == '/')
        working_directory[--length] = '\0';
    config_destroy(&config);
    return 1;
}

int maxsys_elite_runtime_initialize(void)
{
    const char *override = getenv("MAXSYS_ELITE_CONFIG");
    char working_directory[MAXSYS_ELITE_PATH_CAPACITY];
    int loaded = maxsys_elite_runtime_load(override ? override : MAXSYS_ELITE_DEFAULT_CONFIG,
                                      override != NULL,
                                      working_directory, sizeof(working_directory));
    if (loaded < 0) return -1;
    if (loaded && chdir(working_directory) != 0) {
        fprintf(stderr, "maxsys_elite: cannot enter working_directory %s: %s\n",
                working_directory, strerror(errno));
        return -1;
    }
    return 0;
}

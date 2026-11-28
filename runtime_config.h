#ifndef MAXSYS_ELITE_RUNTIME_CONFIG_H
#define MAXSYS_ELITE_RUNTIME_CONFIG_H

#include <stddef.h>

#define MAXSYS_ELITE_PATH_CAPACITY 1024
#define MAXSYS_ELITE_DEFAULT_CONFIG "/etc/maxsys_elite.cfg"

/* Load only: no chdir. Returns 1 if loaded, 0 if optional and absent,
 * or -1 on error. A missing optional file clears working_directory. */
int maxsys_elite_runtime_load(const char *filename, int required,
                         char *working_directory, size_t capacity);
int maxsys_elite_runtime_initialize(void);

#endif

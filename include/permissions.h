#ifndef PERMISSIONS_H
#define PERMISSIONS_H

#include <sys/stat.h>

void print_permissions(const char *path);
int is_insecure_world_writable(const struct stat *st);
int is_suid_sgid(const struct stat *st);

extern int path_column;
void measure_widths(const char *path);

#endif
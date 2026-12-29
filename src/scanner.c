#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <unistd.h>
#include <sys/stat.h>
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <limits.h>
#include <errno.h>

#include "scanner.h"
#include "permissions.h"
#include "hashing.h"

int audit_only = 0;
int hash_only = 0;
int hash_errors = 0;
int files_scanned = 0;
int folders_skipped = 0;
int issues_found = 0;
char findings[100][4096];

int scan_directory(const char *path) {
    DIR *dir = opendir(path);

    if (dir == NULL) {
        folders_skipped++;
        if (!audit_only) {
            printf("%56s\033[90m└ skipped: %s\033[0m\n", "", strerror(errno));
        }
        return -1;
    }

    struct dirent *entry; // hold one entry at a time

    while ((entry = readdir(dir)) != NULL) {
        // skip . and ..
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        char full_path[PATH_MAX];
        snprintf(full_path, sizeof(full_path), "%s/%s", path, entry->d_name);

        int written = snprintf(full_path, sizeof(full_path),
                            "%s/%s", path, entry->d_name);

        if (written < 0) {
            fprintf(stderr, "Formatting failed!\n");
            return -1;
        }

        if ((size_t)written >= sizeof(full_path)) {
            fprintf(stderr, "Path is too long!\n");
            return -1;
        }

        scan_path(full_path);
    }

    closedir(dir);
    return 0;
}

int scan_path(const char *path) {
    struct stat file_info;

    // check whether the path exists
    if (lstat(path, &file_info) == -1) {
        perror(path);
        return -1;
    }

    const char *type = "other";

    if (S_ISDIR(file_info.st_mode)) {
        type = "directory";
    } else if (S_ISREG(file_info.st_mode)) {
        type = "file";
    } else if (S_ISSOCK(file_info.st_mode)) {
        type = "socket";
    } else if (S_ISLNK(file_info.st_mode)) {
        type = "symlink";
    }

    char type_text[40];

    if (S_ISREG(file_info.st_mode)) {
        snprintf(type_text, sizeof(type_text), "%s %6lld bytes",
                 type, (long long)file_info.st_size);
    } else {
        snprintf(type_text, sizeof(type_text), "%s", type);
    }

    if (S_ISREG(file_info.st_mode)) {
        files_scanned++;
    }

    if (is_insecure_world_writable(&file_info)) {
        if (issues_found < 100) {
            snprintf(findings[issues_found], 4096, "%s", path);
        }
        issues_found++;
    }

    if (audit_only && S_ISREG(file_info.st_mode)) {
        char hash[65];

        if (hash_file(path, hash) != 0) {
            hash_errors++;
        }
    }

    if (hash_only) {
        if (S_ISREG(file_info.st_mode)) {
            print_hash(path);
        }
    } else if (!audit_only) {
        printf("%-20s", type_text);
        print_permissions(path);
    }

    if (S_ISDIR(file_info.st_mode)) {
        return scan_directory(path);
    }

    return 0;
}



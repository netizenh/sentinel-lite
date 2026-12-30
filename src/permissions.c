#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _XOPEN_SOURCE 700

#include <sys/stat.h>
#include <stdio.h>
#include <string.h>
#include <pwd.h>
#include <grp.h>
#include <ftw.h>

#include "permissions.h"

static int size_width = 1;
static int owner_width = 1;
static int group_width = 1;
int path_column = 0;

static int measure_one(const char *path, const struct stat *st, int type, struct FTW *ftw) {
    (void)path;
    (void)type;
    (void)ftw;

    struct passwd *user = getpwuid(st->st_uid);
    struct group *group = getgrgid(st->st_gid);
    int size_len = snprintf(NULL, 0, "%lld", (long long)st->st_size);
    int owner_len = strlen(user ? user->pw_name : "unknown");
    int group_len = strlen(group ? group->gr_name : "unknown");

    if (size_len > size_width) size_width = size_len;
    if (owner_len > owner_width) owner_width = owner_len;
    if (group_len > group_width) group_width = group_len;
    return 0;
}

void measure_widths(const char *path) {
    nftw(path, measure_one, 16, FTW_PHYS);
}

void print_permissions(const char *path) {
    struct stat file_info;

    if (lstat(path, &file_info) == -1) {
        perror("stat");
        return;
    }

    char permissions[10];

    /* Owner */
    permissions[0] = (file_info.st_mode & S_IRUSR) ? 'r' : '-';
    permissions[1] = (file_info.st_mode & S_IWUSR) ? 'w' : '-';
    permissions[2] = (file_info.st_mode & S_IXUSR) ? 'x' : '-';

    /* Group */
    permissions[3] = (file_info.st_mode & S_IRGRP) ? 'r' : '-';
    permissions[4] = (file_info.st_mode & S_IWGRP) ? 'w' : '-';
    permissions[5] = (file_info.st_mode & S_IXGRP) ? 'x' : '-';

    /* Others */
    permissions[6] = (file_info.st_mode & S_IROTH) ? 'r' : '-';
    permissions[7] = (file_info.st_mode & S_IWOTH) ? 'w' : '-';
    permissions[8] = (file_info.st_mode & S_IXOTH) ? 'x' : '-';
    
    permissions[9] = '\0';

    /* Special bits: lowercase if execute is on, uppercase if it is off */
    if (file_info.st_mode & S_ISUID) {
        permissions[2] = (file_info.st_mode & S_IXUSR) ? 's' : 'S';
    }

    if (file_info.st_mode & S_ISGID) {
        permissions[5] = (file_info.st_mode & S_IXGRP) ? 's' : 'S';
    }

    if (file_info.st_mode & S_ISVTX) {
        permissions[8] = (file_info.st_mode & S_IXOTH) ? 't' : 'T';
    }

    struct passwd *user = getpwuid(file_info.st_uid);
    struct group *group = getgrgid(file_info.st_gid);

    const char *owner_name = "unknown";
    const char *group_name = "unknown";

    if (user != NULL) {
        owner_name = user->pw_name;
    }

    if (group != NULL) {
        group_name = group->gr_name;
    }

    int names_length = printf(" %*lld %-*s %-*s", size_width, (long long)file_info.st_size,
                                owner_width, owner_name, group_width, group_name);

    printf(" ");
    for (int i = 0; i < 9; i++) {
        if (permissions[i] == 's' || permissions[i] == 'S') {
            printf("\033[38;5;174m%c\033[0m", permissions[i]);  // mild rosy red
        } else {
            putchar(permissions[i]);
        }
    }
    int perms_length = 10;  // 1 space + 9 permission chars
    
    path_column = 4 + names_length + perms_length + 1;

    const char *warning = "";
    const char *color = "\033[38;5;179m";   

    if (is_insecure_world_writable(&file_info)) {
        if (S_ISSOCK(file_info.st_mode)) {
            warning = "World-writable socket";
            color = "\033[38;5;116m";       
        } else {
            warning = "World-writable!";
        }
    } else if (is_suid_sgid(&file_info)) {
        warning = "SUID/SGID";
        color = "\033[31m";                 
    }

    printf(" %s\n", path);

    if (warning[0] != '\0') {
        printf("%*s%s└ %s\033[0m\n", path_column, "", color, warning);
    }
}

int is_insecure_world_writable(const struct stat *st) {
    if (S_ISLNK(st->st_mode))
        return 0;

    if (!(st->st_mode & S_IWOTH))
        return 0;

    // world-writable + sticky bit is normal for dirs like /tmp
    if (S_ISDIR(st->st_mode) && (st->st_mode & S_ISVTX))
        return 0;

    return 1;
}

int is_suid_sgid(const struct stat *st) {
    if (!S_ISREG(st->st_mode))
        return 0;

    return (st->st_mode & (S_ISUID | S_ISGID)) != 0;
}
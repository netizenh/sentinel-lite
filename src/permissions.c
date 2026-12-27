#define _POSIX_C_SOURCE 200809L

#include <sys/stat.h>
#include <stdio.h>
#include <pwd.h>
#include <grp.h>

#include "permissions.h"

void print_permissions(const char *path) {
    struct stat file_info;

    if (lstat(path, &file_info) == -1) {
        perror("stat");
        return;
    }

    char permissions[10];

    permissions[0] = (file_info.st_mode & S_IRUSR) ? 'r' : '-';
    permissions[1] = (file_info.st_mode & S_IWUSR) ? 'w' : '-';
    permissions[2] = (file_info.st_mode & S_IXUSR) ? 'x' : '-';

    permissions[3] = (file_info.st_mode & S_IRGRP) ? 'r' : '-';
    permissions[4] = (file_info.st_mode & S_IWGRP) ? 'w' : '-';
    permissions[5] = (file_info.st_mode & S_IXGRP) ? 'x' : '-';

    permissions[6] = (file_info.st_mode & S_IROTH) ? 'r' : '-';
    permissions[7] = (file_info.st_mode & S_IWOTH) ? 'w' : '-';
    permissions[8] = (file_info.st_mode & S_IXOTH) ? 'x' : '-';
    
    permissions[9] = '\0';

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

    printf(" %-10s %-10s", owner_name, group_name);

    printf(" %-12s", permissions);

    const char *warning = "";

    if (!S_ISLNK(file_info.st_mode) && (file_info.st_mode & S_IWOTH)) {
        warning = "World-writable!";
    }

    printf(" %s  \033[38;5;179m%s\033[0m\n", path, warning);
}


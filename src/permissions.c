#include <sys/stat.h>
#include <stdio.h>

#include "permissions.h"

void print_permissions(const char *path) {
    struct stat file_info;

    if (stat(path, &file_info) == -1) {
        perror("stat");
        return;
    }

    char permissions[10];

    permissions[0] = (file_info.st_mode & S_IRUSR) ? 'r' : '-';
    permissions[1] = (file_info.st_mode & S_IRUSR) ? 'w' : '-';
    permissions[2] = (file_info.st_mode & S_IRUSR) ? 'x' : '-';
    permissions[3] = (file_info.st_mode & S_IRUSR) ? 'r' : '-';
    permissions[4] = (file_info.st_mode & S_IRUSR) ? 'w' : '-';
    permissions[5] = (file_info.st_mode & S_IRUSR) ? 'x' : '-';
    permissions[6] = (file_info.st_mode & S_IRUSR) ? 'r' : '-';
    permissions[7] = (file_info.st_mode & S_IRUSR) ? 'w' : '-';
    permissions[8] = (file_info.st_mode & S_IRUSR) ? 'x' : '-';
    permissions[9] = '\0';

    printf("%-12s", permissions);
}


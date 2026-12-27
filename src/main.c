#include <stdio.h>
#include <scanner.h>
#include <permissions.h>
#include <string.h>

int main(int argc, char *argv[]) {

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path>\n", argv[0]);
        return 1;
    }

    if (argc < 3 || (strcmp(argv[1], "scan") != 0 && strcmp(argv[1], "hash") != 0)) {
        fprintf(stderr, "Usage: %s scan|hash <directory>\n", argv[0]);
        return 1; 
    }

    printf("Scanning: %s\n\n", argv[2]);

    hash_only = strcmp(argv[1], "hash") == 0;

    int result = scan_path(argv[2]);

    if (result == -1) {
        printf("Scan failed.\n");
        return 1;
    }

    return 0;
}
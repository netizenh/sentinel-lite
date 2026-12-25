#include <stdio.h>
#include <scanner.h>
#include <permissions.h>

int main(int argc, char *argv[]) {

    if (argc < 2) {
        fprintf(stderr, "Usage: %s <path>\n", argv[0]);
        return 1;
    }

    printf("Scanning: %s\n\n", argv[1]);

    int result = scan_path(argv[1]);

    if (result == -1) {
        printf("Scan failed.\n");
        return -1;
    }

    print_permissions(argv[1]);

    return 0;
}
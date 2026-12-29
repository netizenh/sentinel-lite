#include <stdio.h>
#include <scanner.h>
#include <string.h>
#include <sys/stat.h>

#include "permissions.h"
#include "hashing.h"

#define VERSION "1.0"

int main(int argc, char *argv[]) {

    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("Sentinel Lite v%s\n", VERSION);
        return 0;
    }

    if (argc < 3 || (strcmp(argv[1], "scan") != 0 &&
                     strcmp(argv[1], "hash") != 0 &&
                     strcmp(argv[1], "audit") != 0)) {
        fprintf(stderr, "Usage: %s scan|hash|audit <path>\n", argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "audit") == 0) {
        puts("");
        puts(" .|'''.|  '||''''|  '|.   '|' |''||''| '||' '|.   '|' '||''''|  '||'     ");
        puts(" ||..  '   ||  .     |'|   |     ||     ||   |'|   |   ||  .     ||      ");
        puts("  ''|||.   ||''|     | '|. |     ||     ||   | '|. |   ||''|     ||      ");
        puts(".     '||  ||        |   |||     ||     ||   |   |||   ||        ||      ");
        puts("|'....|'  .||.....| .|.   '|    .||.   .||. .|.   '|  .||.....| .||.....|");
        puts("");
    }

    hash_only = strcmp(argv[1], "hash") == 0;

    if (hash_only) {
        struct stat st;
        if(stat(argv[2], &st) == -1) {
            perror(argv[2]);
            return 1;
        }

        if (S_ISREG(st.st_mode)) {
            print_hash(argv[2]);
            return 0;
        }
    }
    
    printf("Scanning: %s\n\n", argv[2]);

    audit_only = strcmp(argv[1], "audit") == 0;

    int result = scan_path(argv[2]);
    if (result == -1) {
        printf("Scan failed.\n");
        return 1;
    }

    if (strcmp(argv[1], "audit") == 0) {
        printf("FILES SCANNED:      %d\n\n", files_scanned);

        printf("FOLDERS SKIPPED:    %d\n", folders_skipped);

        printf("\nPERMISSION AUDIT:\n");
        printf("  Potential issues: %d\n", issues_found);

        printf("\nHASHING:\n");
        if (hash_errors == 0) {
            printf("  SHA-256:          SUCCESS\n");
        } else {
            printf("  SHA-256:          FAILED for %d file(s)\n", hash_errors);
        }

        printf("\nSECURITY FINDINGS:\n");
        for (int i = 0; i < issues_found && i < 100; i++) {
            printf("  \033[38;5;179m[MEDIUM]\033[0m World-writable: %s\n", findings[i]);
        }
        if (issues_found == 0) {
            printf("  None\n");
        }

        puts("\n================================");
        puts("AUDIT COMPLETED");
        puts("================================");
    }

    return 0;
}


#include <stdio.h>
#include <scanner.h>
#include <string.h>
#include <sys/stat.h>

#include "permissions.h"
#include "hashing.h"

#define VERSION "1.1"

int main(int argc, char *argv[]) {

    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        printf("Sentinel Lite v%s\n", VERSION);
        return 0;
    }

    if (argc == 4 && strcmp(argv[1], "check") == 0) {
        char hash[65];

        if (hash_file(argv[2], hash) != 0) {
            fprintf(stderr, "Could not hash %s\n", argv[2]);
            return 1;
        }

        if (strcmp(hash, argv[3]) == 0) {
            printf("Unchanged: %s\n", argv[2]);
        } else {
            printf("CHANGED: %s\n", argv[2]);
        }
        return 0;
    }

    if (argc < 3 || (strcmp(argv[1], "scan") != 0 &&
                     strcmp(argv[1], "hash") != 0 &&
                     strcmp(argv[1], "audit") != 0)) {
        fprintf(stderr,
        "Usage:\n"
        "  %s scan <path>              List files and permissions\n"
        "  %s hash <path>              Show SHA-256 hashes\n"
        "  %s audit <path>             Summary of potential issues\n"
        "  %s check <file> <old-hash>  See if a file changed\n"
        "  %s --version                Show the version\n",
        argv[0], argv[0], argv[0], argv[0], argv[0]);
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

    measure_widths(argv[2]);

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
            if (strcmp(findings[i].severity, "HIGH") == 0)
                printf("  \033[31m[%s]\033[0m %s: %s\n",
                    findings[i].severity, findings[i].reason, findings[i].path);
            else if (strcmp(findings[i].severity, "INFO") == 0)
                printf("  \033[38;5;109m[%s]\033[0m %s: %s\n",
                    findings[i].severity, findings[i].reason, findings[i].path);
            else
                printf("  \033[38;5;179m[%s]\033[0m %s: %s\n",
                    findings[i].severity, findings[i].reason, findings[i].path);
        }

        if (issues_found > 100) {
            printf("  List cut off: showing 100 of %d findings\n", issues_found);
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
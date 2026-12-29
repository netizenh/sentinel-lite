#ifndef SCANNER_H
#define SCANNER_H

int scan_path(const char*);
int scan_directory(const char *path);

extern int audit_only;
extern int hash_only;
extern int hash_success;
extern int hash_errors;
extern int files_scanned;
extern int folders_skipped;
extern int issues_found;
extern char findings[100][4096];

#endif
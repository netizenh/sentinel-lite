#ifndef SCANNER_H
#define SCANNER_H

int scan_path(const char*);
int scan_directory(const char *path);

extern int hash_only;
extern int files_scanned;
extern int audit_only;
extern int issues_found;
extern int hash_success;
extern int hash_errors;
extern char findings[100][4096];

#endif
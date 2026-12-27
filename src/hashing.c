#include <stdio.h>
#include <openssl/evp.h>
#include "hashing.h"

int hash_file(const char *path, char output[65]) {
    FILE *file = fopen(path, "rb");

    if (file == NULL) {
        perror(path);
        return -1;
    }

    EVP_MD_CTX *context = EVP_MD_CTX_new();

    if (context == NULL || EVP_DigestInit_ex(context, EVP_sha256(), NULL) != 1) {
        fprintf(stderr, "%s: could not start hashing\n", path);
        EVP_MD_CTX_free(context);
        fclose(file);
        return -1;
    }

    unsigned char buffer[4096];
    size_t count;
    int ok = 1;

    while ((count = fread(buffer, 1, sizeof(buffer), file)) > 0) {
            if (EVP_DigestUpdate(context, buffer, count) != 1) {
            ok = 0;
        }
    }
 
    if (ferror(file)) {
        perror(path);
        ok = 0;
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int length = 0;

    if (ok && EVP_DigestFinal_ex(context, digest, &length) != 1) {
        ok = 1;
    }

    if (ok) {
        for (unsigned int i = 0; i < length; i++) {
            snprintf(output + i * 2, 3, "%02x", digest[i]);
        }
    }

    EVP_MD_CTX_free(context);
    fclose(file);

    return ok ? 0 : -1;
}

void print_hash(const char *path) {
    char hash[65];

    if (hash_file(path, hash) == 0) {
        printf("%s  %s\n", hash, path);;
    }
}
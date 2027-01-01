// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0
// Test-only stub of the Go C ABI. Never linked into an Android APK.
#include <stdlib.h>
#include <string.h>
#include "pocketsigner.h"

static char *dupstr(const char *s) {
    char *p = malloc(strlen(s) + 1);
    if (!p) abort();
    strcpy(p, s);
    return p;
}

void ps_free_string(char *p) { free(p); }
int ps_init(const char *a, const char *b, char **err) { (void)a; (void)b; *err = NULL; return 0; }
char *ps_android_register_p384(const char *a, const char *b, const char *c, char **err) {
    (void)a; (void)b; *err = NULL; return dupstr(c);
}
char *ps_list_keys(char **err) { *err = NULL; return dupstr("[]"); }
char *ps_pair(const char *a, const char *b, const char *c, char **err) {
    (void)a; (void)c; *err = NULL; return dupstr(b);
}
char *ps_list_hosts(char **err) { *err = NULL; return dupstr("[]"); }
int ps_unpair_host(const char *a, char **err) { (void)a; *err = NULL; return 0; }
int ps_sync_keys(const char *a, const char *b, char **err) { (void)a; (void)b; *err = NULL; return 0; }
char *ps_poll_pending(const char *a, int wait, char **err) {
    (void)a; *err = NULL; return dupstr(wait == 5 ? "[]" : "bad wait");
}
char *ps_android_prepare_certificate(const char *a, const char *b, const char *c, char **err) {
    (void)a; (void)b; (void)c; *err = dupstr("policy refused"); return NULL;
}
int ps_android_approve_certificate(const char *a, const char *b, const char *c, char **err) {
    (void)a; (void)b; (void)c; *err = dupstr("approval refused"); return -1;
}
int ps_reject(const char *a, const char *b, const char *c, char **err) {
    (void)a; (void)b; (void)c; *err = NULL; return 0;
}
int ps_delete_key_metadata(const char *a, char **err) { (void)a; *err = NULL; return 0; }

int ps_android_set_network_snapshot(const char *a, char **err) {
    if (strcmp(a, "test-network-json") == 0) {
        *err = NULL;
        return 0;
    }
    *err = dupstr("invalid network snapshot");
    return -1;
}

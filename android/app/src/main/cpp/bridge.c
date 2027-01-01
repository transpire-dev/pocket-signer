// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include "pocketsigner.h"

// These functions exist only in the Android build of mobile/cbridge.
extern char *ps_android_register_p384(const char *, const char *, const char *, char **);
extern char *ps_android_prepare_certificate(const char *, const char *, const char *, char **);
extern int ps_android_approve_certificate(const char *, const char *, const char *, char **);
extern int ps_android_set_network_snapshot(const char *, char **);

// The Java side uses UTF-8 byte arrays, not JNI's modified UTF-8. Reject
// embedded NULs so C strings cannot silently change the reviewed input.
static char *argument(JNIEnv *env, jbyteArray input) {
    if (!input) return NULL;
    jsize n = (*env)->GetArrayLength(env, input);
    if (n < 0 || n > (1 << 20)) return NULL;
    char *s = malloc((size_t)n + 1);
    if (!s) return NULL;
    (*env)->GetByteArrayRegion(env, input, 0, n, (jbyte *)s);
    if ((*env)->ExceptionCheck(env) || memchr(s, 0, (size_t)n)) {
        free(s);
        return NULL;
    }
    s[n] = 0;
    return s;
}

static jbyteArray reply(JNIEnv *env, int failed, const char *message) {
    // Limit resultant allocations. Poll results may include both the raw
    // request and its summary, which can exceed the wire-frame limit.
    size_t n = strlen(message);
    if (n > (4 << 20)) {
        failed = 1;
        message = "Native response too large";
        n = strlen(message);
    }
    jbyteArray result = (*env)->NewByteArray(env, (jsize)n + 1);
    if (!result) return NULL;
    jbyte status = failed ? 1 : 0;
    (*env)->SetByteArrayRegion(env, result, 0, 1, &status);
    if (n) (*env)->SetByteArrayRegion(env, result, 1, (jsize)n, (const jbyte *)message);
    return result;
}

// Keep this dispatch in sync with Core.java. No private-key generation,
// generic signing, or private-envelope functions are exposed to Java.
JNIEXPORT jbyteArray JNICALL
Java_dev_transpire_pocketsigner_Core_nativeCall(JNIEnv *env, jclass clazz, jint op,
                                                jbyteArray arg1, jbyteArray arg2, jbyteArray arg3) {
    (void)clazz;
    char *a = NULL, *b = NULL, *c = NULL;
    char *out = NULL, *err = NULL;
    int status = 0;
    jbyteArray result = NULL;
    a = argument(env, arg1);
    if ((*env)->ExceptionCheck(env)) goto done;
    b = argument(env, arg2);
    if ((*env)->ExceptionCheck(env)) goto done;
    c = argument(env, arg3);
    if ((*env)->ExceptionCheck(env)) goto done;
    if (!a || !b || !c) {
        result = reply(env, 1, "Invalid native argument");
        goto done;
    }
    switch (op) {
    case 1: status = ps_init(a, b, &err); break;
    case 2: out = ps_android_register_p384(a, b, c, &err); if (!out) status = -1; break;
    case 3: out = ps_list_keys(&err); if (!out) status = -1; break;
    case 4: out = ps_pair(a, b, "", &err); if (!out) status = -1; break;
    case 5: out = ps_list_hosts(&err); if (!out) status = -1; break;
    case 6: status = ps_unpair_host(a, &err); break;
    case 7: status = ps_sync_keys(a, "", &err); break;
    case 8: out = ps_poll_pending(a, 5, &err); if (!out) status = -1; break;
    case 9: out = ps_android_prepare_certificate(a, b, c, &err); if (!out) status = -1; break;
    case 10: status = ps_android_approve_certificate(a, b, c, &err); break;
    case 11: status = ps_reject(a, b, "Rejected on Android", &err); break;
    case 12: status = ps_delete_key_metadata(a, &err); break;
    case 13: status = ps_android_set_network_snapshot(a, &err); break;
    default: status = -1; break;
    }
    result = reply(env, status != 0 || err != NULL,
                   err ? err : (status != 0 ? "Native operation failed" : (out ? out : "")));
done:
    if (out) ps_free_string(out);
    if (err) ps_free_string(err);
    free(a);
    free(b);
    free(c);
    return result;
}

// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

#ifndef POCKETSIGNER_H
#define POCKETSIGNER_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * PocketSignerCore C ABI for iOS (built via `go build -buildmode=c-archive`).
 *
 * Memory & error conventions:
 *   - Every non-NULL `char*` returned by a function OR written to `*err_out`
 *     is a heap-allocated NUL-terminated UTF-8 string owned by the caller.
 *     Free it with `ps_free_string` (which zeroes the buffer before freeing).
 *   - Functions returning `int` return 0 on success and -1 on error.
 *   - Functions returning `char*` return a JSON string on success and NULL on error.
 *   - Whenever `err_out != NULL`, `*err_out` is set to NULL on success and to
 *     a heap-allocated error message on failure.
 */

void ps_free_string(char* s);

/* Lifecycle */
int ps_init(const char* state_dir, const char* derp_map_url, char** err_out);

/* Keys */
char* ps_generate_key(const char* algo, const char* label, char** err_out);
char* ps_register_raw_public_key(const char* req_json, char** err_out);
int   ps_register_key_metadata(const char* key_info_json, char** err_out);
int   ps_delete_key_metadata(const char* key_id, char** err_out);
char* ps_rename_key(const char* key_id, const char* new_label, char** err_out);
char* ps_list_keys(char** err_out);

/* Hosts & Pairing */
char* ps_pair(const char* uri, const char* device_name, const char* apns_token, char** err_out);
char* ps_list_hosts(char** err_out);
int   ps_unpair_host(const char* host_id, char** err_out);
int   ps_sync_keys(const char* host_id, const char* apns_token, char** err_out);

/* Signing & Inspection */
char* ps_poll_pending(const char* host_id, int wait_seconds, char** err_out);
char* ps_prepare_swift_sign(const char* host_id, const char* req_id, char** err_out);
int   ps_approve_with_swift_signature(const char* host_id, const char* req_id, const char* sig_json, char** err_out);
int   ps_approve_with_key(
    const char* host_id,
    const char* req_id,
    const char* key_id,
    const uint8_t* private_envelope,
    int private_envelope_len,
    char** err_out);
int   ps_reject(const char* host_id, const char* req_id, const char* reason, char** err_out);
char* ps_inspect_payload(
    const uint8_t* to_sign,
    int to_sign_len,
    const char* algo,
    const char* fingerprint,
    char** err_out);

/* Paper Recovery KDF */
int   ps_argon2id_derive(
    const uint8_t* passphrase,
    int passphrase_len,
    const uint8_t* salt,
    int salt_len,
    uint32_t time_cost,
    uint32_t memory_kib,
    uint8_t threads,
    uint8_t* out_key,
    int out_key_len,
    char** err_out);

#ifdef __cplusplus
}
#endif

#endif /* POCKETSIGNER_H */

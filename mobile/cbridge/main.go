// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

//go:build cbridge

package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static void ps_zero_and_free(char* s) {
	if (s == NULL) {
		return;
	}
	volatile unsigned char* p = (volatile unsigned char*)s;
	size_t n = strlen(s);
	for (size_t i = 0; i < n; i++) {
		p[i] = 0;
	}
	free(s);
}
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/transpire-dev/pocket-signer/mobile"
)

func main() {}

func cToGoString(s *C.char) string {
	if s == nil {
		return ""
	}
	return C.GoString(s)
}

func copyCBytes(ptr *C.uint8_t, n C.int) ([]byte, error) {
	if n < 0 {
		return nil, fmt.Errorf("mobile cbridge: negative buffer length %d", int(n))
	}
	if n == 0 {
		return []byte{}, nil
	}
	if ptr == nil {
		return nil, errors.New("mobile cbridge: nil buffer with non-zero length")
	}
	return C.GoBytes(unsafe.Pointer(ptr), n), nil
}

func clearErr(errOut **C.char) {
	if errOut != nil {
		*errOut = nil
	}
}

func setErr(errOut **C.char, err error) {
	if errOut != nil && err != nil {
		*errOut = C.CString(err.Error())
	}
}

func returnStatus(err error, errOut **C.char) C.int {
	clearErr(errOut)
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return 0
}

func returnJSON(data []byte, err error, errOut **C.char) *C.char {
	clearErr(errOut)
	if err != nil {
		setErr(errOut, err)
		return nil
	}
	defer clear(data)
	return C.CString(string(data))
}

//export ps_free_string
func ps_free_string(s *C.char) {
	C.ps_zero_and_free(s)
}

//export ps_init
func ps_init(stateDir *C.char, derpMapURL *C.char, errOut **C.char) C.int {
	return returnStatus(mobile.Init(cToGoString(stateDir), cToGoString(derpMapURL)), errOut)
}

//export ps_generate_key
func ps_generate_key(algo *C.char, label *C.char, errOut **C.char) *C.char {
	data, err := mobile.GenerateKey(cToGoString(algo), cToGoString(label))
	return returnJSON(data, err, errOut)
}

//export ps_register_raw_public_key
func ps_register_raw_public_key(reqJSON *C.char, errOut **C.char) *C.char {
	data, err := mobile.RegisterRawPublicKey([]byte(cToGoString(reqJSON)))
	return returnJSON(data, err, errOut)
}

//export ps_register_key_metadata
func ps_register_key_metadata(keyInfoJSON *C.char, errOut **C.char) C.int {
	return returnStatus(mobile.RegisterKeyMetadata([]byte(cToGoString(keyInfoJSON))), errOut)
}

//export ps_delete_key_metadata
func ps_delete_key_metadata(keyID *C.char, errOut **C.char) C.int {
	return returnStatus(mobile.DeleteKeyMetadata(cToGoString(keyID)), errOut)
}

//export ps_rename_key
func ps_rename_key(keyID *C.char, newLabel *C.char, errOut **C.char) *C.char {
	data, err := mobile.RenameKey(cToGoString(keyID), cToGoString(newLabel))
	return returnJSON(data, err, errOut)
}

//export ps_list_keys
func ps_list_keys(errOut **C.char) *C.char {
	data, err := mobile.ListKeys()
	return returnJSON(data, err, errOut)
}

//export ps_pair
func ps_pair(uri *C.char, deviceName *C.char, apnsToken *C.char, errOut **C.char) *C.char {
	data, err := mobile.Pair(cToGoString(uri), cToGoString(deviceName), cToGoString(apnsToken))
	return returnJSON(data, err, errOut)
}

//export ps_list_hosts
func ps_list_hosts(errOut **C.char) *C.char {
	data, err := mobile.ListHosts()
	return returnJSON(data, err, errOut)
}

//export ps_unpair_host
func ps_unpair_host(hostID *C.char, errOut **C.char) C.int {
	return returnStatus(mobile.UnpairHost(cToGoString(hostID)), errOut)
}

//export ps_sync_keys
func ps_sync_keys(hostID *C.char, apnsToken *C.char, errOut **C.char) C.int {
	return returnStatus(mobile.SyncKeys(cToGoString(hostID), cToGoString(apnsToken)), errOut)
}

//export ps_poll_pending
func ps_poll_pending(hostID *C.char, waitSeconds C.int, errOut **C.char) *C.char {
	data, err := mobile.PollPending(cToGoString(hostID), int(waitSeconds))
	return returnJSON(data, err, errOut)
}

//export ps_prepare_swift_sign
func ps_prepare_swift_sign(hostID *C.char, reqID *C.char, errOut **C.char) *C.char {
	data, err := mobile.PrepareSwiftSign(cToGoString(hostID), cToGoString(reqID))
	return returnJSON(data, err, errOut)
}

//export ps_approve_with_swift_signature
func ps_approve_with_swift_signature(hostID *C.char, reqID *C.char, sigJSON *C.char, errOut **C.char) C.int {
	return returnStatus(mobile.ApproveWithSwiftSignature(cToGoString(hostID), cToGoString(reqID), []byte(cToGoString(sigJSON))), errOut)
}

//export ps_approve_with_key
func ps_approve_with_key(
	hostID *C.char,
	reqID *C.char,
	keyID *C.char,
	privateEnvelope *C.uint8_t,
	privateEnvelopeLen C.int,
	errOut **C.char,
) C.int {
	env, err := copyCBytes(privateEnvelope, privateEnvelopeLen)
	if err != nil {
		return returnStatus(err, errOut)
	}
	defer clear(env)
	return returnStatus(mobile.ApproveWithKey(cToGoString(hostID), cToGoString(reqID), cToGoString(keyID), env), errOut)
}

//export ps_reject
func ps_reject(hostID *C.char, reqID *C.char, reason *C.char, errOut **C.char) C.int {
	return returnStatus(mobile.Reject(cToGoString(hostID), cToGoString(reqID), cToGoString(reason)), errOut)
}

//export ps_inspect_payload
func ps_inspect_payload(
	toSign *C.uint8_t,
	toSignLen C.int,
	algo *C.char,
	fingerprint *C.char,
	errOut **C.char,
) *C.char {
	buf, err := copyCBytes(toSign, toSignLen)
	if err != nil {
		return returnJSON(nil, err, errOut)
	}
	data, err := mobile.InspectPayload(buf, cToGoString(algo), cToGoString(fingerprint))
	return returnJSON(data, err, errOut)
}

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
	"golang.org/x/crypto/argon2"
)

const (
	psrecMaxPassphraseLen = 4096
	psrecSaltLen          = 16
	psrecOutKeyLen        = 32
	psrecArgon2Time       = uint32(3)
	psrecArgon2MemoryKiB  = uint32(65536)
	psrecArgon2Threads    = uint8(4)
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

//export ps_argon2id_derive
func ps_argon2id_derive(
	passphrase *C.uint8_t,
	passphraseLen C.int,
	salt *C.uint8_t,
	saltLen C.int,
	timeCost C.uint32_t,
	memoryKiB C.uint32_t,
	threads C.uint8_t,
	outKey *C.uint8_t,
	outKeyLen C.int,
	errOut **C.char,
) C.int {
	var outSlice []byte
	if outKey != nil && outKeyLen > 0 {
		outSlice = unsafe.Slice((*byte)(unsafe.Pointer(outKey)), int(outKeyLen))
	}
	succeeded := false
	defer func() {
		if !succeeded && outSlice != nil {
			clear(outSlice)
		}
	}()

	if passphrase == nil || passphraseLen < 1 || passphraseLen > psrecMaxPassphraseLen {
		return returnStatus(fmt.Errorf("mobile cbridge: invalid passphrase length (must be 1..%d bytes)", psrecMaxPassphraseLen), errOut)
	}
	if salt == nil || saltLen != psrecSaltLen {
		return returnStatus(fmt.Errorf("mobile cbridge: invalid salt length (must be %d bytes)", psrecSaltLen), errOut)
	}
	if outKey == nil || outKeyLen != psrecOutKeyLen {
		return returnStatus(fmt.Errorf("mobile cbridge: invalid output key length (must be %d bytes)", psrecOutKeyLen), errOut)
	}
	if uint32(timeCost) != psrecArgon2Time || uint32(memoryKiB) != psrecArgon2MemoryKiB || uint8(threads) != psrecArgon2Threads {
		return returnStatus(fmt.Errorf(
			"mobile cbridge: unsupported argon2id parameters (time=%d memory_kib=%d threads=%d; require time=%d memory_kib=%d threads=%d)",
			uint32(timeCost), uint32(memoryKiB), uint8(threads),
			psrecArgon2Time, psrecArgon2MemoryKiB, psrecArgon2Threads,
		), errOut)
	}

	passBytes, err := copyCBytes(passphrase, passphraseLen)
	if err != nil {
		return returnStatus(err, errOut)
	}
	defer clear(passBytes)

	saltBytes, err := copyCBytes(salt, saltLen)
	if err != nil {
		return returnStatus(err, errOut)
	}
	defer clear(saltBytes)

	derived := argon2.IDKey(passBytes, saltBytes, uint32(timeCost), uint32(memoryKiB), uint8(threads), psrecOutKeyLen)
	defer clear(derived)
	if len(derived) != psrecOutKeyLen {
		return returnStatus(fmt.Errorf("mobile cbridge: unexpected argon2id output length %d", len(derived)), errOut)
	}
	copy(outSlice, derived)
	succeeded = true
	return returnStatus(nil, errOut)
}

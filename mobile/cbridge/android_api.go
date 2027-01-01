// Copyright 2027 Pocket Signer contributors
// SPDX-License-Identifier: Apache-2.0

//go:build android && cbridge

package main

// #include <stdlib.h>
import "C"

import "github.com/transpire-dev/pocket-signer/mobile"

//export ps_android_register_p384
func ps_android_register_p384(keyID, principal, sec1B64 *C.char, errOut **C.char) *C.char {
	data, err := mobile.RegisterAndroidP384(cToGoString(keyID), cToGoString(principal), cToGoString(sec1B64))
	return returnJSON(data, err, errOut)
}

//export ps_android_prepare_certificate
func ps_android_prepare_certificate(hostID, reqID, principal *C.char, errOut **C.char) *C.char {
	data, err := mobile.PrepareAndroidCertificate(cToGoString(hostID), cToGoString(reqID), cToGoString(principal))
	return returnJSON(data, err, errOut)
}

//export ps_android_approve_certificate
func ps_android_approve_certificate(hostID, reqID, decisionJSON *C.char, errOut **C.char) C.int {
	return returnStatus(mobile.ApproveAndroidCertificate(cToGoString(hostID), cToGoString(reqID), []byte(cToGoString(decisionJSON))), errOut)
}

//export ps_android_set_network_snapshot
func ps_android_set_network_snapshot(snapshotJSON *C.char, errOut **C.char) C.int {
	return returnStatus(mobile.SetAndroidNetworkSnapshot([]byte(cToGoString(snapshotJSON))), errOut)
}

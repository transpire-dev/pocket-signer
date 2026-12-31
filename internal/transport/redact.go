// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
)

// logPrefixLen is how much of a tailcat address may appear in a log line.
const logPrefixLen = 12

// verboseLine matches tailscale's verbose-log markers ("[v1]", "[v2]"), which
// may follow a component prefix such as "wg: ".
var verboseLine = regexp.MustCompile(`(^|\s)\[v[12]\]`)

// udpBufferWarning matches magicsock's warning that it could not force-set
// its UDP socket buffers without CAP_NET_ADMIN.
var udpBufferWarning = regexp.MustCompile(`^magicsock: \[warning\] failed to force-set UDP (read|write) buffer size`)

// keyToken matches the node keys, disco keys, and pre-shared keys tailcat logs.
var keyToken = regexp.MustCompile(`\b(nodekey|discokey|psk):([0-9a-fA-F]{4})[0-9a-fA-F]*`)

// tailcatAddrToken matches standalone tailcat addresses ("tc" followed by a
// long base64url CBOR payload) even when the caller does not know the address.
// Typical tailcat addresses are 130+ characters; the 40-char floor avoids
// matching ordinary identifiers such as "tcp" or "tcptest".
var tailcatAddrToken = regexp.MustCompile(`\btc[A-Za-z0-9_-]{40,}`)

// filterTailcatLog drops verbose chatter, UDP buffer warnings, and NetworkMap
// dumps from tailcat's library logging, and redacts addresses and key tokens
// from everything else.
func filterTailcatLog(msg, addr string) (string, bool) {
	if verboseLine.MatchString(msg) || udpBufferWarning.MatchString(msg) || strings.HasPrefix(strings.TrimSpace(msg), "NetworkMap:") {
		return "", false
	}
	return Redact(msg, addr), true
}

// Redact shortens tailcat addresses (keeping at most 12 characters + "…") and
// all nodekey:, discokey:, and psk: tokens (keeping 4 hex characters + "…").
func Redact(msg, addr string) string {
	if addr != "" && len(addr) > logPrefixLen {
		msg = strings.ReplaceAll(msg, addr, addr[:logPrefixLen]+"…")
	}
	msg = tailcatAddrToken.ReplaceAllStringFunc(msg, func(match string) string {
		return match[:logPrefixLen] + "…"
	})
	return keyToken.ReplaceAllString(msg, "$1:$2…")
}

// RefuseDebugAddr returns an error when TS_DEBUG_ADDR is set, because tailcat
// then prints full connection info including the pre-shared key via log.Printf,
// bypassing our redacting logger.
func RefuseDebugAddr() error {
	if os.Getenv("TS_DEBUG_ADDR") != "" {
		return errors.New("TS_DEBUG_ADDR is set; tailcat would log the full address and pre-shared key. Unset it")
	}
	return nil
}

// redactingLogf returns a tailcat Logf callback that filters and redacts lines
// using the address currently stored in secret. When w is nil, kept lines go
// to the standard logger.
func redactingLogf(secret *atomic.Value, w io.Writer) func(format string, args ...any) {
	var mu sync.Mutex
	return func(format string, args ...any) {
		a, _ := secret.Load().(string)
		msg, ok := filterTailcatLog(fmt.Sprintf(format, args...), a)
		if !ok {
			return
		}
		if w == nil {
			log.Print(msg)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintln(w, strings.TrimRight(msg, "\n"))
	}
}

// clientLogf returns a tailcat Logf callback for clients. A nil w discards all
// library chatter; otherwise kept lines are redacted and written to w.
func clientLogf(addr string, w io.Writer) func(format string, args ...any) {
	if w == nil {
		return func(string, ...any) {}
	}
	var mu sync.Mutex
	return func(format string, args ...any) {
		msg, ok := filterTailcatLog(fmt.Sprintf(format, args...), addr)
		if !ok {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintln(w, strings.TrimRight(msg, "\n"))
	}
}

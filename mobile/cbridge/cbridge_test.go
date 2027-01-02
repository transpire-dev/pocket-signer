// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

//go:build cbridge

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/mobile"
	"golang.org/x/crypto/argon2"
)

func cHarnessCompileArgs(goos, includeDir, cSrc, archivePath, cBin string) (string, []string, bool) {
	base := []string{"-Wall", "-Wextra", "-Werror", "-I", includeDir, cSrc, archivePath}
	switch goos {
	case "darwin":
		return "clang", append(base,
			"-framework", "CoreFoundation",
			"-framework", "Security",
			"-framework", "SystemConfiguration",
			"-lresolv",
			"-o", cBin,
		), true
	case "linux":
		compiler := os.Getenv("CC")
		if compiler == "" {
			compiler = "cc"
		}
		return compiler, append(base, "-lpthread", "-lm", "-o", cBin), true
	default:
		return "", nil, false
	}
}

func TestCHarnessCompileArgs(t *testing.T) {
	t.Run("darwin", func(t *testing.T) {
		compiler, args, ok := cHarnessCompileArgs("darwin", "include", "/tmp/h.c", "/tmp/lib.a", "/tmp/h")
		if !ok {
			t.Fatal("expected darwin to be supported")
		}
		if compiler != "clang" {
			t.Fatalf("compiler = %q, want clang", compiler)
		}
		for _, want := range []string{"-Wall", "-Wextra", "-Werror", "-I", "include", "/tmp/h.c", "/tmp/lib.a", "-framework", "CoreFoundation", "Security", "SystemConfiguration", "-lresolv", "-o", "/tmp/h"} {
			if !slices.Contains(args, want) {
				t.Errorf("darwin args %v missing %q", args, want)
			}
		}
	})

	t.Run("linux_default_cc", func(t *testing.T) {
		t.Setenv("CC", "")
		compiler, args, ok := cHarnessCompileArgs("linux", "include", "/tmp/h.c", "/tmp/lib.a", "/tmp/h")
		if !ok {
			t.Fatal("expected linux to be supported")
		}
		if compiler != "cc" {
			t.Fatalf("compiler = %q, want cc", compiler)
		}
		for _, want := range []string{"-Wall", "-Wextra", "-Werror", "-I", "include", "/tmp/h.c", "/tmp/lib.a", "-lpthread", "-lm", "-o", "/tmp/h"} {
			if !slices.Contains(args, want) {
				t.Errorf("linux args %v missing %q", args, want)
			}
		}
		if slices.Contains(args, "-framework") {
			t.Errorf("linux args %v should not include -framework", args)
		}
	})

	t.Run("linux_respects_CC", func(t *testing.T) {
		t.Setenv("CC", "gcc-14")
		compiler, _, ok := cHarnessCompileArgs("linux", "include", "/tmp/h.c", "/tmp/lib.a", "/tmp/h")
		if !ok {
			t.Fatal("expected linux to be supported")
		}
		if compiler != "gcc-14" {
			t.Fatalf("compiler = %q, want gcc-14", compiler)
		}
	})

	t.Run("unsupported_os", func(t *testing.T) {
		_, _, ok := cHarnessCompileArgs("windows", "include", "/tmp/h.c", "/tmp/lib.a", "/tmp/h")
		if ok {
			t.Fatal("expected windows to be unsupported")
		}
	})
}

func TestCBridgeArchiveAndHeaderABI(t *testing.T) {
	tmp := t.TempDir()
	archivePath := filepath.Join(tmp, "libpocketsigner.a")
	cSrc := filepath.Join(tmp, "harness.c")
	cBin := filepath.Join(tmp, "harness")
	stateDir := filepath.Join(tmp, "state")

	compiler, ccArgs, supported := cHarnessCompileArgs(runtime.GOOS, "include", cSrc, archivePath, cBin)
	if !supported {
		t.Skipf("C archive harness test unsupported on %s", runtime.GOOS)
	}

	buildCmd := exec.Command("go", "build",
		"-buildmode=c-archive",
		"-tags", "cbridge,ts_omit_ssh,ts_omit_dbus,ts_omit_c2n",
		"-o", archivePath,
		".",
	)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build -buildmode=c-archive failed: %v\n%s", err, out)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	sec1, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("PublicKey.Bytes: %v", err)
	}
	regReqJSON, err := json.Marshal(mobile.RegisterRawPublicKeyRequest{
		Algorithm:    crypto.AlgoP384,
		Label:        "C Harness P384",
		ECDSASEC1B64: base64.StdEncoding.EncodeToString(sec1),
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}
	wantArgon2 := argon2.IDKey([]byte("correct horse battery staple"), salt, 3, 65536, 4, 32)
	wantArgon2Hex := hex.EncodeToString(wantArgon2)

	program := `#include "pocketsigner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char* msg, char* err) {
	fprintf(stderr, "FAIL: %s: %s\n", msg, err ? err : "(null)");
	ps_free_string(err);
	exit(1);
}

static int parse_hex_byte(const char* s) {
	unsigned int v = 0;
	if (sscanf(s, "%2x", &v) != 1) {
		return -1;
	}
	return (int)v;
}

static void assert_all_zero(const uint8_t* buf, size_t n, const char* label) {
	for (size_t i = 0; i < n; i++) {
		if (buf[i] != 0) {
			fprintf(stderr, "FAIL: %s did not zero out_key[%zu] = 0x%02x\n", label, i, buf[i]);
			exit(1);
		}
	}
}

static void check_argon2_error(
	const char* label,
	const uint8_t* pass, int pass_len,
	const uint8_t* salt, int salt_len,
	uint32_t time_cost, uint32_t memory_kib, uint8_t threads,
	int out_len
) {
	uint8_t out[48];
	memset(out, 0xAA, sizeof(out));
	char* err = NULL;
	int rc = ps_argon2id_derive(pass, pass_len, salt, salt_len, time_cost, memory_kib, threads, out, out_len, &err);
	if (rc != -1 || err == NULL) {
		fprintf(stderr, "FAIL: %s: rc=%d err=%s, want rc=-1 and non-NULL err\n", label, rc, err ? err : "(null)");
		ps_free_string(err);
		exit(1);
	}
	if (strstr(err, "correct horse battery staple") != NULL) {
		fprintf(stderr, "FAIL: %s leaked passphrase in error message\n", label);
		ps_free_string(err);
		exit(1);
	}
	if (out_len > 0) {
		assert_all_zero(out, (size_t)out_len, label);
		for (size_t i = (size_t)out_len; i < sizeof(out); i++) {
			if (out[i] != 0xAA) {
				fprintf(stderr, "FAIL: %s wrote past out_key_len at byte %zu\n", label, i);
				ps_free_string(err);
				exit(1);
			}
		}
	}
	ps_free_string(err);
}

int main(int argc, char** argv) {
	if (argc != 4) {
		fprintf(stderr, "usage: harness <state_dir> <reg_req_json> <want_argon2_hex>\n");
		return 2;
	}
	const char* state_dir = argv[1];
	const char* reg_req_json = argv[2];
	const char* want_argon2_hex = argv[3];
	char* err = NULL;

	/* ps_free_string(NULL) must be a safe no-op. */
	ps_free_string(NULL);

	/* Pure inspect works before ps_init. */
	const uint8_t raw[] = "arbitrary-raw-payload";
	char* summary = ps_inspect_payload(raw, (int)(sizeof(raw) - 1), "ecdsa-sha2-nistp384", "SHA256:test", &err);
	if (!summary || err != NULL) die("ps_inspect_payload", err);
	if (strstr(summary, "\"kind\":\"unknown_raw\"") == NULL) {
		fprintf(stderr, "FAIL: unexpected summary: %s\n", summary);
		return 1;
	}
	ps_free_string(summary);

	/* Negative length fails cleanly with err_out populated. */
	char* bad = ps_inspect_payload(NULL, -1, "ecdsa-sha2-nistp384", "SHA256:test", &err);
	if (bad != NULL || err == NULL) {
		fprintf(stderr, "FAIL: negative len did not fail cleanly\n");
		return 1;
	}
	ps_free_string(err);
	err = NULL;

	if (ps_init(state_dir, "", &err) != 0) die("ps_init", err);

	char* gen = ps_generate_key("ssh-mldsa44-ed25519", "C Harness PQ", &err);
	if (!gen || err != NULL) die("ps_generate_key", err);
	if (strstr(gen, "\"private_envelope_b64\"") == NULL) {
		fprintf(stderr, "FAIL: generate_key missing private_envelope_b64\n");
		return 1;
	}
	ps_free_string(gen);

	char* reg = ps_register_raw_public_key(reg_req_json, &err);
	if (!reg || err != NULL) die("ps_register_raw_public_key", err);
	if (strstr(reg, "\"ecdsa-sha2-nistp384\"") == NULL) {
		fprintf(stderr, "FAIL: register_raw_public_key unexpected output: %s\n", reg);
		return 1;
	}

	/* Extract registered key id and exercise ps_rename_key. */
	const char* id_prefix = strstr(reg, "\"id\":\"");
	if (!id_prefix) {
		fprintf(stderr, "FAIL: register_raw_public_key missing id field: %s\n", reg);
		return 1;
	}
	id_prefix += 6;
	const char* id_end = strchr(id_prefix, '"');
	if (!id_end || (size_t)(id_end - id_prefix) >= 64) {
		fprintf(stderr, "FAIL: malformed id field: %s\n", reg);
		return 1;
	}
	char key_id[64];
	memcpy(key_id, id_prefix, (size_t)(id_end - id_prefix));
	key_id[id_end - id_prefix] = '\0';
	ps_free_string(reg);

	char* renamed = ps_rename_key(key_id, "C Harness Renamed", &err);
	if (!renamed || err != NULL) die("ps_rename_key", err);
	if (strstr(renamed, "C Harness Renamed") == NULL) {
		fprintf(stderr, "FAIL: ps_rename_key unexpected output: %s\n", renamed);
		return 1;
	}
	ps_free_string(renamed);

	char* bad_rename = ps_rename_key(key_id, "bad\nlabel", &err);
	if (bad_rename != NULL || err == NULL) {
		fprintf(stderr, "FAIL: ps_rename_key accepted newline label\n");
		return 1;
	}
	ps_free_string(err);
	err = NULL;

	char* keys = ps_list_keys(&err);
	if (!keys || err != NULL) die("ps_list_keys", err);
	if (strstr(keys, "C Harness PQ") == NULL || strstr(keys, "C Harness Renamed") == NULL) {
		fprintf(stderr, "FAIL: list_keys missing keys: %s\n", keys);
		return 1;
	}
	ps_free_string(keys);

	char* hosts = ps_list_hosts(&err);
	if (!hosts || err != NULL) die("ps_list_hosts", err);
	if (strcmp(hosts, "[]") != 0) {
		fprintf(stderr, "FAIL: list_hosts = %s, want []\n", hosts);
		return 1;
	}
	ps_free_string(hosts);

	/* Pure ps_argon2id_derive tests (valid + invalid parameters). */
	const uint8_t pass[] = "correct horse battery staple";
	const int pass_len = (int)(sizeof(pass) - 1);
	uint8_t salt[16];
	for (int i = 0; i < 16; i++) {
		salt[i] = (uint8_t)i;
	}
	if (strlen(want_argon2_hex) != 64) {
		fprintf(stderr, "FAIL: want_argon2_hex length = %zu, want 64\n", strlen(want_argon2_hex));
		return 1;
	}
	uint8_t want_key[32];
	for (size_t i = 0; i < 32; i++) {
		int b = parse_hex_byte(want_argon2_hex + 2 * i);
		if (b < 0) {
			fprintf(stderr, "FAIL: invalid hex in want_argon2_hex at %zu\n", i);
			return 1;
		}
		want_key[i] = (uint8_t)b;
	}

	uint8_t derived[32];
	memset(derived, 0xAA, sizeof(derived));
	if (ps_argon2id_derive(pass, pass_len, salt, 16, 3, 65536, 4, derived, 32, &err) != 0 || err != NULL) {
		die("ps_argon2id_derive valid", err);
	}
	if (memcmp(derived, want_key, 32) != 0) {
		fprintf(stderr, "FAIL: ps_argon2id_derive output mismatch\n");
		return 1;
	}

	uint8_t long_pass[4097];
	memset(long_pass, 'a', sizeof(long_pass));
	check_argon2_error("null passphrase", NULL, 16, salt, 16, 3, 65536, 4, 32);
	check_argon2_error("empty passphrase", pass, 0, salt, 16, 3, 65536, 4, 32);
	check_argon2_error("oversized passphrase", long_pass, 4097, salt, 16, 3, 65536, 4, 32);
	check_argon2_error("null salt", pass, pass_len, NULL, 16, 3, 65536, 4, 32);
	check_argon2_error("short salt", pass, pass_len, salt, 15, 3, 65536, 4, 32);
	check_argon2_error("long salt", pass, pass_len, salt, 17, 3, 65536, 4, 32);
	check_argon2_error("short out_key", pass, pass_len, salt, 16, 3, 65536, 4, 31);
	check_argon2_error("long out_key", pass, pass_len, salt, 16, 3, 65536, 4, 33);
	check_argon2_error("wrong time_cost", pass, pass_len, salt, 16, 2, 65536, 4, 32);
	check_argon2_error("wrong memory_kib", pass, pass_len, salt, 16, 3, 32768, 4, 32);
	check_argon2_error("wrong threads", pass, pass_len, salt, 16, 3, 65536, 1, 32);

	if (ps_argon2id_derive(pass, pass_len, salt, 16, 3, 65536, 4, NULL, 32, &err) != -1 || err == NULL) {
		fprintf(stderr, "FAIL: null out_key did not fail cleanly\n");
		ps_free_string(err);
		return 1;
	}
	ps_free_string(err);

	return 0;
}
`
	if err := os.WriteFile(cSrc, []byte(program), 0o600); err != nil {
		t.Fatalf("write harness.c: %v", err)
	}

	ccCmd := exec.Command(compiler, ccArgs...)
	if out, err := ccCmd.CombinedOutput(); err != nil {
		t.Fatalf("%s harness failed: %v\n%s", compiler, err, out)
	}

	runCmd := exec.Command(cBin, stateDir, string(regReqJSON), wantArgon2Hex)
	if out, err := runCmd.CombinedOutput(); err != nil {
		t.Fatalf("C harness failed: %v\n%s", err, out)
	}
}

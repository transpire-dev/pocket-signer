// Copyright 2027 Gavin Carothers
// SPDX-License-Identifier: Apache-2.0

//go:build cbridge

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/transpire-dev/pocket-signer/internal/crypto"
	"github.com/transpire-dev/pocket-signer/mobile"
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

	program := `#include "pocketsigner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(const char* msg, char* err) {
	fprintf(stderr, "FAIL: %s: %s\n", msg, err ? err : "(null)");
	ps_free_string(err);
	exit(1);
}

int main(int argc, char** argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: harness <state_dir> <reg_req_json>\n");
		return 2;
	}
	const char* state_dir = argv[1];
	const char* reg_req_json = argv[2];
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

	runCmd := exec.Command(cBin, stateDir, string(regReqJSON))
	if out, err := runCmd.CombinedOutput(); err != nil {
		t.Fatalf("C harness failed: %v\n%s", err, out)
	}
}

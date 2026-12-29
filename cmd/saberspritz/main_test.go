package main

import (
	"bytes"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	ss "github.com/trafalmuffti/saberspritz"
)

func TestDeriveKey(t *testing.T) {
	k1 := deriveKey("correct horse battery staple")
	if len(k1) != 32 {
		t.Fatalf("derived key length %d, want 32", len(k1))
	}
	if !bytes.Equal(k1, deriveKey("correct horse battery staple")) {
		t.Fatal("deriveKey is not deterministic")
	}
	if bytes.Equal(k1, deriveKey("correct horse battery stalpe")) {
		t.Fatal("neighbouring passphrases derived the same key")
	}
	if _, err := ss.New(k1); err != nil {
		t.Fatalf("derived key rejected by New: %v", err)
	}
}

func TestLoadKeyFileHexAndRaw(t *testing.T) {
	dir := t.TempDir()
	key, _ := ss.NewKey()

	hexFile := filepath.Join(dir, "key.hex")
	if err := os.WriteFile(hexFile, []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := loadKey(hexFile)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("hex keyfile: %x, %v", got, err)
	}

	rawFile := filepath.Join(dir, "key.raw")
	if err := os.WriteFile(rawFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = loadKey(rawFile)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("raw keyfile: %x, %v", got, err)
	}

	if _, err := loadKey(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing keyfile accepted")
	}
}

func TestLoadKeyFromEnv(t *testing.T) {
	t.Setenv("SABERSPRITZ_PASSPHRASE", "env passphrase")
	got, err := loadKey("")
	if err != nil || !bytes.Equal(got, deriveKey("env passphrase")) {
		t.Fatalf("env key: %v", err)
	}
	t.Setenv("SABERSPRITZ_PASSPHRASE", "")
	if _, err := loadKey(""); err == nil {
		t.Fatal("empty passphrase env accepted as a key source")
	}
}

// End to end through the actual command functions: keygen to a
// file, encrypt a file, decrypt it, compare; then tamper and
// expect failure with no output file written.
func TestCommandRoundTripAndTamper(t *testing.T) {
	dir := t.TempDir()
	keyFile := filepath.Join(dir, "key.hex")
	plainFile := filepath.Join(dir, "plain.txt")
	ctFile := filepath.Join(dir, "msg.cssp")
	outFile := filepath.Join(dir, "out.txt")

	if err := cmdKeygen([]string{"-out", keyFile}); err != nil {
		t.Fatal(err)
	}
	want := []byte("files, but authenticated this time")
	if err := os.WriteFile(plainFile, want, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cmdCrypt([]string{"-keyfile", keyFile, "-in", plainFile, "-out", ctFile, "-aad", "v1"}, true); err != nil {
		t.Fatal(err)
	}
	if err := cmdCrypt([]string{"-keyfile", keyFile, "-in", ctFile, "-out", outFile, "-aad", "v1"}, false); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(outFile)
	if !bytes.Equal(got, want) {
		t.Fatalf("round trip = %q, want %q", got, want)
	}
	// Wrong AAD.
	if err := cmdCrypt([]string{"-keyfile", keyFile, "-in", ctFile, "-out", outFile, "-aad", "v2"}, false); err == nil {
		t.Fatal("decrypt with wrong AAD succeeded")
	}
	// Tampered ciphertext.
	blob, _ := os.ReadFile(ctFile)
	blob[len(blob)-1] ^= 1
	if err := os.WriteFile(ctFile, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	badOut := filepath.Join(dir, "bad.txt")
	if err := cmdCrypt([]string{"-keyfile", keyFile, "-in", ctFile, "-out", badOut, "-aad", "v1"}, false); err == nil {
		t.Fatal("decrypt of tampered file succeeded")
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatal("tampered decrypt left an output file behind")
	}
}

func TestHashCommandErrors(t *testing.T) {
	if err := cmdHash([]string{"-in", filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Fatal("hash of a missing file succeeded")
	}
	// Out-of-range lengths are rejected with an error, not
	// allowed through to Hash's panic.
	for _, n := range []string{"0", "256", "-1"} {
		if err := cmdHash([]string{"-len", n, "-in", os.DevNull}); err == nil {
			t.Fatalf("hash -len %s accepted", n)
		}
	}
}

// Command saberspritz is the CipherSaber-style file tool for the
// SaberSpritz AEAD: it encrypts and decrypts whole files (or
// stdin/stdout) in the self-delimiting format
//
//	nonce (10 bytes) || ciphertext || tag (16 bytes)
//
// Usage:
//
//	saberspritz keygen [-out keyfile]
//	saberspritz encrypt [-in f] [-out f] [-aad s] -keyfile f
//	saberspritz decrypt [-in f] [-out f] [-aad s] -keyfile f
//	saberspritz hash    [-in f]
//
// Instead of -keyfile, set SABERSPRITZ_PASSPHRASE in the
// environment; the key is then derived from the passphrase with
// Spritz itself (see deriveKey). A passphrase given on the command
// line would be visible to other processes, so there is
// deliberately no -pass flag.
//
// Files are read into memory whole — inherent to this AEAD
// construction, which must authenticate before releasing any
// plaintext — so this tool is for modest files, not disk images.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	ss "github.com/trafalmuffti/saberspritz"
	"github.com/trafalmuffti/saberspritz/spritz"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "encrypt", "seal":
		err = cmdCrypt(os.Args[2:], true)
	case "decrypt", "open":
		err = cmdCrypt(os.Args[2:], false)
	case "hash":
		err = cmdHash(os.Args[2:])
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "saberspritz: unknown command %q\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
  saberspritz keygen [-out keyfile]
  saberspritz encrypt [-in f] [-out f] [-aad s] -keyfile f
  saberspritz decrypt [-in f] [-out f] [-aad s] -keyfile f
  saberspritz hash [-in f]
key source: -keyfile, or SABERSPRITZ_PASSPHRASE in the environment
`)
}

func readInput(path string) ([]byte, error) {
	if path == "" || path == "-" {
		return io.ReadAll(os.Stdin)
	}
	return os.ReadFile(path)
}

func writeOutput(path string, data []byte) error {
	if path == "" || path == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// loadKey resolves the key from -keyfile or the environment.
// A key file may hold raw key bytes or hex text (as keygen
// writes); hex wins if the trimmed contents are valid hex of a
// plausible key length.
func loadKey(keyfile string) ([]byte, error) {
	if keyfile != "" {
		raw, err := os.ReadFile(keyfile)
		if err != nil {
			return nil, err
		}
		if trimmed := strings.TrimSpace(string(raw)); len(trimmed) >= 2*ss.MinKeySize && len(trimmed)%2 == 0 {
			if decoded, err := hex.DecodeString(trimmed); err == nil {
				return decoded, nil
			}
		}
		return raw, nil
	}
	if pass, ok := os.LookupEnv("SABERSPRITZ_PASSPHRASE"); ok && pass != "" {
		return deriveKey(pass), nil
	}
	return nil, fmt.Errorf("no key: use -keyfile or set SABERSPRITZ_PASSPHRASE")
}

// deriveKey stretches a passphrase into a 32-byte key with
// Spritz itself: a MAC keyed by a fixed domain-separation label.
// This is a study-grade KDF, not a password hash — it has no
// work factor. For a passphrase an attacker can guess offline,
// no AEAD downstream of it will save you; prefer keygen.
func deriveKey(passphrase string) []byte {
	return spritz.MAC(32,
		[]byte("SaberSpritz passphrase KDF v1"),
		[]byte(passphrase))
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "write the hex key to this file (0600) instead of stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := ss.NewKey()
	if err != nil {
		return err
	}
	text := hex.EncodeToString(key) + "\n"
	if *out == "" {
		fmt.Print(text)
		return nil
	}
	return os.WriteFile(*out, []byte(text), 0o600)
}

func cmdCrypt(args []string, encrypt bool) error {
	name := "decrypt"
	if encrypt {
		name = "encrypt"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	in := fs.String("in", "", "input file (default stdin)")
	out := fs.String("out", "", "output file (default stdout)")
	aad := fs.String("aad", "", "associated data (authenticated, not encrypted)")
	keyfile := fs.String("keyfile", "", "file holding the key (raw or hex)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := loadKey(*keyfile)
	if err != nil {
		return err
	}
	a, err := ss.New(key)
	if err != nil {
		return err
	}
	data, err := readInput(*in)
	if err != nil {
		return err
	}
	var result []byte
	if encrypt {
		result, err = a.Encrypt(data, []byte(*aad))
	} else {
		// Open authenticates before returning anything, so a
		// forged file produces no output at all.
		result, err = a.Decrypt(data, []byte(*aad))
	}
	if err != nil {
		return err
	}
	return writeOutput(*out, result)
}

func cmdHash(args []string) error {
	fs := flag.NewFlagSet("hash", flag.ContinueOnError)
	in := fs.String("in", "", "input file (default stdin)")
	outLen := fs.Int("len", 32, "digest length in bytes (1..255)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *outLen < 1 || *outLen > 255 {
		return fmt.Errorf("hash -len must be in [1, 255], got %d", *outLen)
	}
	data, err := readInput(*in)
	if err != nil {
		return err
	}
	fmt.Println(hex.EncodeToString(spritz.Hash(*outLen, data)))
	return nil
}

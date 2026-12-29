package saberspritz

import (
	"bytes"
	"testing"
)

// Fuzz targets. Run them with, e.g.:
//
//	go test -fuzz=FuzzOpenAcceptsOnlyAuthentic -fuzztime=60s .
//
// The seed corpus runs as ordinary unit tests under `go test`.

func FuzzSealOpenRoundTrip(f *testing.F) {
	f.Add([]byte("hello"), []byte("aad"), byte(3))
	f.Add([]byte{}, []byte{}, byte(0))
	f.Add(bytes.Repeat([]byte("x"), 300), []byte("header"), byte(200))
	f.Fuzz(func(t *testing.T, msg, aad []byte, keyByte byte) {
		key := bytes.Repeat([]byte{keyByte}, 32)
		a, err := New(key)
		if err != nil {
			t.Fatal(err)
		}
		blob, err := a.Encrypt(msg, aad)
		if err != nil {
			t.Fatal(err)
		}
		pt, err := a.Decrypt(blob, aad)
		if err != nil {
			t.Fatalf("Decrypt(Encrypt(msg)) failed: %v", err)
		}
		if !bytes.Equal(pt, msg) {
			t.Fatal("round trip mismatch")
		}
	})
}

// The security property, stated as a fuzz invariant: take a
// genuine ciphertext, mutate it in a fuzzer-chosen way, and
// Open must either reject it or return exactly the plaintext
// that was sealed — never a different plaintext with no error.
// (A mutation that changes nothing, e.g. flipping a bit twice
// via the position arithmetic, is of course still authentic.)
func FuzzOpenAcceptsOnlyAuthentic(f *testing.F) {
	f.Add([]byte("attack at dawn"), 7, byte(0xff))
	f.Add([]byte(""), 0, byte(0x01))
	f.Add(bytes.Repeat([]byte("B"), 100), 55, byte(0x10))
	f.Fuzz(func(t *testing.T, msg []byte, pos int, mask byte) {
		a, _ := New(bytes.Repeat([]byte{0x42}, 32))
		nonce := []byte("unique-iv!")
		ct := a.Seal(nil, nonce, msg, []byte("aad"))
		if len(ct) == 0 || mask == 0 {
			return
		}
		mut := append([]byte(nil), ct...)
		p := pos % len(mut) // pos is fuzzer-controlled and may be negative
		if p < 0 {
			p += len(mut)
		}
		mut[p] ^= mask
		pt, err := a.Open(nil, nonce, mut, []byte("aad"))
		if err == nil && !bytes.Equal(pt, msg) {
			t.Fatalf("mutated ciphertext accepted with wrong plaintext\nin:  %q\nout: %q", msg, pt)
		}
	})
}

// Arbitrary bytes fed to Decrypt/Open must produce errors, not
// panics, and never a successful result for a blob this key did
// not produce (up to the negligible chance of a valid tag on
// random data, which the fuzzer will not find).
func FuzzDecryptArbitraryInput(f *testing.F) {
	f.Add([]byte("short"))
	f.Add(make([]byte, NonceSize+TagSize))
	f.Add(bytes.Repeat([]byte{0xAB}, 200))
	f.Fuzz(func(t *testing.T, blob []byte) {
		a, _ := New(bytes.Repeat([]byte{0x07}, 32))
		if pt, err := a.Decrypt(blob, nil); err == nil {
			t.Fatalf("arbitrary blob %x decrypted to %x", blob, pt)
		}
	})
}

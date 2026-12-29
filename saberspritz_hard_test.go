package saberspritz

import (
	"bytes"
	"errors"
	"testing"
)

// The tests in this file go past "flip a bit, expect failure".
// They flip every bit, truncate and extend at every length,
// reorder the ciphertext, probe the sponge's internal boundary
// (a Shuffle fires every 128 absorbed nibbles = 64 bytes, and
// the AEAD's field layout shifts that boundary), and check that
// a failed Open releases nothing — not even into a caller
// supplied destination buffer.

var hardNonce = []byte("unique-iv!")

func flipBit(b []byte, bit int) []byte {
	c := append([]byte(nil), b...)
	c[bit/8] ^= 1 << (bit % 8)
	return c
}

// Every single-bit change to the ciphertext-or-tag, to the
// nonce, or to the associated data must be rejected. No
// sampling: all of them.
func TestEverySingleBitFlipFails(t *testing.T) {
	a := testAEAD(t)
	msg := []byte("twenty-four bytes of data!") // 26 bytes
	aad := []byte("hdr")
	ct := a.Seal(nil, hardNonce, msg, aad)

	for bit := 0; bit < len(ct)*8; bit++ {
		if _, err := a.Open(nil, hardNonce, flipBit(ct, bit), aad); !errors.Is(err, ErrAuth) {
			t.Fatalf("ciphertext bit %d: err = %v, want ErrAuth", bit, err)
		}
	}
	for bit := 0; bit < len(hardNonce)*8; bit++ {
		if _, err := a.Open(nil, flipBit(hardNonce, bit), ct, aad); !errors.Is(err, ErrAuth) {
			t.Fatalf("nonce bit %d: err = %v, want ErrAuth", bit, err)
		}
	}
	for bit := 0; bit < len(aad)*8; bit++ {
		if _, err := a.Open(nil, hardNonce, ct, flipBit(aad, bit)); !errors.Is(err, ErrAuth) {
			t.Fatalf("aad bit %d: err = %v, want ErrAuth", bit, err)
		}
	}
	// And in the self-delimiting form, every bit of the stored
	// nonce as it sits in the blob.
	blob, err := a.Encrypt(msg, aad)
	if err != nil {
		t.Fatal(err)
	}
	for bit := 0; bit < NonceSize*8; bit++ {
		if _, err := a.Decrypt(flipBit(blob, bit), aad); !errors.Is(err, ErrAuth) {
			t.Fatalf("blob nonce bit %d: err = %v, want ErrAuth", bit, err)
		}
	}
}

// Every truncation must fail, and so must extending the message
// (an appended byte shifts what Open takes to be the tag, and
// lengthens the body that gets absorbed).
func TestEveryTruncationAndExtensionFails(t *testing.T) {
	a := testAEAD(t)
	ct := a.Seal(nil, hardNonce, []byte("some plaintext of note"), []byte("aad"))
	for n := 0; n < len(ct); n++ {
		if _, err := a.Open(nil, hardNonce, ct[:n], []byte("aad")); err == nil {
			t.Fatalf("truncation to %d bytes was accepted", n)
		}
	}
	for _, extra := range [][]byte{{0x00}, {0xff}, []byte("extra"), bytes.Repeat([]byte{0}, TagSize)} {
		ext := append(append([]byte(nil), ct...), extra...)
		if _, err := a.Open(nil, hardNonce, ext, []byte("aad")); !errors.Is(err, ErrAuth) {
			t.Fatalf("extension %x: err = %v, want ErrAuth", extra, err)
		}
	}
	// Inserting a byte in the middle, and deleting one, likewise.
	mid := append(append([]byte(nil), ct[:5]...), 0x42)
	mid = append(mid, ct[5:]...)
	if _, err := a.Open(nil, hardNonce, mid, []byte("aad")); !errors.Is(err, ErrAuth) {
		t.Fatalf("insertion: err = %v, want ErrAuth", err)
	}
	del := append(append([]byte(nil), ct[:5]...), ct[6:]...)
	if _, err := a.Open(nil, hardNonce, del, []byte("aad")); !errors.Is(err, ErrAuth) {
		t.Fatalf("deletion: err = %v, want ErrAuth", err)
	}
}

// Reordering is the classic stream-cipher malleability attack:
// the keystream is positional, so swapping two ciphertext
// segments yields a valid-looking decryption of swapped
// plaintext under a naive XOR cipher. The tag must catch it.
func TestReorderingFails(t *testing.T) {
	a := testAEAD(t)
	msg := []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
	ct := a.Seal(nil, hardNonce, msg, nil)
	body, tag := ct[:len(ct)-TagSize], ct[len(ct)-TagSize:]

	swapped := append(append(append([]byte(nil), body[32:]...), body[:32]...), tag...)
	if _, err := a.Open(nil, hardNonce, swapped, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("segment swap: err = %v, want ErrAuth", err)
	}
	// Splice in a body encrypted under a different nonce with
	// the same key: same keystream family, wrong message.
	ct2 := a.Seal(nil, []byte("unique-iv?"), msg, nil)
	spliced := append(append([]byte(nil), ct2[:len(ct2)-TagSize]...), tag...)
	if _, err := a.Open(nil, hardNonce, spliced, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("cross-nonce splice: err = %v, want ErrAuth", err)
	}
	// Replay an old tag over a new body, same nonce and key.
	ct3 := a.Seal(nil, hardNonce, []byte("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"), nil)
	replayed := append(append([]byte(nil), ct3[:len(ct3)-TagSize]...), tag...)
	if _, err := a.Open(nil, hardNonce, replayed, nil); !errors.Is(err, ErrAuth) {
		t.Fatalf("tag replay: err = %v, want ErrAuth", err)
	}
}

// Round trips and last-byte tampering at lengths that straddle
// the sponge's Shuffle boundary. Absorb works a nibble at a
// time and shuffles every 128 nibbles (64 bytes); key, nonce,
// length prefixes and AAD are absorbed before the plaintext is
// touched, so the interesting plaintext lengths are not simply
// 64 and 128 — hence sweeping every length in a range instead
// of spot-checking two.
func TestBoundaryLengths(t *testing.T) {
	a := testAEAD(t)
	for n := 0; n <= 260; n++ {
		msg := bytes.Repeat([]byte{byte(n)}, n)
		ct := a.Seal(nil, hardNonce, msg, nil)
		pt, err := a.Open(nil, hardNonce, ct, nil)
		if err != nil || !bytes.Equal(pt, msg) {
			t.Fatalf("len %d: round trip failed: %v", n, err)
		}
		if n > 0 {
			if _, err := a.Open(nil, hardNonce, flipBit(ct, (n-1)*8), nil); !errors.Is(err, ErrAuth) {
				t.Fatalf("len %d: last-byte tamper: err = %v", n, err)
			}
		}
	}
	// Same sweep for associated data, which is absorbed up
	// front and shifts where the boundary falls.
	for n := 0; n <= 130; n++ {
		aad := bytes.Repeat([]byte{0xA5}, n)
		ct := a.Seal(nil, hardNonce, []byte("payload"), aad)
		if _, err := a.Open(nil, hardNonce, ct, aad); err != nil {
			t.Fatalf("aad len %d: round trip failed: %v", n, err)
		}
		if _, err := a.Open(nil, hardNonce, ct, append(append([]byte(nil), aad...), 0)); err == nil {
			t.Fatalf("aad len %d: aad extension was accepted", n)
		}
	}
	// And for keys: minimum, recommended, and maximum sizes all
	// absorb a different number of nibbles before the nonce.
	for _, klen := range []int{MinKeySize, 17, 32, 63, 64, 65, 128, MaxKeySize} {
		ka, err := New(bytes.Repeat([]byte{0x11}, klen))
		if err != nil {
			t.Fatalf("key len %d: %v", klen, err)
		}
		ct := ka.Seal(nil, hardNonce, []byte("payload"), nil)
		if _, err := ka.Open(nil, hardNonce, ct, nil); err != nil {
			t.Fatalf("key len %d: round trip failed: %v", klen, err)
		}
	}
}

// A failed Open must release nothing: nil result, and a
// caller-supplied destination buffer left zeroed past its
// prefix (the tentative plaintext is wiped, per Open's code).
func TestFailedOpenReleasesNothing(t *testing.T) {
	a := testAEAD(t)
	ct := a.Seal(nil, hardNonce, []byte("secret secret secret"), nil)
	bad := flipBit(ct, 3)

	// dst is a 7-byte prefix with 0xEE-filled spare capacity
	// behind it; Open appends into that capacity.
	dst := make([]byte, 7, 128)
	copy(dst, "prefix:")
	full := dst[:cap(dst)]
	for i := range full[7:] {
		full[i+7] = 0xEE
	}
	out, err := a.Open(dst, hardNonce, bad, nil)
	if !errors.Is(err, ErrAuth) {
		t.Fatalf("err = %v, want ErrAuth", err)
	}
	if out != nil {
		t.Fatalf("Open returned %d bytes on failure", len(out))
	}
	// Everything Open wrote past the prefix — the tentative
	// plaintext — must have been wiped, and the prefix itself
	// must be untouched.
	for i, b := range full[7:][:len(ct)-TagSize] {
		if b != 0 {
			t.Fatalf("tentative plaintext byte %d survived a failed Open (%#x)", i, b)
		}
	}
	if string(dst) != "prefix:" {
		t.Fatalf("failed Open modified the caller's prefix: %q", dst)
	}
}

// Seal/Open must honour the crypto/cipher append contract:
// dst is a prefix, preserved verbatim, with the result appended.
func TestAppendSemantics(t *testing.T) {
	a := testAEAD(t)
	prefix := []byte("HDR>")
	ct := a.Seal(prefix, hardNonce, []byte("data"), nil)
	if !bytes.HasPrefix(ct, prefix) || len(ct) != len(prefix)+4+TagSize {
		t.Fatalf("Seal did not append after the prefix: %q", ct)
	}
	pt, err := a.Open(prefix, hardNonce, ct[len(prefix):], nil)
	if err != nil || !bytes.HasPrefix(pt, prefix) || string(pt[len(prefix):]) != "data" {
		t.Fatalf("Open append semantics broken: %q, %v", pt, err)
	}
}

// Same key and nonce and plaintext is deterministic (an AEAD
// property, and the reason nonce reuse is on the caller); a
// different nonce must change the tag as well as the body —
// i.e. the nonce is inside the authenticated state, not just a
// keystream seed. Two keys differing in one bit must produce
// unrelated tags for identical inputs.
func TestNonceAndKeyAreAuthenticated(t *testing.T) {
	a := testAEAD(t)
	msg := []byte("same message")
	ct1 := a.Seal(nil, hardNonce, msg, nil)
	if ct2 := a.Seal(nil, hardNonce, msg, nil); !bytes.Equal(ct1, ct2) {
		t.Fatal("Seal is not deterministic for fixed key/nonce")
	}
	ct3 := a.Seal(nil, []byte("unique-iv?"), msg, nil)
	if bytes.Equal(ct1[len(ct1)-TagSize:], ct3[len(ct3)-TagSize:]) {
		t.Fatal("tag did not change with the nonce")
	}
	other, _ := New(flipBit([]byte("0123456789abcdef0123456789abcdef"), 0))
	ct4 := other.Seal(nil, hardNonce, msg, nil)
	if bytes.Equal(ct1[len(ct1)-TagSize:], ct4[len(ct4)-TagSize:]) {
		t.Fatal("tag did not change with a one-bit key change")
	}
}

package spritz

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Stream-cipher mode: absorb the key, squeeze a keystream, XOR.
// Vector circulated with the Hawkynt cipher catalogue, sourced
// from the Rivest & Schuldt specification: key 00..0f applied to
// sixteen zero bytes.
func TestKeyStreamVector(t *testing.T) {
	key := mustHex(t, "000102030405060708090a0b0c0d0e0f")
	want := mustHex(t, "06256ff1baf8bbdc38dcc328c9bd21dc")
	got := make([]byte, 16)
	KeyStream(got, make([]byte, 16), key, nil)
	if !bytes.Equal(got, want) {
		t.Fatalf("keystream = %x, want %x", got, want)
	}
}

// Squeezing in two calls must give the same bytes as squeezing
// in one: the sponge is a stream once shuffling is done.
func TestSqueezeIsStreaming(t *testing.T) {
	st := New()
	st.Absorb([]byte("key"))
	whole := make([]byte, 64)
	st.Squeeze(whole)

	st2 := New()
	st2.Absorb([]byte("key"))
	parts := append(st2.Squeeze(make([]byte, 17)), st2.Squeeze(make([]byte, 47))...)
	if !bytes.Equal(whole, parts) {
		t.Fatalf("split squeeze differs:\n%x\n%x", whole, parts)
	}
}

// Absorbing in pieces must equal absorbing all at once.
func TestAbsorbIsIncremental(t *testing.T) {
	a := New()
	a.Absorb([]byte("hello, world"))
	b := New()
	for _, c := range []byte("hello, world") {
		b.Absorb([]byte{c})
	}
	oa, ob := make([]byte, 32), make([]byte, 32)
	a.Squeeze(oa)
	b.Squeeze(ob)
	if !bytes.Equal(oa, ob) {
		t.Fatal("incremental absorb differs from one-shot absorb")
	}
}

// The examples printed in Section 2 of the Spritz paper for the
// hash function are short inputs hashed to 8 bytes; rather than
// trusting memory for their values, this test pins the properties
// the paper's construction promises: output length is part of the
// input, so a 16-byte hash is not a prefix of the 32-byte hash,
// and AbsorbStop separates the message from the length byte, so
// distinct messages hash distinctly.
func TestHashProperties(t *testing.T) {
	h16 := Hash(16, []byte("ABC"))
	h32 := Hash(32, []byte("ABC"))
	if bytes.Equal(h16, h32[:16]) {
		t.Fatal("16-byte hash is a prefix of the 32-byte hash; length was not absorbed")
	}
	if bytes.Equal(h32, Hash(32, []byte("ABD"))) {
		t.Fatal("distinct messages produced the same hash")
	}
	if bytes.Equal(h32, Hash(32, []byte{})) {
		t.Fatal("empty message produced the same hash as \"ABC\"")
	}
}

func TestMACProperties(t *testing.T) {
	m1 := MAC(16, []byte("key"), []byte("message"))
	if bytes.Equal(m1, MAC(16, []byte("kez"), []byte("message"))) {
		t.Fatal("MAC did not change with the key")
	}
	if bytes.Equal(m1, MAC(16, []byte("key"), []byte("messagf"))) {
		t.Fatal("MAC did not change with the message")
	}
	// Key/message boundary must matter: AbsorbStop separates them.
	if bytes.Equal(MAC(16, []byte("ab"), []byte("c")),
		MAC(16, []byte("a"), []byte("bc"))) {
		t.Fatal("MAC is ambiguous across the key/message boundary")
	}
}

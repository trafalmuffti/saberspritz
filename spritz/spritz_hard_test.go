package spritz

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Regression vectors for the paper's hash and MAC constructions,
// produced by this implementation after its stream-cipher mode
// was verified against the published vector in spritz_test.go.
// They pin the whole absorb/stop/length/squeeze path, not just
// the keystream: a change to AbsorbStop, to nibble order, or to
// where Shuffle fires will break them.
func TestHashMACRegressionVectors(t *testing.T) {
	vectors := []struct {
		name string
		got  []byte
		want string
	}{
		{"Hash(32, \"ABC\")", Hash(32, []byte("ABC")),
			"028fa2b48b934a1862b86910513a47677c1c2d95ec3e7570786f1c328bbd4a47"},
		{"Hash(8, \"ABC\")", Hash(8, []byte("ABC")), "c9dc57627f7e2ee4"},
		{"Hash(32, \"\")", Hash(32, nil),
			"eddbfc9e608c1a73eb8d1311c483626104b8ea762d3075768af586838ffb0381"},
		{"MAC(16, \"key\", \"message\")", MAC(16, []byte("key"), []byte("message")),
			"a9797b298fa9474c25327362fa2fd4ef"},
	}
	for _, v := range vectors {
		want, err := hex.DecodeString(v.want)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(v.got, want) {
			t.Errorf("%s = %x, want %s", v.name, v.got, v.want)
		}
	}
}

// AbsorbStop is a symbol outside the byte alphabet. That means
// every split of the same byte string, delimited by stops, must
// give a different state — and no stop-delimited sequence may
// collide with the same bytes absorbed without stops. This is
// the property the AEAD's field separation rests on, tested
// here directly rather than only through the AEAD.
func TestAbsorbStopSeparatesAllSplits(t *testing.T) {
	squeeze := func(parts ...[]byte) []byte {
		st := New()
		for i, p := range parts {
			if i > 0 {
				st.AbsorbStop()
			}
			st.Absorb(p)
		}
		return st.Squeeze(make([]byte, 32))
	}
	whole := squeeze([]byte("abcd"))
	seen := map[string]string{"abcd (no stops)": string(whole)}
	for _, parts := range [][][]byte{
		{[]byte("a"), []byte("bcd")},
		{[]byte("ab"), []byte("cd")},
		{[]byte("abc"), []byte("d")},
		{[]byte("a"), []byte("b"), []byte("cd")},
		{[]byte("a"), []byte("b"), []byte("c"), []byte("d")},
		{[]byte(""), []byte("abcd")},
		{[]byte("abcd"), []byte("")},
	} {
		out := squeeze(parts...)
		name := ""
		for _, p := range parts {
			name += string(p) + "|"
		}
		if prev, dup := seen[string(out)]; dup {
			t.Fatalf("split %q collides with %q", name, prev)
		}
		seen[string(out)] = name
	}
	// A stop's separating effect is positional: it advances the
	// index at which the *next* nibble is absorbed. Absorbing a
	// byte after one stop must therefore differ from absorbing
	// it after two stops.
	a, b := New(), New()
	a.AbsorbStop()
	a.Absorb([]byte{0x42})
	b.AbsorbStop()
	b.AbsorbStop()
	b.Absorb([]byte{0x42})
	if bytes.Equal(a.Squeeze(make([]byte, 16)), b.Squeeze(make([]byte, 16))) {
		t.Fatal("double AbsorbStop equals single AbsorbStop once data follows")
	}
}

// TestAbsorbStopBeforeSqueezeCollapses documents a genuine
// quirk of the design, found by the test above in its first
// form: a counts absorbed nibbles, Shuffle ignores a's exact
// value (it only matters whether a > 0), and AbsorbStop changes
// nothing but a. So stops absorbed immediately before squeezing
// have no effect at all — one stop and two stops squeeze
// identically. Separations in a construction must therefore
// always be followed by absorbed data, as the AEAD in the
// parent package does for its key, nonce and ciphertext
// fields; its one trailing stop (after the associated data,
// just before the keystream) is a delimiter of record only,
// and the construction's security does not rest on it — the
// associated data is length-prefixed before it.
func TestAbsorbStopBeforeSqueezeCollapses(t *testing.T) {
	a, b := New(), New()
	a.Absorb([]byte("data"))
	a.AbsorbStop()
	b.Absorb([]byte("data"))
	b.AbsorbStop()
	b.AbsorbStop()
	if !bytes.Equal(a.Squeeze(make([]byte, 16)), b.Squeeze(make([]byte, 16))) {
		t.Fatal("expected trailing AbsorbStops to collapse before a squeeze")
	}
}

// The Shuffle boundary: absorbing exactly 128 nibbles fills the
// absorb half of the state; the next nibble — or an AbsorbStop —
// must shuffle first. States built either side of the boundary,
// and exactly on it, must all differ, and absorbing past it must
// be equivalent to absorbing in two calls (no bytes lost at the
// seam).
func TestShuffleBoundary(t *testing.T) {
	squeezeAfter := func(n int) []byte {
		st := New()
		st.Absorb(bytes.Repeat([]byte{0x5A}, n))
		return st.Squeeze(make([]byte, 32))
	}
	outs := map[string]int{}
	for _, n := range []int{63, 64, 65, 127, 128, 129} {
		out := squeezeAfter(n)
		if prev, dup := outs[string(out)]; dup {
			t.Fatalf("absorb of %d bytes collides with %d bytes", n, prev)
		}
		outs[string(out)] = n
	}
	one := New()
	one.Absorb(bytes.Repeat([]byte{0x5A}, 200))
	two := New()
	two.Absorb(bytes.Repeat([]byte{0x5A}, 64))
	two.Absorb(bytes.Repeat([]byte{0x5A}, 64))
	two.Absorb(bytes.Repeat([]byte{0x5A}, 72))
	if !bytes.Equal(one.Squeeze(make([]byte, 32)), two.Squeeze(make([]byte, 32))) {
		t.Fatal("absorbing across the Shuffle boundary in pieces differs from one-shot")
	}
}

// KeyStream with an IV must actually separate IVs: in the
// original CipherSaber the IV enters the key schedule, here it
// is absorbed after a stop symbol. Same key, neighbouring IVs,
// unrelated keystreams; and a nil IV differs from an empty one
// only in the original API's terms — KeyStream treats nil as
// "no IV section at all", which this test pins deliberately.
func TestKeyStreamIVSeparation(t *testing.T) {
	key := []byte("a key of some length")
	zeros := make([]byte, 64)
	ks := func(iv []byte) []byte {
		out := make([]byte, 64)
		KeyStream(out, zeros, key, iv)
		return out
	}
	base := ks([]byte("0123456789"))
	if bytes.Equal(base, ks([]byte("0123456788"))) {
		t.Fatal("neighbouring IVs produced the same keystream")
	}
	if bytes.Equal(base, ks(nil)) {
		t.Fatal("IV keystream equals no-IV keystream")
	}
	// Encryption is an involution for a fixed key/IV.
	ct := make([]byte, 64)
	KeyStream(ct, []byte("the quick brown fox jumps over the lazy dog, again and again!!"), key, []byte("0123456789"))
	back := make([]byte, 64)
	KeyStream(back, ct, key, []byte("0123456789"))
	if !bytes.HasPrefix(back, []byte("the quick brown fox")) {
		t.Fatal("KeyStream is not an involution")
	}
}

// Reset and Wipe: Reset must restore the exact initial state
// (squeezing matches a fresh state), and a wiped state must not
// accidentally equal it.
func TestResetAndWipe(t *testing.T) {
	st := New()
	st.Absorb([]byte("used state"))
	st.Squeeze(make([]byte, 100))
	st.Reset()
	if !bytes.Equal(st.Squeeze(make([]byte, 32)), New().Squeeze(make([]byte, 32))) {
		t.Fatal("Reset does not restore the initial state")
	}
	st2 := New()
	st2.Absorb([]byte("key material"))
	st2.Wipe()
	if bytes.Equal(st2.Squeeze(make([]byte, 32)), New().Squeeze(make([]byte, 32))) {
		t.Fatal("wiped state squeezes like a fresh state")
	}
}

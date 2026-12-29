package saberspritz

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func testAEAD(t *testing.T) *AEAD {
	t.Helper()
	key := []byte("0123456789abcdef0123456789abcdef")
	a, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestSealOpenRoundTrip(t *testing.T) {
	a := testAEAD(t)
	nonce := []byte("unique-iv!") // exactly NonceSize
	for _, msg := range [][]byte{
		{},
		[]byte("a"),
		[]byte("Build your own saber."),
		bytes.Repeat([]byte("spritz "), 500), // crosses several Shuffle boundaries
	} {
		for _, aad := range [][]byte{nil, []byte("header v1")} {
			ct := a.Seal(nil, nonce, msg, aad)
			if len(ct) != len(msg)+Overhead {
				t.Fatalf("sealed length %d, want %d", len(ct), len(msg)+Overhead)
			}
			pt, err := a.Open(nil, nonce, ct, aad)
			if err != nil {
				t.Fatalf("Open: %v", err)
			}
			if !bytes.Equal(pt, msg) {
				t.Fatalf("round trip mismatch for %q", msg)
			}
		}
	}
}

func TestEncryptDecryptFormat(t *testing.T) {
	a := testAEAD(t)
	msg := []byte("may the sponge be with you")
	blob, err := a.Encrypt(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(blob) != NonceSize+len(msg)+TagSize {
		t.Fatalf("blob length %d, want %d", len(blob), NonceSize+len(msg)+TagSize)
	}
	pt, err := a.Decrypt(blob, nil)
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("Decrypt = %q, %v", pt, err)
	}
	// Two encryptions of the same message must differ: the
	// nonce is random, as CipherSaber's IV was.
	blob2, _ := a.Encrypt(msg, nil)
	if bytes.Equal(blob, blob2) {
		t.Fatal("two Encrypt calls produced identical output")
	}
}

func TestTamperingFails(t *testing.T) {
	a := testAEAD(t)
	nonce := []byte("unique-iv!")
	msg := []byte("attack at dawn")
	aad := []byte("orders")
	ct := a.Seal(nil, nonce, msg, aad)

	flip := func(b []byte, i int) []byte {
		c := append([]byte(nil), b...)
		c[i] ^= 1
		return c
	}
	cases := map[string]func() ([]byte, []byte, []byte, error){
		"ciphertext byte": func() ([]byte, []byte, []byte, error) {
			_, err := a.Open(nil, nonce, flip(ct, 0), aad)
			return nil, nil, nil, err
		},
		"tag byte": func() ([]byte, []byte, []byte, error) {
			_, err := a.Open(nil, nonce, flip(ct, len(ct)-1), aad)
			return nil, nil, nil, err
		},
		"wrong aad": func() ([]byte, []byte, []byte, error) {
			_, err := a.Open(nil, nonce, ct, []byte("forged orders"))
			return nil, nil, nil, err
		},
		"missing aad": func() ([]byte, []byte, []byte, error) {
			_, err := a.Open(nil, nonce, ct, nil)
			return nil, nil, nil, err
		},
		"wrong nonce": func() ([]byte, []byte, []byte, error) {
			_, err := a.Open(nil, []byte("unique-iv?"), ct, aad)
			return nil, nil, nil, err
		},
		"truncated": func() ([]byte, []byte, []byte, error) {
			_, err := a.Open(nil, nonce, ct[:len(ct)-1], aad)
			return nil, nil, nil, err
		},
	}
	for name, run := range cases {
		if _, _, _, err := run(); !errors.Is(err, ErrAuth) {
			t.Errorf("%s: err = %v, want ErrAuth", name, err)
		}
	}

	// Wrong key.
	other, _ := New([]byte("fedcba9876543210fedcba9876543210"))
	if _, err := other.Open(nil, nonce, ct, aad); !errors.Is(err, ErrAuth) {
		t.Errorf("wrong key: err = %v, want ErrAuth", err)
	}
	// Blob-level: flipping the stored nonce (the old IV field)
	// must fail too — CipherSaber-1/2 would have silently
	// decrypted to garbage.
	blob, _ := a.Encrypt(msg, aad)
	blob[0] ^= 1
	if _, err := a.Decrypt(blob, aad); !errors.Is(err, ErrAuth) {
		t.Errorf("tampered blob nonce: err = %v, want ErrAuth", err)
	}
	if _, err := a.Decrypt([]byte("short"), nil); !errors.Is(err, ErrTooShort) {
		t.Errorf("short blob: err = %v, want ErrTooShort", err)
	}
}

func TestKeyAndNonceSizes(t *testing.T) {
	for _, n := range []int{0, 8, MinKeySize - 1, MaxKeySize + 1} {
		if _, err := New(make([]byte, n)); !errors.Is(err, ErrKeySize) {
			t.Errorf("key size %d: err = %v, want ErrKeySize", n, err)
		}
	}
	for _, n := range []int{MinKeySize, 32, MaxKeySize} {
		if _, err := New(make([]byte, n)); err != nil {
			t.Errorf("key size %d: unexpected err %v", n, err)
		}
	}
	a := testAEAD(t)
	if _, err := a.Open(nil, []byte("short"), make([]byte, TagSize), nil); !errors.Is(err, ErrNonceSize) {
		t.Errorf("bad nonce: err = %v, want ErrNonceSize", err)
	}
}

// TestVectorV1 pins the SaberSpritz v1 wire format (see SPEC.md).
// If this test ever needs a new expected value, the format has
// changed and the version in SPEC.md must be bumped — old files
// would otherwise fail silently instead of loudly.
func TestVectorV1(t *testing.T) {
	a := testAEAD(t)
	ct := a.Seal(nil, []byte("unique-iv!"),
		[]byte("Build your own saber."), []byte("header v1"))
	want := "2d38eab63ff762d3d33e394537c2db48c757c2df9fed082de95831b84c2341e540803b7453"
	if got := hexEncode(ct); got != want {
		t.Fatalf("v1 vector mismatch:\n got %s\nwant %s", got, want)
	}
	pt, err := a.Open(nil, []byte("unique-iv!"), ct, []byte("header v1"))
	if err != nil || string(pt) != "Build your own saber." {
		t.Fatalf("v1 vector does not open: %q, %v", pt, err)
	}
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

// TestAEADInterfaceShape is a compile-time check that *AEAD can
// stand in for crypto/cipher.AEAD values.
func TestAEADInterfaceShape(t *testing.T) {
	var _ interface {
		NonceSize() int
		Overhead() int
		Seal(dst, nonce, plaintext, additionalData []byte) []byte
		Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
	} = testAEAD(t)
}

func TestRandomRoundTrip(t *testing.T) {
	key, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	a, _ := New(key)
	msg := make([]byte, 4096)
	if _, err := rand.Read(msg); err != nil {
		t.Fatal(err)
	}
	blob, err := a.Encrypt(msg, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := a.Decrypt(blob, []byte("aad"))
	if err != nil || !bytes.Equal(pt, msg) {
		t.Fatalf("random round trip failed: %v", err)
	}
}

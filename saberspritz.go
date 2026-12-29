// Package saberspritz is CipherSaber rebuilt on Spritz, with
// authentication: an AEAD.
//
// The original CipherSaber (Arnold Reinhold, 1999) is RC4 with a
// twist anyone can memorize: append a random 10-byte IV to the
// key, run RC4's key schedule (20 times, in CipherSaber-2), XOR
// the keystream with the message, and write the IV in the clear
// at the head of the file. It has no integrity protection at all,
// and RC4's keystream is no longer trustworthy.
//
// SaberSpritz keeps CipherSaber's shape and spirit — a small,
// memorable construction, a 10-byte IV written in the clear at
// the head of every message — and changes the two things that
// broke:
//
//   - Spritz (Rivest & Schuldt, 2014) replaces RC4. Spritz is a
//     sponge, so key, IV, associated data and ciphertext are all
//     absorbed into one state, and the tag is squeezed out of it.
//     There is no separate MAC to bolt on.
//   - Every message carries a 16-byte authentication tag. Any
//     change to the IV, the associated data, the ciphertext or
//     the tag makes Open fail, and no plaintext is released.
//
// The exact construction is specified in SPEC.md in this module.
// It is NOT wire-compatible with CipherSaber-1 or CipherSaber-2:
// a SaberSpritz message cannot be read by a CipherSaber program,
// or vice versa.
//
// Honest warning: Spritz is a lightly analyzed design compared
// with the standard AEADs in the Go standard library, and this
// construction is a study piece in CipherSaber's original
// do-it-yourself spirit. For data that matters, use
// crypto/chacha20poly1305 or crypto/aes (GCM) instead.
package saberspritz

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/trafalmuffti/saberspritz/spritz"
)

// Sizes, in bytes.
const (
	// NonceSize is the size of the IV, kept at CipherSaber's
	// ten bytes. A nonce must never repeat under the same key.
	NonceSize = 10
	// TagSize is the size of the authentication tag appended
	// to every ciphertext.
	TagSize = 16
	// Overhead is the number of bytes Seal adds to a message
	// in the Go AEAD interface (the tag; the nonce is supplied
	// separately). The self-delimiting Encrypt format adds
	// NonceSize on top of this.
	Overhead = TagSize
	// MinKeySize and MaxKeySize bound the keys New accepts.
	// 32 bytes is the recommended size; see NewKey.
	MinKeySize = 16
	MaxKeySize = 256
)

// ErrKeySize is returned by New for a key outside
// [MinKeySize, MaxKeySize].
var ErrKeySize = errors.New("saberspritz: invalid key size")

// ErrNonceSize is returned for a nonce that is not NonceSize.
var ErrNonceSize = errors.New("saberspritz: invalid nonce size")

// ErrAuth is returned by Open (and Decrypt) when a message fails
// authentication: wrong key, or a tampered IV, associated data,
// ciphertext or tag. No plaintext is returned in that case.
var ErrAuth = errors.New("saberspritz: message authentication failed")

// ErrTooShort is returned by Decrypt for input shorter than
// NonceSize+TagSize.
var ErrTooShort = errors.New("saberspritz: ciphertext too short")

// AEAD is a SaberSpritz authenticated-encryption instance bound
// to one key. It implements the standard library's cipher.AEAD
// interface shape (NonceSize, Overhead, Seal, Open) without
// importing crypto/cipher, so callers can adapt it trivially.
// An AEAD is safe for concurrent use: all state is per-message.
type AEAD struct {
	key []byte
}

// New returns an AEAD using the given key. The key must be
// between MinKeySize and MaxKeySize bytes long; 32 random bytes
// (see NewKey) is the recommended size. Unlike CipherSaber's
// passphrase-sized keys, short human passwords are not accepted
// here — hash or stretch them first (the command-line program in
// cmd/saberspritz shows one way, using Spritz itself as the KDF).
func New(key []byte) (*AEAD, error) {
	if len(key) < MinKeySize || len(key) > MaxKeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d..%d",
			ErrKeySize, len(key), MinKeySize, MaxKeySize)
	}
	k := make([]byte, len(key))
	copy(k, key)
	return &AEAD{key: k}, nil
}

// NewKey returns a fresh random 32-byte key.
func NewKey() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, nil
}

// NonceSize returns the nonce size, NonceSize.
func (a *AEAD) NonceSize() int { return NonceSize }

// Overhead returns the per-message overhead of Seal, TagSize.
func (a *AEAD) Overhead() int { return Overhead }

// setup returns a Spritz state that has absorbed, in order and
// each set off by a stop symbol: the key, the nonce, and the
// length-prefixed associated data. Encryption and decryption
// share this prefix; they diverge only in what is absorbed
// after the keystream is squeezed (always the ciphertext).
func (a *AEAD) setup(nonce, additionalData []byte) *spritz.State {
	st := spritz.New()
	st.Absorb(a.key)
	st.AbsorbStop()
	st.Absorb(nonce)
	st.AbsorbStop()
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(additionalData)))
	st.Absorb(lenBuf[:])
	st.Absorb(additionalData)
	st.AbsorbStop()
	return st
}

// tag absorbs the length-prefixed ciphertext into a state that
// has just squeezed the keystream, and squeezes the tag.
func tag(st *spritz.State, ciphertext []byte) []byte {
	st.AbsorbStop()
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], uint64(len(ciphertext)))
	st.Absorb(lenBuf[:])
	st.Absorb(ciphertext)
	out := make([]byte, TagSize)
	st.Squeeze(out)
	return out
}

// Seal encrypts plaintext, appending the authentication tag to
// the result, in the style of crypto/cipher.AEAD.Seal. The nonce
// must be NonceSize bytes and must be unique for this key.
// dst, if supplied, is a prefix to which the result is appended.
func (a *AEAD) Seal(dst, nonce, plaintext, additionalData []byte) []byte {
	if len(nonce) != NonceSize {
		panic(ErrNonceSize.Error())
	}
	st := a.setup(nonce, additionalData)
	ret, out := sliceForAppend(dst, len(plaintext)+TagSize)
	ciphertext := out[:len(plaintext)]
	for i, b := range plaintext {
		ciphertext[i] = b ^ st.Drip()
	}
	copy(out[len(plaintext):], tag(st, ciphertext))
	st.Wipe()
	return ret
}

// Open decrypts a message produced by Seal, in the style of
// crypto/cipher.AEAD.Open. If authentication fails it returns
// ErrAuth and no plaintext.
func (a *AEAD) Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, ErrNonceSize
	}
	if len(ciphertext) < TagSize {
		return nil, ErrAuth
	}
	body, wantTag := ciphertext[:len(ciphertext)-TagSize], ciphertext[len(ciphertext)-TagSize:]

	st := a.setup(nonce, additionalData)
	ret, out := sliceForAppend(dst, len(body))
	// Decrypt tentatively: the plaintext buffer is only
	// returned if the tag checks out, and is wiped otherwise.
	for i, b := range body {
		out[i] = b ^ st.Drip()
	}
	gotTag := tag(st, body)
	st.Wipe()
	if subtle.ConstantTimeCompare(gotTag, wantTag) != 1 {
		for i := range out {
			out[i] = 0
		}
		return nil, ErrAuth
	}
	return ret, nil
}

// Encrypt is the CipherSaber-style self-delimiting form: it
// generates a random nonce and returns
//
//	nonce (10 bytes) || ciphertext || tag (16 bytes)
//
// so a message needs nothing but the key to open. This is the
// format the original CipherSaber used — IV first, in the
// clear — with a tag added at the end.
func (a *AEAD) Encrypt(plaintext, additionalData []byte) ([]byte, error) {
	nonce := make([]byte, NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := a.Seal(nil, nonce, plaintext, additionalData)
	return append(nonce, out...), nil
}

// Decrypt opens a message produced by Encrypt.
func (a *AEAD) Decrypt(blob, additionalData []byte) ([]byte, error) {
	if len(blob) < NonceSize+TagSize {
		return nil, ErrTooShort
	}
	return a.Open(nil, blob[:NonceSize], blob[NonceSize:], additionalData)
}

// sliceForAppend is crypto/cipher's helper, reproduced so this
// package needs no imports beyond the obvious: it returns a
// slice of length n appended-space over in, plus the full slice.
func sliceForAppend(in []byte, n int) (head, tail []byte) {
	if total := len(in) + n; cap(in) >= total {
		head = in[:total]
	} else {
		head = make([]byte, total)
		copy(head, in)
	}
	tail = head[len(in):]
	return head, tail
}

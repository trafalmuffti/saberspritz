# SaberSpritz

**CipherSaber, rebuilt on Spritz, with authentication.**

The original [CipherSaber](https://en.wikipedia.org/wiki/CipherSaber)
(Arnold Reinhold, 1999) was a deliberately memorizable encryption
protocol: take RC4, append a random 10-byte IV to your key, run
the key schedule — 20 times in CipherSaber-2 — XOR the keystream
with your message, and write the IV in the clear at the head of
the file. Anyone could implement it from memory in an afternoon,
which was the point: strong crypto the public could own outright.

Two things have not aged well. RC4's keystream is broken in
practice, and CipherSaber has *no integrity protection at all* —
flip a bit in a CipherSaber file and it decrypts, silently, to
something else.

SaberSpritz keeps the shape and changes the substance:

| | CipherSaber-2 | SaberSpritz |
|---|---|---|
| Core | RC4 | **Spritz** (Rivest & Schuldt, 2014) |
| Key setup | RC4 KSA × 20 over key‖IV | Sponge absorb: key, stop, IV, stop |
| IV / nonce | 10 bytes, in the clear, prepended | **10 bytes, in the clear, prepended** |
| Associated data | — | Authenticated, length-framed |
| Integrity | **none** | **16-byte tag**, squeezed from the same sponge after absorbing the ciphertext |
| Failure on tampering | silent garbage | hard error, no plaintext released |

Because Spritz is a sponge, there is no separate hash or MAC to
bolt on: key, nonce, associated data and ciphertext are absorbed
into one state, the keystream drips out of it, and the tag is
squeezed out at the end. The full construction is pinned down in
[SPEC.md](SPEC.md), with a test vector that fails if the format
ever drifts.

> **Honest warning.** This is a study piece in CipherSaber's
> do-it-yourself spirit, not a production cipher. Spritz has had
> far less cryptanalysis than the standard AEADs, and what exists
> (e.g. Banik's state-recovery results on reduced/full Spritz,
> 2016) counsels caution. For data that actually matters, use
> `crypto/chacha20poly1305` or AES-GCM from the standard library.
> SaberSpritz is for learning, interop with itself, and fun.

Not wire-compatible with CipherSaber-1/-2: no RC4 remains.

## Layout

```
saberspritz.go        the AEAD (cipher.AEAD-shaped), plus the
                      CipherSaber-style Encrypt/Decrypt blob API
spritz/               Spritz itself: State (Absorb, AbsorbStop,
                      Squeeze, Drip), Hash and MAC per the paper
cmd/saberspritz/      a file tool in the CipherSaber tradition
SPEC.md               the v1 construction, byte for byte
```

## Library use

```go
import "github.com/trafalmuffti/saberspritz"

key, _ := saberspritz.NewKey()          // 32 random bytes
a, _ := saberspritz.New(key)

// Self-delimiting form: nonce || ciphertext || tag
blob, _ := a.Encrypt([]byte("build your own saber"), []byte("v1"))
plain, err := a.Decrypt(blob, []byte("v1"))
if err != nil {
    // tampered, wrong key, or wrong associated data — nothing released
}

// Or the standard shape: *AEAD has NonceSize/Overhead/Seal/Open
// with the same signatures as crypto/cipher.AEAD.
```

Keys must be 16–256 bytes. Short passphrases are rejected on
purpose; derive a key first (the CLI derives one with a
Spritz MAC under a domain-separation label — a study-grade KDF
with no work factor, as its source says).

## Command line

```sh
go build ./cmd/saberspritz

saberspritz keygen -out key.hex
saberspritz encrypt -keyfile key.hex -in letter.txt -out letter.cssp
saberspritz decrypt -keyfile key.hex -in letter.cssp -out letter.txt

# or with a passphrase in the environment:
SABERSPRITZ_PASSPHRASE='correct horse battery staple' \
  saberspritz encrypt -in letter.txt -out letter.cssp

saberspritz hash -in letter.txt   # Spritz hash, for play
```

Files are read into memory whole — the construction must
authenticate before releasing any plaintext — so the tool suits
modest files, not disk images.

## Tests

```sh
go test ./...
go vet ./...
```

The Spritz core is checked against a published stream-cipher
test vector and pinned hash/MAC regression vectors. The AEAD
suite goes past spot checks:

- *every* single-bit flip in the ciphertext, tag, nonce and
  associated data is rejected — all of them, not a sample;
- every truncation length is rejected, as are extension,
  insertion, deletion, segment reordering, cross-nonce splices
  and tag replay;
- round trips and tampering are swept over every plaintext
  length 0–260 and AAD length 0–130, straddling the sponge's
  128-nibble Shuffle boundary, and over key sizes from the
  minimum to the maximum;
- a failed `Open` is shown to release nothing, including into a
  caller-supplied buffer with spare capacity;
- three fuzz targets (`fuzz_test.go`) state the security
  property directly: a mutated ciphertext may only ever decrypt
  to the exact plaintext that was sealed. Run one with
  `go test -fuzz=FuzzOpenAcceptsOnlyAuthentic -fuzztime=60s .`

Coverage: ~93% (AEAD), ~96% (spritz), ~64% (CLI). CI runs
`go vet` and `go test -race -cover ./...`.

## References

- R. L. Rivest, J. C. N. Schuldt, *Spritz — a spongy RC4-like
  stream cipher and hash function*, 2014.
  https://people.csail.mit.edu/rivest/pubs/RS14.pdf
- A. Reinhold, *CipherSaber*.
  https://en.wikipedia.org/wiki/CipherSaber
- S. Banik, *Cryptanalysis of the Full Spritz Stream Cipher*,
  FSE 2016 — read before trusting Spritz with anything real.

## License

BSD 2-Clause; see LICENSE.

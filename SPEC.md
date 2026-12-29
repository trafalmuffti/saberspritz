# SaberSpritz v1 — construction specification

This document pins down exactly what the code does, so another
implementation can interoperate and so a silent change to the
format is impossible: the test suite carries a v1 test vector
(`TestVectorV1`) that fails if any step below changes.

## Why this document is self-contained

This specification is the whole design, on purpose. CipherSaber
existed because 1990s export law treated strong cryptography as
a munition: what could not be stopped was a *description* simple
enough to reimplement from print. If software distribution is
ever restricted that way again, this file — printed, carried,
retyped — must be sufficient by itself to reconstruct
SaberSpritz exactly, in any language, with no other reference.
Accordingly, Spritz is specified in full below, not cited.
(The design is Rivest & Schuldt's: *Spritz — a spongy RC4-like
stream cipher and hash function*, 2014, Figure 2. The test
vectors at the end of this document exist so a reimplementation
can prove it got every step right.)

## Spritz, complete

State: a permutation `S` of the bytes `0..255`, and byte
registers `i, j, k, z, a, w`. All arithmetic is modulo 256.
`a` counts nibbles absorbed since the last Shuffle.

```
Initialize()
    for v in 0..255: S[v] = v
    i = j = k = z = a = 0
    w = 1

Update()
    i = i + w
    j = k + S[j + S[i]]
    k = i + k + S[j]
    swap S[i] and S[j]

Output()
    z = S[j + S[i + S[z + k]]]
    return z

Whip(r)                         // stir, discarding output
    repeat r times: Update()
    w = w + 2                   // next value coprime to 256

Crush()
    for v in 0..127:
        if S[v] > S[255 - v]: swap S[v] and S[255 - v]

Shuffle()
    Whip(512); Crush(); Whip(512); Crush(); Whip(512)
    a = 0

AbsorbNibble(x)                 // x is one nibble, 0..15
    if a == 128: Shuffle()
    swap S[a] and S[128 + x]
    a = a + 1

AbsorbByte(b)
    AbsorbNibble(b mod 16)      // low nibble first
    AbsorbNibble(b div 16)

Absorb(data)
    for each byte b of data: AbsorbByte(b)

AbsorbStop()
    if a == 128: Shuffle()
    a = a + 1

Drip()
    if a > 0: Shuffle()
    Update()
    return Output()

Squeeze(n)                      // returns n bytes
    for each output byte: Drip()
```

Sanity check for the sponge alone, before building anything on
it: Initialize, Absorb the sixteen bytes `00 01 02 … 0f`, then
Squeeze sixteen bytes. The result must be
`06256ff1baf8bbdc38dcc328c9bd21dc` (equivalently: those bytes
XORed with sixteen zero bytes are that key's stream cipher
output on an all-zero input).

Two derived functions, also from the paper, are used by the
auxiliary test values at the end of this document (and the
second by the command-line tool's passphrase key derivation).
The output length `r` is a single byte, so `1 ≤ r ≤ 255`:

```
Hash(r, M)
    Initialize(); Absorb(M); AbsorbStop(); AbsorbByte(r)
    return Squeeze(r)

MAC(r, K, M)
    Initialize(); Absorb(K); AbsorbStop(); Absorb(M)
    AbsorbStop(); AbsorbByte(r)
    return Squeeze(r)
```

All multi-byte integers below are little-endian uint64.

## AEAD construction

Inputs: key `K` (16–256 bytes; 32 recommended), nonce `N`
(10 bytes), associated data `A`, plaintext `P`.

```
S = Spritz()
S.Absorb(K);  S.AbsorbStop()
S.Absorb(N);  S.AbsorbStop()
S.Absorb(uint64le(len(A)));  S.Absorb(A);  S.AbsorbStop()

C[i] = P[i] XOR S.Drip()          for each byte of P

S.AbsorbStop()
S.Absorb(uint64le(len(C)));  S.Absorb(C)
T = S.Squeeze(16)
```

Ciphertext, in the `cipher.AEAD`-style `Seal` form, is `C || T`.
The self-delimiting form produced by `Encrypt` (and by the
command-line tool) is the CipherSaber file shape with a tag:

```
N (10 bytes, random, in the clear) || C || T (16 bytes)
```

## Decryption

`Open` re-derives the keystream from `K`, `N` and `A`, XORs it
into `C` to recover a candidate `P`, absorbs `C` (never the
candidate plaintext) and squeezes a candidate tag. The candidate
tag is compared with the received tag in constant time. On
mismatch, the candidate plaintext buffer is zeroed and an error
is returned; no plaintext is released.

## Design notes

- **Why absorb the ciphertext, not the plaintext?** Both sides
  know `C` before trusting anything; absorbing the recovered
  plaintext (a tempting duplex shortcut) would make the tag a
  function of data whose authenticity is the very thing being
  checked.
- **Why the length prefixes?** AbsorbStop already separates the
  key, nonce and AAD fields, but lengths make the encoding
  unambiguous even across implementations that frame fields
  differently, and bind the tag to the exact ciphertext length.
  They are also load-bearing in a way the stops are not: a stop
  changes only Spritz's absorb counter, and Shuffle cares only
  whether that counter is zero, so a stop absorbed immediately
  before squeezing has no effect (this quirk is pinned by
  `TestAbsorbStopBeforeSqueezeCollapses` in the spritz package).
  Every separation above that matters is therefore followed by
  absorbed data — a length prefix counts — and the one trailing
  stop, after the associated data, is a delimiter of record
  only.
- **Why a 10-byte nonce?** Deliberately CipherSaber's IV size,
  kept for continuity with the original design. 80 bits is
  adequate for random nonces at modest message counts
  (birthday bound ≈ 2⁴⁰ messages per key); applications that
  seal more than that under one key should rotate keys.
- **Why a 16-byte tag?** 128 bits of forgery resistance, in line
  with common AEAD practice, at negligible cost.
- **What this is not.** It is not CipherSaber-1 or -2 (no RC4
  anywhere), and not a standardized Spritz mode (the Spritz
  paper sketches sponge AEAD usage but standardizes no wire
  format).

## Test vector (v1)

```
key   = 30313233343536373839616263646566  ("0123456789abcdef"
        30313233343536373839616263646566   twice, 32 bytes)
nonce = 756e697175652d697621              ("unique-iv!")
aad   = 686561646572207631                ("header v1")
plain = "Build your own saber."
seal  = 2d38eab63ff762d3d33e394537c2db48
        c757c2df9fed082de95831b84c2341e5
        40803b7453                        (ciphertext || tag)
```

Auxiliary Spritz values from the same implementation, for
cross-checking the sponge alone:

```
Hash(32, "ABC")            = 028fa2b48b934a1862b86910513a4767
                             7c1c2d95ec3e7570786f1c328bbd4a47
Hash(8, "ABC")             = c9dc57627f7e2ee4
MAC(16, "key", "message")  = a9797b298fa9474c25327362fa2fd4ef
```

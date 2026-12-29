// Package spritz implements Spritz, the sponge-like RC4 successor
// designed by Ronald L. Rivest and Jacob C. N. Schuldt in 2014
// ("Spritz — a spongy RC4-like stream cipher and hash function",
// https://people.csail.mit.edu/rivest/pubs/RS14.pdf).
//
// Spritz keeps RC4's shape — a 256-byte permutation S and a handful of
// byte registers — but replaces the key schedule, the state update and
// the output function, and gives the state a sponge interface:
// data is absorbed a nibble at a time and pseudorandom output is
// squeezed out a byte ("drip") at a time.
//
// This package is a direct transcription of Figure 2 of the paper.
// It is intended for study and for building constructions such as
// the SaberSpritz AEAD in the parent package. Spritz has not seen
// anywhere near the cryptanalysis that, say, SHA-3 or ChaCha have,
// and known results (e.g. Banik's 2016 state-recovery work) are a
// reason for caution: do not treat this as a vetted primitive for
// protecting real secrets. See the README of the parent module.
package spritz

// N is the size of the permutation. This implementation fixes
// N = 256, as in the byte-oriented version of the paper.
const N = 256

// State is a Spritz sponge state. The zero value is not usable;
// call New (or Reset) first.
type State struct {
	s [N]byte
	a byte // nibbles absorbed since the last Shuffle
	i byte
	j byte
	k byte
	z byte // last output byte, fed back into Output
	w byte // step size, always odd (hence coprime to 256)
}

// New returns a freshly initialized Spritz state:
// S is the identity permutation and i = j = k = z = a = 0, w = 1.
func New() *State {
	st := &State{}
	st.Reset()
	return st
}

// Reset returns the state to its initial value.
func (st *State) Reset() {
	for v := 0; v < N; v++ {
		st.s[v] = byte(v)
	}
	st.a, st.i, st.j, st.k, st.z = 0, 0, 0, 0, 0
	st.w = 1
}

// update advances the state by one step. All arithmetic is mod 256.
func (st *State) update() {
	st.i += st.w
	st.j = st.k + st.s[st.j+st.s[st.i]]
	st.k = st.i + st.k + st.s[st.j]
	st.s[st.i], st.s[st.j] = st.s[st.j], st.s[st.i]
}

// output returns the next output byte for the current state and
// records it in z, where it feeds back into the next output.
func (st *State) output() byte {
	st.z = st.s[st.j+st.s[st.i+st.s[st.z+st.k]]]
	return st.z
}

// whip runs r updates and then advances w to the next value
// coprime to N. For N = 256 that is simply w += 2.
func (st *State) whip(r int) {
	for v := 0; v < r; v++ {
		st.update()
	}
	st.w += 2
}

// crush is the non-invertible half of Shuffle: for each mirrored
// pair of positions, the larger value is moved to the lower index.
func (st *State) crush() {
	for v := 0; v < N/2; v++ {
		if st.s[v] > st.s[N-1-v] {
			st.s[v], st.s[N-1-v] = st.s[N-1-v], st.s[v]
		}
	}
}

// shuffle is the one-way stirring applied between absorbing and
// squeezing, and every N/2 nibbles while absorbing.
func (st *State) shuffle() {
	st.whip(2 * N)
	st.crush()
	st.whip(2 * N)
	st.crush()
	st.whip(2 * N)
	st.a = 0
}

func (st *State) absorbNibble(x byte) {
	if st.a == N/2 {
		st.shuffle()
	}
	st.s[st.a], st.s[N/2+x] = st.s[N/2+x], st.s[st.a]
	st.a++
}

func (st *State) absorbByte(b byte) {
	st.absorbNibble(b & 0x0f) // low nibble first, per the paper
	st.absorbNibble(b >> 4)
}

// Absorb absorbs all of p into the state, one byte (two nibbles)
// at a time. It may be called any number of times; use AbsorbStop
// to delimit one absorbed item from the next.
func (st *State) Absorb(p []byte) {
	for _, b := range p {
		st.absorbByte(b)
	}
}

// AbsorbStop absorbs a "stop symbol" that is outside the ordinary
// input alphabet. It separates items absorbed in sequence (key,
// nonce, associated data, ...) so that, for example, absorbing
// "ab"||"c" cannot be confused with absorbing "a"||"bc".
//
// One quirk, pinned by a test in this package: a stop changes
// only the absorb counter a, and Shuffle cares only whether
// a > 0, so stops absorbed immediately before a squeeze have
// no effect — the separation a stop provides is positional and
// only takes hold when more data is absorbed after it. Field
// separations in a construction must therefore always be
// followed by absorbed data (or by a length prefix, which is
// absorbed data).
func (st *State) AbsorbStop() {
	if st.a == N/2 {
		st.shuffle()
	}
	st.a++
}

// Drip returns a single squeezed byte. If the last operation was
// an absorb, the state is shuffled first.
func (st *State) Drip() byte {
	if st.a > 0 {
		st.shuffle()
	}
	st.update()
	return st.output()
}

// Squeeze fills out with squeezed bytes and returns it. Squeezing
// may continue where a previous Squeeze left off, like reading
// from a stream.
func (st *State) Squeeze(out []byte) []byte {
	for i := range out {
		out[i] = st.Drip()
	}
	return out
}

// KeyStream XORs src with the keystream squeezed from a state that
// has absorbed key (and, if iv is non-nil, a stop symbol followed
// by iv), writing the result to dst. This is Spritz in its plain,
// unauthenticated stream-cipher mode — the mode the parent
// package's AEAD supersedes. dst and src may be the same slice.
func KeyStream(dst, src, key, iv []byte) {
	st := New()
	st.Absorb(key)
	if iv != nil {
		st.AbsorbStop()
		st.Absorb(iv)
	}
	for i, b := range src {
		dst[i] = b ^ st.Drip()
	}
}

// Hash returns an outLen-byte Spritz hash of msg, following the
// paper: absorb the message, absorb a stop symbol, absorb the
// output length as a single byte, then squeeze. outLen must be
// in [1, 255]; Hash panics otherwise, as the paper's construction
// encodes the length in one byte.
func Hash(outLen int, msg []byte) []byte {
	if outLen < 1 || outLen > 255 {
		panic("spritz: hash output length must be in [1, 255]")
	}
	st := New()
	st.Absorb(msg)
	st.AbsorbStop()
	st.absorbByte(byte(outLen))
	out := make([]byte, outLen)
	st.Squeeze(out)
	return out
}

// MAC returns an outLen-byte Spritz message authentication code
// of msg under key: absorb the key, a stop symbol, the message,
// a stop symbol, and the output length, then squeeze. outLen
// must be in [1, 255]; MAC panics otherwise.
func MAC(outLen int, key, msg []byte) []byte {
	if outLen < 1 || outLen > 255 {
		panic("spritz: MAC output length must be in [1, 255]")
	}
	st := New()
	st.Absorb(key)
	st.AbsorbStop()
	st.Absorb(msg)
	st.AbsorbStop()
	st.absorbByte(byte(outLen))
	out := make([]byte, outLen)
	st.Squeeze(out)
	return out
}

// Wipe overwrites the state with zeros. The result is not a valid
// Spritz state; Wipe is for erasing a state that held key material
// once it is no longer needed.
func (st *State) Wipe() {
	for i := range st.s {
		st.s[i] = 0
	}
	st.a, st.i, st.j, st.k, st.z, st.w = 0, 0, 0, 0, 0, 0
}

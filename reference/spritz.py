# Reference implementation in Python, written solely from
# SPEC.md's pseudocode, as a standing check that the document
# is sufficient to reconstruct SaberSpritz exactly: the sponge
# sanity vector, the hash and MAC values, and the full AEAD
# test vector are all reproduced here without reference to the
# Go code. Run it with:  python3 reference/spritz.py
class Spritz:
    def __init__(self):
        self.S = list(range(256))
        self.i = self.j = self.k = self.z = self.a = 0
        self.w = 1
    def update(self):
        self.i = (self.i + self.w) & 0xff
        self.j = (self.k + self.S[(self.j + self.S[self.i]) & 0xff]) & 0xff
        self.k = (self.i + self.k + self.S[self.j]) & 0xff
        self.S[self.i], self.S[self.j] = self.S[self.j], self.S[self.i]
    def output(self):
        self.z = self.S[(self.j + self.S[(self.i + self.S[(self.z + self.k) & 0xff]) & 0xff]) & 0xff]
        return self.z
    def whip(self, r):
        for _ in range(r): self.update()
        self.w = (self.w + 2) & 0xff
    def crush(self):
        for v in range(128):
            if self.S[v] > self.S[255 - v]:
                self.S[v], self.S[255 - v] = self.S[255 - v], self.S[v]
    def shuffle(self):
        self.whip(512); self.crush(); self.whip(512); self.crush(); self.whip(512)
        self.a = 0
    def absorb_nibble(self, x):
        if self.a == 128: self.shuffle()
        self.S[self.a], self.S[128 + x] = self.S[128 + x], self.S[self.a]
        self.a += 1
    def absorb_byte(self, b):
        self.absorb_nibble(b % 16); self.absorb_nibble(b // 16)
    def absorb(self, data):
        for b in data: self.absorb_byte(b)
    def absorb_stop(self):
        if self.a == 128: self.shuffle()
        self.a += 1
    def drip(self):
        if self.a > 0: self.shuffle()
        self.update(); return self.output()
    def squeeze(self, n):
        return bytes(self.drip() for _ in range(n))

def Hash(r, M):
    s = Spritz(); s.absorb(M); s.absorb_stop(); s.absorb_byte(r); return s.squeeze(r)
def MAC(r, K, M):
    s = Spritz(); s.absorb(K); s.absorb_stop(); s.absorb(M); s.absorb_stop(); s.absorb_byte(r); return s.squeeze(r)

# 1. sponge sanity check from the SPEC
s = Spritz(); s.absorb(bytes(range(16)))
assert s.squeeze(16).hex() == "06256ff1baf8bbdc38dcc328c9bd21dc", "sponge vector"
# 2. auxiliary values
assert Hash(32, b"ABC").hex() == "028fa2b48b934a1862b86910513a47677c1c2d95ec3e7570786f1c328bbd4a47"
assert Hash(8, b"ABC").hex() == "c9dc57627f7e2ee4"
assert MAC(16, b"key", b"message").hex() == "a9797b298fa9474c25327362fa2fd4ef"
# 3. full AEAD seal from the SPEC's construction section
import struct
key = b"0123456789abcdef" * 2; nonce = b"unique-iv!"; aad = b"header v1"; P = b"Build your own saber."
s = Spritz()
s.absorb(key); s.absorb_stop()
s.absorb(nonce); s.absorb_stop()
s.absorb(struct.pack("<Q", len(aad))); s.absorb(aad); s.absorb_stop()
C = bytes(p ^ s.drip() for p in P)
s.absorb_stop(); s.absorb(struct.pack("<Q", len(C))); s.absorb(C)
T = s.squeeze(16)
assert (C + T).hex() == "2d38eab63ff762d3d33e394537c2db48c757c2df9fed082de95831b84c2341e540803b7453", (C+T).hex()
print("CLEAN-ROOM OK: sponge, hash, MAC and AEAD vectors all reproduced from SPEC.md alone")

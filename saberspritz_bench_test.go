package saberspritz

import "testing"

func BenchmarkSeal1K(b *testing.B) {
	a, _ := New([]byte("0123456789abcdef0123456789abcdef"))
	nonce := []byte("unique-iv!")
	msg := make([]byte, 1024)
	b.SetBytes(int64(len(msg)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = a.Seal(nil, nonce, msg, nil)
	}
}

package vigenere_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pierow2k/subcipher/internal/subciphers/vigenere"
)

// sink defeats dead-code elimination in case Encrypt/Decrypt ever
// become inlinable.
var sink string

// benchInput returns an n-byte input with a realistic mix of letters,
// spaces and punctuation.
func benchInput(nBytes int) string {
	const pattern = "May the Force be with you. "
	if nBytes <= len(pattern) {
		return pattern[:nBytes]
	}

	return strings.Repeat(pattern, nBytes/len(pattern)+1)[:nBytes]
}

func benchEncrypt(b *testing.B, plaintext, key string) {
	b.Helper()
	b.SetBytes(int64(len(plaintext))) // adds an MB/s column
	b.ReportAllocs()

	for range b.N {
		ciphertext, err := vigenere.Encrypt(plaintext, key)
		if err != nil {
			b.Fatal(err)
		}

		sink = ciphertext
	}
}

func benchDecrypt(b *testing.B, ciphertext, key string) {
	b.Helper()
	b.SetBytes(int64(len(ciphertext)))
	b.ReportAllocs()

	for range b.N {
		plaintext, err := vigenere.Decrypt(ciphertext, key)
		if err != nil {
			b.Fatal(err)
		}

		sink = plaintext
	}
}

// BenchmarkEncrypt measures (a) how cost scales with input length,
// (b) per-byte cost by character composition, and (c) the cost of key
// length, which is a real axis for Vigenère unlike Caesar's shift.
func BenchmarkEncrypt(b *testing.B) {
	const key = "LEMON"

	for _, n := range []int{16, 256, 4096, 65536} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			benchEncrypt(b, benchInput(n), key)
		})
	}

	b.Run("n=32/all-letters", func(b *testing.B) {
		benchEncrypt(b, strings.Repeat("aB", 16), key)
	})
	b.Run("n=32/half-letters", func(b *testing.B) {
		benchEncrypt(b, strings.Repeat("a.", 16), key)
	})
	b.Run("n=32/no-letters", func(b *testing.B) {
		benchEncrypt(b, strings.Repeat(" .", 16), key)
	})

	// Key length sizes the per-call shifts slice and feeds the modulo in
	// nextShift, so it belongs on the benchmark matrix.
	for _, keyLen := range []int{1, 16, 256} {
		b.Run(fmt.Sprintf("n=256/keyLen=%d", keyLen), func(b *testing.B) {
			benchEncrypt(b, benchInput(256), strings.Repeat("k", keyLen))
		})
	}
}

// BenchmarkDecrypt keeps one representative case: Decrypt shares the
// vigenere/TransformText code path with Encrypt (it only negates the
// shifts), so a full mirror adds no information.
func BenchmarkDecrypt(b *testing.B) {
	const key = "LEMON"

	b.Run("n=256", func(b *testing.B) {
		benchDecrypt(b, benchInput(256), key)
	})
}

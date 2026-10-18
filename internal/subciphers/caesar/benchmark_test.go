package caesar_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pierow2k/subcipher/internal/subciphers/caesar"
)

// sink defeats dead-code elimination in case Encrypt/Decrypt ever
// become inlinable.
var sink string

const shift = 10

// benchInput returns an n-byte input with a realistic mix of letters,
// spaces and punctuation.
func benchInput(nBytes int) string {
	const pattern = "May the Force be with you. "
	if nBytes <= len(pattern) {
		return pattern[:nBytes]
	}

	return strings.Repeat(pattern, nBytes/len(pattern)+1)[:nBytes]
}

func benchEncrypt(b *testing.B, plaintext string) {
	b.Helper()
	b.SetBytes(int64(len(plaintext))) // adds an MB/s column
	b.ReportAllocs()

	for range b.N {
		ciphertext, err := caesar.Encrypt(plaintext, shift)
		if err != nil {
			b.Fatal(err)
		}

		sink = ciphertext
	}
}

func benchDecrypt(b *testing.B, ciphertext string) {
	b.Helper()
	b.SetBytes(int64(len(ciphertext)))
	b.ReportAllocs()

	for range b.N {
		plaintext, err := caesar.Decrypt(ciphertext, shift)
		if err != nil {
			b.Fatal(err)
		}

		sink = plaintext
	}
}

// BenchmarkEncrypt measures (a) how cost scales with input length and
// (b) per-byte cost by character composition.
func BenchmarkEncrypt(b *testing.B) {
	for _, n := range []int{16, 256, 4096, 65536} {
		b.Run(fmt.Sprintf("n=%d", n), func(b *testing.B) {
			benchEncrypt(b, benchInput(n))
		})
	}

	b.Run("n=32/all-letters", func(b *testing.B) {
		benchEncrypt(b, strings.Repeat("aB", 16))
	})
	b.Run("n=32/half-letters", func(b *testing.B) {
		benchEncrypt(b, strings.Repeat("a.", 16))
	})
	b.Run("n=32/no-letters", func(b *testing.B) {
		benchEncrypt(b, strings.Repeat(" .", 16))
	})
}

// BenchmarkDecrypt keeps one representative case: Decrypt shares the
// TransformText code path with Encrypt, so a full mirror adds no
// information beyond symmetry, which is guaranteed by construction.
func BenchmarkDecrypt(b *testing.B) {
	b.Run("n=256", func(b *testing.B) {
		benchDecrypt(b, benchInput(256))
	})
}

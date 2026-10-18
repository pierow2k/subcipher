// Run fuzz tests with:
// go test ./internal/oldciphers/caesar -fuzztime=5s -fuzz=FuzzEncryptDecrypt
package caesar_test

import (
	"testing"

	"github.com/pierow2k/subcipher/internal/subciphers/caesar"
)

func FuzzEncryptDecrypt(f *testing.F) {
	// Seed corpus with plaintext and shift pairs
	f.Add("HELLO, WORLD!", 3)
	f.Add("abc xyz 123 🙂", -5)
	f.Add("XYZ", 29) // wrap-around
	f.Add("", 10)    // will be skipped due to required error

	f.Fuzz(func(t *testing.T, plaintext string, shift int) {
		// Skip empty due to contract requiring non-empty input.
		if plaintext == "" {
			t.Skip()
		}

		encrypted, err := caesar.Encrypt(plaintext, shift)
		if err != nil {
			t.Fatalf("caesar.Encrypt failed for plaintext=%q, shift=%d: %v", plaintext, shift, err)
		}

		decrypted, err := caesar.Decrypt(encrypted, shift)
		if err != nil {
			t.Fatalf("caesar.Decrypt failed for encrypted=%q, shift=%d: %v", encrypted, shift, err)
		}

		if decrypted != plaintext {
			t.Fatalf("Round-trip failed. got=%q, want=%q for shift=%d", decrypted, plaintext, shift)
		}
	})
}

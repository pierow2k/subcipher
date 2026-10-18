// Run fuzz tests with:
// go test ./internal/oldciphers/vigenere -fuzztime=5s -fuzz=FuzzEncryptDecrypt
package vigenere_test

import (
	"testing"

	"github.com/pierow2k/subcipher/internal/subciphers/vigenere"
)

func FuzzEncryptDecrypt(f *testing.F) {
	// Seed corpus with plaintext and key pairs
	f.Add("THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG", "VIGENERE")
	f.Add("Hello, World! 123 🙂", "Key")
	f.Add("attackatdawn", "lemon")
	f.Add("", "wontrun")   // Will be skipped
	f.Add("some text", "") // Will be skipped

	f.Fuzz(func(t *testing.T, plaintext string, key string) {
		// Skip inputs that are invalid by contract.
		// The function requires non-empty plaintext and a valid alphabetic key.
		if plaintext == "" {
			t.Skip()
		}

		encrypted, err := vigenere.Encrypt(plaintext, key)
		if err != nil {
			// If encryption fails due to an invalid key (e.g., empty, non-alpha),
			// this is expected behavior for fuzzed input, not a bug.
			// We can skip this execution.
			t.Skip()
		}

		decrypted, err := vigenere.Decrypt(encrypted, key)
		if err != nil {
			t.Fatalf("VigenereDecrypt failed for encrypted=%q, key=%q: %v", encrypted, key, err)
		}

		if decrypted != plaintext {
			t.Fatalf("Round-trip failed. got=%q, want=%q for key=%q", decrypted, plaintext, key)
		}
	})
}

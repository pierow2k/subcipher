//nolint:funlen
package caesar_test

import (
	"strings"
	"testing"

	"github.com/pierow2k/subcipher/internal/subciphers/caesar"
)

func TestEncrypt_BasicCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		plaintext string
		shift     int
		want      string
	}{
		{
			name:      "Uppercase only",
			plaintext: "HELLO WORLD",
			shift:     3,
			want:      "KHOOR ZRUOG",
		},
		{
			name:      "Lowercase only",
			plaintext: "hello world",
			shift:     3,
			want:      "khoor zruog",
		},
		{
			name:      "Mixed case with punctuation",
			plaintext: "Hello, World!",
			shift:     3,
			want:      "Khoor, Zruog!",
		},
		{
			name:      "Shift zero (no change)",
			plaintext: "Hello, World!",
			shift:     0,
			want:      "Hello, World!",
		},
		{
			name:      "Wraparound at end of alphabet",
			plaintext: "XYZ xyz",
			shift:     4,
			want:      "BCD bcd",
		},
		{
			name:      "Numbers and symbols pass through",
			plaintext: "Go 1.21 (2025) — OK?",
			shift:     5,
			want:      "Lt 1.21 (2025) — TP?",
		},
		{
			name:      "Accented letters (left unchanged)",
			plaintext: "Café Über",
			shift:     2,
			want:      "Eché Üdgt", // Only ASCII letters shift; é/Ü/ä, etc., remain as-is except ASCII chars next to them
		},
		{
			name:      "Emoji pass through",
			plaintext: "Hi 🙂",
			shift:     7,
			want:      "Op 🙂",
		},
		{
			name:      "Negative shift",
			plaintext: "Khoor, Zruog!",
			shift:     -3,
			want:      "Hello, World!",
		},
		{
			name:      "Large positive shift (normalized)",
			plaintext: "Hello, World!",
			shift:     29, // 29 ≡ 3 (mod 26)
			want:      "Khoor, Zruog!",
		},
		{
			name:      "Large negative shift (normalized)",
			plaintext: "Hello, World!",
			shift:     -55, // -55 ≡ -3 ≡ 23 (mod 26)
			want:      "Ebiil, Tloia!",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := caesar.Encrypt(testCase.plaintext, testCase.shift)
			if err != nil {
				t.Fatalf("Encrypt() unexpected error: %v", err)
			}

			if got != testCase.want {
				t.Fatalf("Encrypt() got %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestDecrypt_BasicCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		ciphertext string
		shift      int
		want       string
	}{
		{
			name:       "Round trip of example",
			ciphertext: "KHOOR, ZRUOG!",
			shift:      3,
			want:       "HELLO, WORLD!",
		},
		{
			name:       "Lowercase round trip",
			ciphertext: "khoor, zruog!",
			shift:      3,
			want:       "hello, world!",
		},
		{
			name:       "Mixed case with punctuation",
			ciphertext: "Khoor, Zruog!",
			shift:      3,
			want:       "Hello, World!",
		},
		{
			name:       "Negative shift decryption",
			ciphertext: "Hello, World!",
			shift:      -3,
			want:       "Khoor, Zruog!",
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := caesar.Decrypt(testCase.ciphertext, testCase.shift)
			if err != nil {
				t.Fatalf("Decrypt() unexpected error: %v", err)
			}

			if got != testCase.want {
				t.Fatalf("Decrypt() got %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestEmptyInputsReturnErrors(t *testing.T) {
	t.Parallel()

	if _, err := caesar.Encrypt("", 3); err == nil {
		t.Fatalf("Encrypt() expected error for empty plaintext, got nil")
	}

	if _, err := caesar.Decrypt("", 3); err == nil {
		t.Fatalf("Decrypt() expected error for empty ciphertext, got nil")
	}
}

func TestRoundTrip_AllShiftsAndCases(t *testing.T) {
	t.Parallel()

	samples := []string{
		"Hello, World!",
		"XYZ xyz",
		"The quick brown fox jumps over the lazy dog.",
		"Go 1.21 — stable-ish?",
		strings.Repeat("AbZy ", 5),
	}

	for shift := -104; shift <= 104; shift++ { // multiple wraps
		for _, msg := range samples {
			cipherText, err := caesar.Encrypt(msg, shift)
			if err != nil {
				t.Fatalf("Encrypt(%q, %d) error: %v", msg, shift, err)
			}

			plainText, err := caesar.Decrypt(cipherText, shift)
			if err != nil {
				t.Fatalf("Decrypt(%q, %d) error: %v", cipherText, shift, err)
			}

			if plainText != msg {
				t.Fatalf("round-trip failed for shift=%d: got %q, want %q", shift, plainText, msg)
			}
		}
	}
}

func TestNonLettersUnchanged(t *testing.T) {
	t.Parallel()

	input := "  \t\n.,:;!?()[]{}\"'`~@#$%^&*_+=|\\/<>0123456789🙂"

	got, err := caesar.Encrypt(input, 13)
	if err != nil {
		t.Fatalf("Encrypt() unexpected error: %v", err)
	}

	if got != input {
		t.Fatalf("non-letter characters should be unchanged.\n got: %q\nwant: %q", got, input)
	}
}

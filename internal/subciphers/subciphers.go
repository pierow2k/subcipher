// Package subciphers implements classic substitution ciphers.
package subciphers

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// alphabetSize is the number of letters in the English alphabet.
const alphabetSize = 26

var (
	// ErrEmptyCiphertext is returned when an empty ciphertext is supplied.
	ErrEmptyCiphertext = errors.New("ciphertext cannot be empty")
	// ErrEmptyPlaintext is returned when an empty plaintext is supplied.
	ErrEmptyPlaintext = errors.New("plaintext cannot be empty")
)

// TransformText is a generic helper that processes an input string. For each
// byte that is an ASCII letter, it calls the nextShift function to determine
// the shift amount and applies it. Non-ASCII letters are passed through
// unchanged. The nextShift function is expected to return the integer shift
// for the current letter and advance any internal state (like a key index).
func TransformText(input string, nextShift func() int) string {
	// Use strings.Builder for efficient string construction.
	var builder strings.Builder
	builder.Grow(len(input))

	// Iterate over the string, decoding one rune at a time. This allows us to
	// handle invalid UTF-8 sequences correctly.
	for len(input) > 0 {
		char, size := utf8.DecodeRuneInString(input)

		var base rune
		// Determine if the character is an ASCII letter and set its base ('A' or 'a').
		switch {
		case unicode.IsUpper(char) && char <= unicode.MaxASCII:
			base = 'A'
		case unicode.IsLower(char) && char <= unicode.MaxASCII:
			base = 'a'
		default:
			// If the character is not a letter (including invalid UTF-8 which
			// yields the replacement char), write the original bytes.
			builder.WriteString(input[:size])
			// Advance the input slice and continue to the next rune.
			input = input[size:]

			continue // Skip the cipher transformation.
		}

		// Get the specific shift for this character.
		shift := nextShift()
		// Apply the shift, handling negative shifts and wrapping around the alphabet.
		shiftedOffset := (int(char-base) + shift%alphabetSize + alphabetSize) % alphabetSize
		builder.WriteRune(rune(shiftedOffset) + base)

		// Advance the input slice by the size of the rune we just processed.
		input = input[size:]
	}

	return builder.String()
}

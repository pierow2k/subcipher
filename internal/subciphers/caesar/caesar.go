// Package caesar implements the classic Caesar substitution cipher.
package caesar

import "github.com/pierow2k/subcipher/internal/subciphers"

// Encrypt applies a Caesar cipher to the plaintext using the given shift,
// returning the corresponding ciphertext. It shifts ASCII letters (A–Z, a–z)
// while preserving case. Non-letter characters are passed through unchanged.
// An error is returned if the plaintext is empty.
func Encrypt(plaintext string, shift int) (string, error) {
	if plaintext == "" {
		return "", subciphers.ErrEmptyPlaintext
	}

	getShift := func() int {
		return shift
	}

	return subciphers.TransformText(plaintext, getShift), nil
}

// Decrypt reverses a Caesar cipher on the given ciphertext using the
// provided shift. It is equivalent to calling CaesarEncrypt with a negative
// shift. It returns an error if the ciphertext is empty.
func Decrypt(ciphertext string, shift int) (string, error) {
	if ciphertext == "" {
		return "", subciphers.ErrEmptyCiphertext
	}
	// Decryption is equivalent to encryption with a negative shift.
	return subciphers.TransformText(ciphertext, func() int {
		return -shift
	}), nil
}

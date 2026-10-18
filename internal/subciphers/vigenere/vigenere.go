// Package vigenere implements the classic Vigenère substitution cipher.
package vigenere

import (
	"errors"
	"unicode"

	"github.com/pierow2k/subcipher/internal/subciphers"
)

var (
	// ErrEmptyKey is returned when an empty key is supplied.
	ErrEmptyKey = errors.New("key cannot be empty")
	// ErrInvalidKey is returned when a key uses invalid characters.
	ErrInvalidKey = errors.New("key must contain only letters A–Z or a–z")
)

// Direction determines the sign of the shift applied by the Vigenère cipher.
type Direction int

const (
	// EncryptDirection applies a positive shift (+1).
	EncryptDirection Direction = 1
	// DecryptDirection applies a negative shift (-1).
	DecryptDirection Direction = -1
)

// vigenereKeyShifts converts an alphabetic key string into a slice of integer
// shifts (0-25). It validates that the key is not empty and contains only
// ASCII letters. Returns an error if the key is empty or contains non-letters.
func vigenereKeyShifts(key string) ([]int, error) {
	if key == "" {
		return nil, ErrEmptyKey
	}

	shifts := make([]int, len(key))
	for i, char := range key {
		if !unicode.IsLetter(char) {
			return nil, ErrInvalidKey
		}
		// Normalize to lowercase to calculate the shift value (0-25).
		shifts[i] = int(unicode.ToLower(char) - 'a')
	}

	return shifts, nil
}

// vigenere is the core implementation for the Vigenère cipher. It transforms
// the input text using the provided alphabetic key and a direction that
// determines whether the shift is applied positively (encrypt) or negatively
// (decrypt). It returns an error if the key is invalid.
func vigenere(input, key string, direction Direction) (string, error) {
	shifts, err := vigenereKeyShifts(key)
	if err != nil {
		return "", err
	}

	keyIndex := 0
	// nextShift provides the correct shift for the current letter and advances
	// the key index.
	nextShift := func() int {
		// Get the shift from the key, wrapping around if necessary.
		shift := shifts[keyIndex%len(shifts)]
		keyIndex++

		return shift * int(direction)
	}

	return subciphers.TransformText(input, nextShift), nil
}

// Encrypt applies the Vigenère cipher to the plaintext using the
// provided key, returning the corresponding ciphertext. The key loops
// automatically to match the plaintext length. Only ASCII letters (A–Z, a–z)
// are shifted, preserving case. Non-letter characters are passed through
// unchanged and do not consume a key character.
// It returns an error if the plaintext is empty or the key is invalid.
func Encrypt(plaintext, key string) (string, error) {
	if plaintext == "" {
		return "", subciphers.ErrEmptyPlaintext
	}

	return vigenere(plaintext, key, EncryptDirection)
}

// Decrypt reverses the Vigenère cipher on the ciphertext using the
// provided key, returning the original plaintext. Its behavior mirrors
// Encrypt, applying a negative shift for each character.
// It returns an error if the ciphertext is empty or the key is invalid.
func Decrypt(ciphertext, key string) (string, error) {
	if ciphertext == "" {
		return "", subciphers.ErrEmptyCiphertext
	}

	return vigenere(ciphertext, key, DecryptDirection)
}

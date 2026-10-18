package cmd

import (
	"fmt"
	"os"
	"strings"

	"github.com/pierow2k/subcipher/internal/subciphers"
	"github.com/pierow2k/subcipher/internal/subciphers/atbash"
	"github.com/pierow2k/subcipher/internal/subciphers/caesar"
	"github.com/pierow2k/subcipher/internal/subciphers/vigenere"
)

// CipherOperation represents the type of cipher operation to perform: either
// encryption or decryption.
type CipherOperation int

const (
	// Encrypt represents the encryption operation.
	Encrypt CipherOperation = iota
	// Decrypt represents the decryption operation.
	Decrypt
)

// applyCipher runs the encrypt or decrypt function selected by
// cipherOperation and wraps any error with the given context. It is the
// single place where the operation is resolved and errors are wrapped,
// so the individual cipher runners stay thin.
func applyCipher(
	inputText, errContext string,
	cipherOperation CipherOperation,
	encrypt, decrypt func(string) (string, error),
) (string, error) {
	cipher := encrypt
	if cipherOperation == Decrypt {
		cipher = decrypt
	}

	result, err := cipher(inputText)
	if err != nil {
		return "", fmt.Errorf("%s failed: %w", errContext, err)
	}

	return result, nil
}

// RunAtbashCipher encrypts inputText with the Atbash cipher, or decrypts it
// when cipherOperation is Decrypt. Empty input returns an error.
func RunAtbashCipher(inputText string, cipherOperation CipherOperation) (string, error) {
	return applyCipher(
		inputText, "atbash cipher", cipherOperation,
		func(text string) (string, error) {
			if text == "" {
				return "", subciphers.ErrEmptyPlaintext
			}

			return atbash.Encrypt(text), nil
		},
		func(text string) (string, error) {
			if text == "" {
				return "", subciphers.ErrEmptyCiphertext
			}

			return atbash.Decrypt(text), nil
		},
	)
}

// RunCaesarCipher encrypts inputText with a Caesar cipher using the given
// shift, or decrypts it when cipherOperation is Decrypt.
func RunCaesarCipher(inputText string, shift int, cipherOperation CipherOperation) (string, error) {
	return applyCipher(
		inputText, "caesar cipher", cipherOperation,
		func(text string) (string, error) { return caesar.Encrypt(text, shift) },
		func(text string) (string, error) { return caesar.Decrypt(text, shift) },
	)
}

// RunSubcipher encrypts inputText with a Vigenère cipher, or decrypts
// it when cipherOperation is Decrypt. If keyfile is non-empty, the key is
// read from that file (leading and trailing whitespace stripped) and
// overrides any value passed via key.
func RunSubcipher(inputText, key, keyfile string, cipherOperation CipherOperation) (string, error) {
	key, err := resolveVigenereKey(key, keyfile)
	if err != nil {
		return "", err
	}

	return applyCipher(
		inputText, "vigenère cipher", cipherOperation,
		func(text string) (string, error) { return vigenere.Encrypt(text, key) },
		func(text string) (string, error) { return vigenere.Decrypt(text, key) },
	)
}

// resolveVigenereKey reads and trims a key file when one is provided.
// Direct runner calls retain key-file precedence over the supplied key.
func resolveVigenereKey(key, keyfile string) (string, error) {
	if keyfile == "" {
		return key, nil
	}

	keyBytes, err := os.ReadFile(keyfile)
	if err != nil {
		return "", fmt.Errorf("failed to read key from file %s: %w", keyfile, err)
	}

	return strings.TrimSpace(string(keyBytes)), nil
}

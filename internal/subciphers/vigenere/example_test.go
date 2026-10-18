package vigenere_test

import (
	"fmt"

	"github.com/pierow2k/subcipher/internal/subciphers/vigenere"
)

// Encrypt encrypts plainteext string using the Vigener cipher.
func ExampleEncrypt() {
	// plainText represents the unencrypted plaintext message.
	plainText := "Attack at dawn!"
	// key is the key used for the cipher.
	key := "lemon"

	cipherText, err := vigenere.Encrypt(plainText, key)
	if err != nil {
		panic(err)
	}

	// print the resulting ciphertext
	fmt.Println(cipherText)

	// Output:
	// Lxfopv ef rnhr!
}

// Decrypt decrypts ciphertext string using the Vigener cipher.
func ExampleDecrypt() {
	// cipherText represents the encyrypted message.
	cipherText := "Lxfopv ef rnhr!"
	// key is the key used for the cipher.
	key := "lemon"

	plainText, err := vigenere.Decrypt(cipherText, key)
	if err != nil {
		panic(err)
	}

	// print the resulting plaintext
	fmt.Println(plainText)

	// Output:
	// Attack at dawn!
}

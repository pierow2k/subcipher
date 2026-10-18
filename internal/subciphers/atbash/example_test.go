package atbash_test

import (
	"fmt"

	"github.com/pierow2k/subcipher/internal/subciphers/atbash"
)

// Encrypt encrypts plainteext string using the Atbash cipher.
func ExampleEncrypt() {
	// plainText represents the unencrypted plaintext message.
	plainText := "Hello, World!"
	cipherText := atbash.Encrypt(plainText)

	// print the resulting ciphertext
	fmt.Println(cipherText)

	// Output:
	// Svool, Dliow!
}

// Decrypt decrypts ciphertext string using the Atbash cipher.
func ExampleDecrypt() {
	// cipherText represents the encyrypted message.
	cipherText := "Svool, Dliow!"

	plainText := atbash.Decrypt(cipherText)

	// print the resulting plaintext
	fmt.Println(plainText)

	// Output:
	// Hello, World!
}

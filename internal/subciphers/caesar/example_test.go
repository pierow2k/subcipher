package caesar_test

import (
	"fmt"

	"github.com/pierow2k/subcipher/internal/subciphers/caesar"
)

// Encrypt encrypts plainteext string using the Caesar cipher.
func ExampleEncrypt() {
	// plainText represents the unencrypted plaintext message.
	plainText := "Hello, World!"
	// shift represents the shift used for the Caesar cipher.
	shift := 3

	cipherText, err := caesar.Encrypt(plainText, shift)
	if err != nil {
		panic(err)
	}

	// print the resulting ciphertext
	fmt.Println(cipherText)

	// Output:
	// Khoor, Zruog!
}

// Decrypt decrypts ciphertext string using the Caesar cipher.
func ExampleDecrypt() {
	// cipherText represents the encyrypted message.
	cipherText := "Khoor, Zruog!"
	// shift represents the shift used for the Caesar cipher.
	shift := 3

	plainText, err := caesar.Decrypt(cipherText, shift)
	if err != nil {
		panic(err)
	}

	// print the resulting plaintext
	fmt.Println(plainText)

	// Output:
	// Hello, World!
}

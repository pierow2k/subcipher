// Package atbash implements the Atbash substitution cipher, an ancient
// Hebrew cipher in which each letter is replaced by its "mirror" in the
// alphabet:
//
//	Plain:  A B C D E F G H I J K L M N O P Q R S T U V W X Y Z
//	Cipher: Z Y X W V U T S R Q P O N M L K J I H G F E D C B A
//
// The mapping is its own inverse (an involution), so encrypting a message
// twice yields the original message. Non-alphabetic characters pass
// through unchanged, and letter case is preserved.
package atbash

import "strings"

// Encrypt transforms plaintext into Atbash ciphertext.
func Encrypt(plaintext string) string {
	return transform(plaintext)
}

// Decrypt recovers plaintext from Atbash ciphertext. Because the Atbash
// mapping is symmetric, decryption is identical to encryption.
func Decrypt(ciphertext string) string {
	return transform(ciphertext)
}

// transform mirrors every ASCII letter around the middle of the alphabet:
// 'a' + 'z' - letter for lowercase, 'A' + 'Z' - letter for uppercase.
func transform(text string) string {
	return strings.Map(func(letter rune) rune {
		switch {
		case 'A' <= letter && letter <= 'Z':
			return 'A' + 'Z' - letter
		case 'a' <= letter && letter <= 'z':
			return 'a' + 'z' - letter
		default:
			return letter
		}
	}, text)
}

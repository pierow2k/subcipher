package cmd

import "github.com/spf13/cobra"

// newEncryptCmd groups the ciphers available for encryption.
func newEncryptCmd() *cobra.Command {
	command := &cobra.Command{
		Use:   "encrypt <cipher>",
		Short: "Encrypt plaintext using a classic substitution cipher",
		Long: `Encrypt plaintext by choosing a cipher subcommand.
Use "subcipher encrypt <cipher> --help" for cipher-specific options.
Input can be provided as arguments or piped via stdin.`,
		Example: `  subcipher encrypt atbash "Hello, World!"
  subcipher encrypt caesar --shift 3 "HELLO"
  subcipher encrypt vigenere --key "LEMON" "ATTACK AT DAWN"`,
		Args: cobra.NoArgs,
		RunE: requireCipher,
	}
	command.AddCommand(newAtbashCmd(Encrypt), newCaesarCmd(Encrypt), newVigenereCmd(Encrypt))

	return command
}

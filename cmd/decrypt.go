package cmd

import "github.com/spf13/cobra"

// newDecryptCmd groups the ciphers available for decryption.
func newDecryptCmd() *cobra.Command {
	command := &cobra.Command{
		Use:   "decrypt <cipher>",
		Short: "Decrypt ciphertext using a classic substitution cipher",
		Long: `Decrypt ciphertext by choosing a cipher subcommand.
Use "subcipher decrypt <cipher> --help" for cipher-specific options.
Input can be provided as arguments or piped via stdin.`,
		Example: `  echo "Svool, Dliow!" | subcipher decrypt atbash
  subcipher decrypt caesar --shift 3 "KHOOR"
  subcipher decrypt vigenere --key "LEMON" "LXFOPV EF RNHR"`,
		Args: cobra.NoArgs,
		RunE: requireCipher,
	}
	command.AddCommand(newAtbashCmd(Decrypt), newCaesarCmd(Decrypt), newVigenereCmd(Decrypt))

	return command
}

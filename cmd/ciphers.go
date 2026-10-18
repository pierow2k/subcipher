package cmd

import (
	"errors"

	"github.com/spf13/cobra"
)

var (
	errEmptyKeyFlag     = errors.New("--key must not be empty")
	errEmptyKeyfileFlag = errors.New("--keyfile must not be empty")
	errEmptyKeyfile     = errors.New("vigenère key file must not be empty")
)

// newAtbashCmd configures an Atbash cipher for the given operation.
func newAtbashCmd(operation CipherOperation) *cobra.Command {
	return &cobra.Command{
		Use:   "atbash [text]",
		Short: "Apply the Atbash cipher without a key",
		Long: `Apply the Atbash cipher to arguments or piped stdin.
Atbash mirrors ASCII letters (A becomes Z, B becomes Y), preserving case.
Other characters pass through unchanged. No key or shift is required.
Input is trimmed and must not be empty.`,
		Example: `  subcipher encrypt atbash "Hello, World!"
  echo "Svool, Dliow!" | subcipher decrypt atbash`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCipher(cmd, args, func(text string) (string, error) {
				return RunAtbashCipher(text, operation)
			})
		},
	}
}

// newCaesarCmd configures a Caesar cipher for the given operation.
func newCaesarCmd(operation CipherOperation) *cobra.Command {
	var shift int

	command := &cobra.Command{
		Use:   "caesar [text]",
		Short: "Apply the Caesar cipher with an explicit shift",
		Long: `Apply the Caesar cipher to arguments or piped stdin.
The --shift flag is required; zero and negative shifts are accepted.`,
		Example: `  subcipher encrypt caesar --shift 3 "HELLO"
  subcipher decrypt caesar -s 3 "KHOOR"`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCipher(cmd, args, func(text string) (string, error) {
				return RunCaesarCipher(text, shift, operation)
			})
		},
	}
	command.Flags().IntVarP(&shift, "shift", "s", 0, "Caesar cipher shift value (required)")

	if err := command.MarkFlagRequired("shift"); err != nil {
		panic(err) // The flag is registered immediately above.
	}

	return command
}

// newVigenereCmd configures a Vigenère cipher for the given operation.
func newVigenereCmd(operation CipherOperation) *cobra.Command {
	var key, keyfile string

	command := &cobra.Command{
		Use:   "vigenere [text]",
		Short: "Apply the Vigenère cipher with a key or key file",
		Long: `Apply the Vigenère cipher to arguments or piped stdin.
Provide exactly one of --key or --keyfile. Neither value may be empty.`,
		Example: `  subcipher encrypt vigenere --key "LEMON" "ATTACK AT DAWN"
  subcipher encrypt vigenere --keyfile /path/to/key.txt "SECRET MESSAGE"
  echo "LXFOPV EF RNHR" | subcipher decrypt vigenere -k "LEMON"`,
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cmd.Flags().Changed("key") && key == "" {
				return errEmptyKeyFlag
			}

			if cmd.Flags().Changed("keyfile") && keyfile == "" {
				return errEmptyKeyfileFlag
			}

			resolvedKey, err := resolveVigenereKey(key, keyfile)
			if err != nil {
				return err
			}

			if resolvedKey == "" {
				return errEmptyKeyfile
			}

			return runCipher(cmd, args, func(text string) (string, error) {
				return RunSubcipher(text, resolvedKey, "", operation)
			})
		},
	}
	command.Flags().StringVarP(&key, "key", "k", "", "Vigenère cipher key")
	command.Flags().StringVar(&keyfile, "keyfile", "", "Path to a file containing the Vigenère key")
	command.MarkFlagsOneRequired("key", "keyfile")
	command.MarkFlagsMutuallyExclusive("key", "keyfile")

	return command
}

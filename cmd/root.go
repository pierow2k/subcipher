// Package cmd implements the command-line interface for the subcipher
// application.
//
// It defines the root command along with the encrypt and decrypt
// subcommands, each with explicit Atbash, Caesar, and Vigenère cipher subcommands.
package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

// The following values are placeholders. They are overwritten by the
// linker (-ldflags "-X ...") at compile time, as configured in the Makefile.
var (
	// Version is the semantic version of the binary.
	Version = "v0.0.0-dev"

	// BuildDate is the timestamp of when the binary was built.
	BuildDate = "YYYY-MM-DDTHH:MM:SS-0000"

	// CopyrightDate is the year used in the version banner.
	CopyrightDate = "2026"

	// License is the license notice shown in the version banner.
	License = "Licensed under the MIT License <https://opensource.org/licenses/MIT>"
)

var (
	// ErrNoInput is returned when neither a command-line argument nor
	// piped stdin data is provided.
	ErrNoInput = errors.New("input must be provided either as an argument or via stdin")

	errMissingCipher = errors.New("requires a cipher")
)

// newRootCmd builds an independent command tree for each invocation.
func newRootCmd() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:   "subcipher",
		Short: "A simple command-line tool for encryption using classic substitution ciphers.",
		Long: `subcipher encrypts and decrypts text using classic substitution ciphers.
Choose an operation (encrypt or decrypt), then a cipher (atbash, caesar, or vigenere).
Input can be provided as arguments or piped via stdin.`,
		Args: cobra.NoArgs,
		Example: `  # Atbash encrypt without a key
  subcipher encrypt atbash "Hello, World!"

  # Atbash decrypt from stdin
  echo "Svool, Dliow!" | subcipher decrypt atbash

  # Caesar encrypt with a shift of 3
  subcipher encrypt caesar --shift 3 "THE QUICK BROWN FOX"

  # Caesar decrypt with a shift of 3
  subcipher decrypt caesar --shift 3 "WKH TXLFN EURZQ IRA"

  # Vigenère encrypt from argument
  subcipher encrypt vigenere --key "LEMON" "ATTACK AT DAWN"

  # Vigenère decrypt from stdin
  echo "LXFOPV EF RNHR" | subcipher decrypt vigenere --key "LEMON"

  # Vigenère encrypt using a key from a file
  subcipher encrypt vigenere --keyfile /path/to/key.txt "SECRET MESSAGE"`,
		Version: fmt.Sprintf(
			"%s - built %s\nCopyright © %s Pierow2k\n%s",
			Version,
			BuildDate,
			CopyrightDate,
			License,
		),
	}

	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.AddCommand(newEncryptCmd(), newDecryptCmd())

	return rootCmd
}

// Execute runs the application's root command. It is the single entry
// point for the CLI and exits with status code 1 if the command fails.
func Execute() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

// requireCipher handles operation commands invoked without a cipher.
func requireCipher(cmd *cobra.Command, _ []string) error {
	return fmt.Errorf("%s %w; see %q", cmd.CommandPath(), errMissingCipher, cmd.CommandPath()+" --help")
}

// getInput joins arguments with spaces, or reads from input when arguments
// are absent. Interactive terminals are not read, to avoid blocking for input.
func getInput(input io.Reader, args []string) (string, error) {
	if len(args) > 0 {
		return strings.Join(args, " "), nil
	}

	if file, ok := input.(*os.File); ok {
		stat, err := file.Stat()
		if err != nil {
			return "", fmt.Errorf("failed to inspect stdin: %w", err)
		}

		if stat.Mode()&os.ModeCharDevice != 0 {
			return "", ErrNoInput
		}
	}

	inputBytes, err := io.ReadAll(input)
	if err != nil {
		return "", fmt.Errorf("failed to read from stdin: %w", err)
	}

	return string(inputBytes), nil
}

// runCipher handles input and output for a configured cipher. Command handlers
// validate their options before calling it, so flag errors never read stdin.
func runCipher(cmd *cobra.Command, args []string, cipher func(string) (string, error)) error {
	inputText, err := getInput(cmd.InOrStdin(), args)
	if err != nil {
		return err
	}

	result, err := cipher(strings.TrimSpace(inputText))
	if err != nil {
		return err
	}

	if _, err := fmt.Fprintln(cmd.OutOrStdout(), result); err != nil {
		return fmt.Errorf("failed to write result: %w", err)
	}

	return nil
}

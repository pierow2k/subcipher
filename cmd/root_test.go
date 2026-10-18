package cmd_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/pierow2k/subcipher/cmd"
	"github.com/pierow2k/subcipher/internal/subciphers"
)

func TestRunAtbashCipher(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		input     string
		operation cmd.CipherOperation
		want      string
		wantErr   error
	}{
		{"Encrypt", "Hello, World! 123 — café \u4e16\u754c", cmd.Encrypt, "Svool, Dliow! 123 — xzué \u4e16\u754c", nil},
		{"Decrypt", "Svool, Dliow! 123 — xzué \u4e16\u754c", cmd.Decrypt, "Hello, World! 123 — café \u4e16\u754c", nil},
		{"Preserve whitespace", "  HELLO\n", cmd.Encrypt, "  SVOOL\n", nil},
		{"Empty plaintext", "", cmd.Encrypt, "", subciphers.ErrEmptyPlaintext},
		{"Empty ciphertext", "", cmd.Decrypt, "", subciphers.ErrEmptyCiphertext},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			got, err := cmd.RunAtbashCipher(test.input, test.operation)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf("error = %v, want %v", err, test.wantErr)
			}

			if test.wantErr != nil && err.Error() != "atbash cipher failed: "+test.wantErr.Error() {
				t.Errorf("error missing cipher context: %v", err)
			}

			if got != test.want {
				t.Errorf("output = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRunAtbashCipherRoundTrip(t *testing.T) {
	t.Parallel()

	const input = "  Atbash 123 — café \u4e16\u754c!\n"

	encrypted, err := cmd.RunAtbashCipher(input, cmd.Encrypt)
	if err != nil {
		t.Fatal(err)
	}

	decrypted, err := cmd.RunAtbashCipher(encrypted, cmd.Decrypt)
	if err != nil {
		t.Fatal(err)
	}

	if decrypted != input {
		t.Errorf("round trip = %q, want %q", decrypted, input)
	}
}

func TestRunCaesarCipher(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		inputText       string
		shift           int
		cipherOperation cmd.CipherOperation
		want            string
		wantErr         bool
	}{
		{
			name:            "Encrypt simple text",
			inputText:       "Hello, World!",
			shift:           3,
			cipherOperation: cmd.Encrypt,
			want:            "Khoor, Zruog!",
			wantErr:         false,
		},
		{
			name:            "Decrypt simple text",
			inputText:       "Khoor, Zruog!",
			shift:           3,
			cipherOperation: cmd.Decrypt,
			want:            "Hello, World!",
			wantErr:         false,
		},
		{
			name:            "Encrypt with negative shift",
			inputText:       "Khoor, Zruog!",
			shift:           -3,
			cipherOperation: cmd.Encrypt,
			want:            "Hello, World!",
			wantErr:         false,
		},
		{
			name:            "Empty input should error",
			inputText:       "",
			shift:           5,
			cipherOperation: cmd.Encrypt,
			wantErr:         true,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, gotErr := cmd.RunCaesarCipher(testCase.inputText, testCase.shift, testCase.cipherOperation)
			if (gotErr != nil) != testCase.wantErr {
				t.Errorf("RunCaesarCipher() error = %v, wantErr %v", gotErr, testCase.wantErr)

				return
			}

			if got != testCase.want {
				t.Errorf("RunCaesarCipher() = %v, want %v", got, testCase.want)
			}
		})
	}
}

// TestRunSubcipher provides tests for the RunSubcipher function.
//
//nolint:errcheck,funlen
func TestRunSubcipher(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		inputText       string
		key             string
		keyfile         string
		cipherOperation cmd.CipherOperation
		want            string
		wantErr         bool
	}{
		{
			name:            "Encrypt classic example",
			inputText:       "ATTACKATDAWN",
			key:             "LEMON",
			keyfile:         "",
			cipherOperation: cmd.Encrypt,
			want:            "LXFOPVEFRNHR",
			wantErr:         false,
		},
		{
			name:            "Decrypt classic example",
			inputText:       "LXFOPVEFRNHR",
			key:             "LEMON",
			keyfile:         "",
			cipherOperation: cmd.Decrypt,
			want:            "ATTACKATDAWN",
			wantErr:         false,
		},
		{
			name:            "Encrypt with mixed case and punctuation",
			inputText:       "Hello, World!",
			key:             "Key",
			keyfile:         "",
			cipherOperation: cmd.Encrypt,
			want:            "Rijvs, Uyvjn!",
			wantErr:         false,
		},
		{
			name:            "Decrypt with mixed case and punctuation",
			inputText:       "Rijvs, Uyvjn!",
			key:             "Key",
			keyfile:         "",
			cipherOperation: cmd.Decrypt,
			want:            "Hello, World!",
			wantErr:         false,
		},
		{
			name:            "Encrypt using key from file",
			inputText:       "SECRET MESSAGE",
			key:             "",
			keyfile:         "temp_key_file_encrypt.txt", // This will be created dynamically
			cipherOperation: cmd.Encrypt,
			want:            "UMRYIK OMHZEXG", // Encrypted with "CIPHER"
			wantErr:         false,
		},
		{
			name:            "Decrypt using key from file",
			inputText:       "UMRYIK OMHZEXG",
			key:             "",
			keyfile:         "temp_key_file_decrypt.txt", // This will be created dynamically
			cipherOperation: cmd.Decrypt,
			want:            "SECRET MESSAGE", // Decrypted with "CIPHER"
			wantErr:         false,
		},
		{
			name:            "Keyfile takes precedence over key string",
			inputText:       "TEST",
			key:             "ABC",                          // This should be ignored
			keyfile:         "temp_key_file_precedence.txt", // This will be created dynamically with "XYZ"
			cipherOperation: cmd.Encrypt,
			want:            "QCRQ", // Encrypted with "XYZ"
			wantErr:         false,
		},
		{
			name:            "Error on empty input text",
			inputText:       "",
			key:             "LEMON",
			keyfile:         "",
			cipherOperation: cmd.Encrypt,
			want:            "",
			wantErr:         true,
		},
		{
			name:            "Error on invalid key (contains numbers)",
			inputText:       "some text",
			key:             "KEY1",
			keyfile:         "",
			cipherOperation: cmd.Encrypt,
			want:            "",
			wantErr:         true,
		},
		{
			name:            "Error on non-existent keyfile",
			inputText:       "some text",
			key:             "",
			keyfile:         "non_existent_key.txt",
			cipherOperation: cmd.Encrypt,
			want:            "",
			wantErr:         true,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			// Handle temporary keyfile creation for specific tests
			if strings.HasPrefix(testCase.keyfile, "temp_key_file_") {
				tempFile, err := os.CreateTemp(t.TempDir(), testCase.keyfile)
				if err != nil {
					t.Fatalf("failed to create temp file %s: %v", testCase.keyfile, err)
				}
				defer os.Remove(tempFile.Name()) // Clean up the file
				defer tempFile.Close()           // Close the file handle

				keyContent := "CIPHER" // Default key content
				if testCase.name == "Keyfile takes precedence over key string" {
					keyContent = "XYZ"
				}

				if _, err := tempFile.WriteString(keyContent); err != nil {
					t.Fatalf("failed to write to temp file %s: %v", tempFile.Name(), err)
				}

				testCase.keyfile = tempFile.Name() // Update test case with actual temp file path
			}

			got, gotErr := cmd.RunSubcipher(testCase.inputText, testCase.key, testCase.keyfile, testCase.cipherOperation)
			if (gotErr != nil) != testCase.wantErr {
				t.Errorf("RunSubcipher() error = %v, wantErr %v", gotErr, testCase.wantErr)

				return
			}

			if testCase.wantErr { // If an error was expected and received, we don't check 'got'
				return
			}

			if got != testCase.want {
				t.Errorf("RunSubcipher() = %v, want %v", got, testCase.want)
			}
		})
	}
}

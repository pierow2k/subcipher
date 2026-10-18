package cmd

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/pierow2k/subcipher/internal/subciphers"
)

func TestAtbashCommands(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		args  []string
		stdin string
		want  string
	}{
		{"Arguments", []string{"Hello,", "World!"}, "IGNORED", "Svool, Dliow!\n"},
		{"Ciphertext", []string{"Svool, Dliow!"}, "", "Hello, World!\n"},
		{"Stdin", nil, "  Hello, World!\n", "Svool, Dliow!\n"},
		{"Trim arguments", []string{"  Hello, World!\t"}, "IGNORED", "Svool, Dliow!\n"},
		{"Flag terminator", []string{"--", "--HELLO"}, "", "--SVOOL\n"},
		{"Unicode and digits", []string{"Hello 123 — café \u4e16\u754c!"}, "", "Svool 123 — xzué \u4e16\u754c!\n"},
	}
	for _, operation := range []string{"encrypt", "decrypt"} {
		for _, test := range tests {
			t.Run(operation+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				args := append([]string{operation, "atbash"}, test.args...)

				output, err := executeCLI(args, strings.NewReader(test.stdin))
				if err != nil {
					t.Fatal(err)
				}

				if output != test.want {
					t.Errorf("output = %q, want %q", output, test.want)
				}
			})
		}
	}
}

func TestAtbashEmptyInput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		args  []string
		stdin string
	}{
		{"Empty argument", []string{""}, "IGNORED"},
		{"Whitespace argument", []string{" \t\n"}, "IGNORED"},
		{"Empty stdin", nil, ""},
		{"Whitespace stdin", nil, " \t\n"},
	}
	for _, operation := range []string{"encrypt", "decrypt"} {
		for _, test := range tests {
			t.Run(operation+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				args := append([]string{operation, "atbash"}, test.args...)

				output, err := executeCLI(args, strings.NewReader(test.stdin))

				wantErr := subciphers.ErrEmptyPlaintext
				if operation == "decrypt" {
					wantErr = subciphers.ErrEmptyCiphertext
				}

				if !errors.Is(err, wantErr) {
					t.Errorf("error = %v, want %v", err, wantErr)
				}

				if output != "" {
					t.Errorf("unexpected output: %q", output)
				}
			})
		}
	}
}

func TestAtbashArgumentsDoNotReadInput(t *testing.T) {
	t.Parallel()

	for _, operation := range []string{"encrypt", "decrypt"} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()

			input := &observedReader{}

			if _, err := executeCLI([]string{operation, "atbash", "HELLO"}, input); err != nil {
				t.Fatal(err)
			}

			if input.reads != 0 {
				t.Errorf("read stdin %d times despite input arguments", input.reads)
			}
		})
	}
}

func TestAtbashRejectsCipherFlags(t *testing.T) {
	t.Parallel()

	for _, operation := range []string{"encrypt", "decrypt"} {
		for _, flag := range []string{"--shift", "--key", "--keyfile"} {
			t.Run(operation+"/"+flag, func(t *testing.T) {
				t.Parallel()

				input := &observedReader{}

				output, err := executeCLI([]string{operation, "atbash", flag, "3"}, input)
				if err == nil || !strings.Contains(err.Error(), "unknown flag: "+flag) {
					t.Errorf("error = %v, want unknown flag: %s", err, flag)
				}

				if input.reads != 0 {
					t.Errorf("read stdin %d times before reporting configuration error", input.reads)
				}

				if output != "" {
					t.Errorf("unexpected output: %q", output)
				}
			})
		}
	}
}

func TestAtbashTerminalInput(t *testing.T) {
	t.Parallel()

	// The null device exercises the terminal detection used by getInput.
	terminal, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := terminal.Close(); err != nil {
			t.Error(err)
		}
	})

	for _, operation := range []string{"encrypt", "decrypt"} {
		output, err := executeCLI([]string{operation, "atbash"}, terminal)
		if !errors.Is(err, ErrNoInput) {
			t.Errorf("%s error = %v, want ErrNoInput", operation, err)
		}

		if output != "" {
			t.Errorf("%s unexpected output: %q", operation, output)
		}
	}
}

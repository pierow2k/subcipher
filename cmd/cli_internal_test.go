package cmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func executeCLI(args []string, input io.Reader) (string, error) {
	command := newRootCmd()

	var output bytes.Buffer
	command.SetOut(&output)
	command.SetErr(&output)
	command.SetIn(input)
	command.SetArgs(args)
	command.SilenceErrors = true
	command.SilenceUsage = true
	err := command.Execute()

	return output.String(), err
}

//nolint:funlen // End-to-end cases cover the operation/cipher and input combinations.
func TestCipherCommands(t *testing.T) {
	t.Parallel()

	keyfile := filepath.Join(t.TempDir(), "key.txt")
	if err := os.WriteFile(keyfile, []byte("  LEMON\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		args  []string
		stdin string
		want  string
	}{
		{
			name: "Caesar encrypt arguments",
			args: []string{"encrypt", "caesar", "--shift", "3", "Hello,", "World!"},
			want: "Khoor, Zruog!\n",
		},
		{
			name:  "Caesar decrypt stdin and short shift",
			args:  []string{"decrypt", "caesar", "-s", "3"},
			stdin: "  Khoor, Zruog!\n",
			want:  "Hello, World!\n",
		},
		{
			name:  "Caesar encrypt stdin",
			args:  []string{"encrypt", "caesar", "--shift", "3"},
			stdin: "HELLO\n",
			want:  "KHOOR\n",
		},
		{
			name: "Caesar decrypt arguments",
			args: []string{"decrypt", "caesar", "--shift", "3", "KHOOR"},
			want: "HELLO\n",
		},
		{
			name: "Caesar explicit zero",
			args: []string{"encrypt", "caesar", "--shift", "0", "HELLO"},
			want: "HELLO\n",
		},
		{
			name: "Caesar negative shift",
			args: []string{"encrypt", "caesar", "--shift", "-3", "KHOOR"},
			want: "HELLO\n",
		},
		{
			name: "Caesar decrypt negative shift",
			args: []string{"decrypt", "caesar", "--shift=-3", "HELLO"},
			want: "KHOOR\n",
		},
		{
			name: "Vigenere encrypt arguments and short key",
			args: []string{"encrypt", "vigenere", "-k", "LEMON", "ATTACK", "AT", "DAWN"},
			want: "LXFOPV EF RNHR\n",
		},
		{
			name: "Vigenere decrypt arguments",
			args: []string{"decrypt", "vigenere", "--key", "LEMON", "LXFOPV EF RNHR"},
			want: "ATTACK AT DAWN\n",
		},
		{
			name:  "Vigenere encrypt stdin",
			args:  []string{"encrypt", "vigenere", "--key", "LEMON"},
			stdin: "ATTACK AT DAWN\n",
			want:  "LXFOPV EF RNHR\n",
		},
		{
			name:  "Vigenere decrypt stdin",
			args:  []string{"decrypt", "vigenere", "--key", "LEMON"},
			stdin: "LXFOPV EF RNHR\n",
			want:  "ATTACK AT DAWN\n",
		},
		{
			name: "Vigenere encrypt key file",
			args: []string{"encrypt", "vigenere", "--keyfile", keyfile, "ATTACK AT DAWN"},
			want: "LXFOPV EF RNHR\n",
		},
		{
			name:  "Vigenere decrypt key file from stdin",
			args:  []string{"decrypt", "vigenere", "--keyfile", keyfile},
			stdin: "LXFOPV EF RNHR\n",
			want:  "ATTACK AT DAWN\n",
		},
		{
			name:  "Arguments take precedence and are trimmed",
			args:  []string{"encrypt", "caesar", "-s", "3", " HELLO "},
			stdin: "IGNORED",
			want:  "KHOOR\n",
		},
		{
			name: "Dash-prefixed text after flag terminator",
			args: []string{"encrypt", "caesar", "-s", "3", "--", "--HELLO"},
			want: "--KHOOR\n",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			output, err := executeCLI(test.args, strings.NewReader(test.stdin))
			if err != nil {
				t.Fatal(err)
			}

			if output != test.want {
				t.Errorf("output = %q, want %q", output, test.want)
			}
		})
	}
}

type observedReader struct {
	reads int
}

func (reader *observedReader) Read(_ []byte) (int, error) {
	reader.reads++

	return 0, io.EOF
}

func TestCipherConfigurationErrorsDoNotReadInput(t *testing.T) {
	t.Parallel()

	emptyKeyfile := filepath.Join(t.TempDir(), "empty.txt")
	if err := os.WriteFile(emptyKeyfile, []byte(" \n\t"), 0o600); err != nil {
		t.Fatal(err)
	}

	missingKeyfile := filepath.Join(t.TempDir(), "missing.txt")

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"Missing cipher", nil, "requires a cipher"},
		{"Unknown cipher", []string{"unknown"}, "unknown command"},
		{"Missing shift", []string{"caesar"}, `required flag(s) "shift" not set`},
		{"Invalid shift", []string{"caesar", "--shift", "abc"}, "invalid argument"},
		{"Caesar rejects key", []string{"caesar", "--key", "LEMON"}, "unknown flag: --key"},
		{"Caesar rejects keyfile", []string{"caesar", "--keyfile", missingKeyfile}, "unknown flag: --keyfile"},
		{"Missing key source", []string{"vigenere"}, "at least one of the flags"},
		{
			"Both key sources",
			[]string{"vigenere", "--key", "LEMON", "--keyfile", missingKeyfile},
			"none of the others can be",
		},
		{"Both empty key sources", []string{"vigenere", "--key=", "--keyfile="}, "none of the others can be"},
		{"Empty key", []string{"vigenere", "--key="}, "--key must not be empty"},
		{"Empty keyfile path", []string{"vigenere", "--keyfile="}, "--keyfile must not be empty"},
		{"Empty keyfile contents", []string{"vigenere", "--keyfile", emptyKeyfile}, "key file must not be empty"},
		{"Unreadable keyfile", []string{"vigenere", "--keyfile", missingKeyfile}, "failed to read key from file"},
		{"Vigenere rejects shift", []string{"vigenere", "--shift", "3"}, "unknown flag: --shift"},
		{"Legacy Vigenere", []string{"--key", "LEMON"}, "unknown flag: --key"},
		{"Legacy Caesar", []string{"--shift", "3"}, "unknown flag: --shift"},
		{"Old documented shift spelling", []string{"caesar", "--caesar-shift", "3"}, "unknown flag: --caesar-shift"},
	}
	for _, operation := range []string{"encrypt", "decrypt"} {
		for _, test := range tests {
			t.Run(operation+"/"+test.name, func(t *testing.T) {
				t.Parallel()

				input := &observedReader{}

				args := append([]string{operation}, test.args...)

				output, err := executeCLI(args, input)
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("error = %v, want containing %q", err, test.want)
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

func TestCommandHelp(t *testing.T) {
	t.Parallel()

	cipherFlags := []string{"--shift", "--key", "--keyfile"}

	tests := []struct {
		name      string
		args      []string
		want      []string
		wantFlags []string
		noFlags   []string
	}{
		{"Root", nil, []string{"encrypt", "decrypt", "atbash"}, nil, cipherFlags},
		{"Encrypt", []string{"encrypt"}, []string{"atbash", "caesar", "vigenere"}, nil, cipherFlags},
		{"Decrypt", []string{"decrypt"}, []string{"atbash", "caesar", "vigenere"}, nil, cipherFlags},
		{"Atbash encrypt", []string{"encrypt", "atbash"}, nil, nil, cipherFlags},
		{"Atbash decrypt", []string{"decrypt", "atbash"}, nil, nil, cipherFlags},
		{"Caesar encrypt", []string{"encrypt", "caesar"}, nil, []string{"-s, --shift"}, []string{"--key", "--keyfile"}},
		{"Caesar decrypt", []string{"decrypt", "caesar"}, nil, []string{"-s, --shift"}, []string{"--key", "--keyfile"}},
		{"Vigenere encrypt", []string{"encrypt", "vigenere"}, nil, []string{"-k, --key", "--keyfile"}, []string{"--shift"}},
		{"Vigenere decrypt", []string{"decrypt", "vigenere"}, nil, []string{"-k, --key", "--keyfile"}, []string{"--shift"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			input := &observedReader{}

			output, err := executeCLI(append(test.args, "--help"), input)
			if err != nil {
				t.Fatal(err)
			}

			assertContainsAll(t, output, test.want...)

			_, flags, found := strings.Cut(output, "\nFlags:\n")
			if !found {
				t.Fatalf("help missing flags section: %s", output)
			}

			assertContainsAll(t, flags, test.wantFlags...)

			for _, unwanted := range test.noFlags {
				if strings.Contains(flags, unwanted) {
					t.Errorf("flags contain %q: %s", unwanted, flags)
				}
			}

			if input.reads != 0 {
				t.Errorf("help read stdin %d times", input.reads)
			}
		})
	}
}

func TestFreshCommandFlagState(t *testing.T) {
	t.Parallel()

	if _, err := executeCLI([]string{"encrypt", "caesar", "-s", "3", "HELLO"}, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}

	if _, err := executeCLI([]string{"encrypt", "caesar", "HELLO"}, strings.NewReader("")); err == nil {
		t.Fatal("previous command satisfied a fresh command's required shift")
	}

	if _, err := executeCLI([]string{"encrypt", "vigenere", "-k", "LEMON", "HELLO"}, strings.NewReader("")); err != nil {
		t.Fatal(err)
	}

	if _, err := executeCLI([]string{"encrypt", "vigenere", "HELLO"}, strings.NewReader("")); err == nil {
		t.Fatal("previous command satisfied a fresh command's required key")
	}
}

func TestCipherSiblingFlagState(t *testing.T) {
	t.Parallel()

	root := newRootCmd()

	encrypt, _, err := root.Find([]string{"encrypt", "caesar"})
	if err != nil {
		t.Fatal(err)
	}

	decrypt, _, err := root.Find([]string{"decrypt", "caesar"})
	if err != nil {
		t.Fatal(err)
	}

	if encrypt == decrypt {
		t.Fatal("operations share the same cipher command instance")
	}

	if err := encrypt.Flags().Set("shift", "3"); err != nil {
		t.Fatal(err)
	}

	if decrypt.Flags().Changed("shift") || decrypt.Flags().Lookup("shift").Value.String() != "0" {
		t.Fatal("cipher siblings share flag state")
	}
}

func TestCipherRuntimeErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		args []string
		want string
	}{
		{[]string{"encrypt", "caesar", "-s", "3"}, "plaintext cannot be empty"},
		{[]string{"decrypt", "caesar", "-s", "3"}, "ciphertext cannot be empty"},
		{[]string{"encrypt", "vigenere", "-k", "KEY1", "HELLO"}, "key must contain only letters"},
		{[]string{"encrypt", "vigenere", "-k", "LEMON", "  "}, "plaintext cannot be empty"},
	}
	for _, test := range tests {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			t.Parallel()

			output, err := executeCLI(test.args, strings.NewReader(""))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %v, want containing %q", err, test.want)
			}

			if output != "" {
				t.Errorf("unexpected output: %q", output)
			}
		})
	}
}

type failingReader struct {
	err error
}

func (reader failingReader) Read(_ []byte) (int, error) {
	return 0, reader.err
}

func TestInputReadError(t *testing.T) {
	t.Parallel()

	readErr := io.ErrUnexpectedEOF

	_, err := executeCLI([]string{"encrypt", "caesar", "-s", "3"}, failingReader{readErr})
	if !errors.Is(err, readErr) {
		t.Fatalf("error = %v, want wrapped %v", err, readErr)
	}
}

func TestInputTerminalAndRedirectedFile(t *testing.T) {
	t.Parallel()

	// The null device has the same ModeCharDevice bit used to detect terminals.
	terminal, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := terminal.Close(); err != nil {
			t.Error(err)
		}
	})

	if _, err := getInput(terminal, nil); !errors.Is(err, ErrNoInput) {
		t.Fatalf("terminal input error = %v, want ErrNoInput", err)
	}

	path := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(path, []byte("HELLO\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	input, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := input.Close(); err != nil {
			t.Error(err)
		}
	})

	output, err := executeCLI([]string{"encrypt", "caesar", "-s", "3"}, input)
	if err != nil {
		t.Fatal(err)
	}

	if output != "KHOOR\n" {
		t.Errorf("output = %q, want %q", output, "KHOOR\n")
	}
}

func assertContainsAll(t *testing.T, output string, wants ...string) {
	t.Helper()

	for _, want := range wants {
		if !strings.Contains(output, want) {
			t.Errorf("output missing %q: %s", want, output)
		}
	}
}

func TestArgumentsDoNotReadInput(t *testing.T) {
	t.Parallel()

	input := &observedReader{}

	_, err := executeCLI([]string{"encrypt", "caesar", "-s", "3", "HELLO"}, input)
	if err != nil {
		t.Fatal(err)
	}

	if input.reads != 0 {
		t.Errorf("read stdin %d times despite input arguments", input.reads)
	}
}

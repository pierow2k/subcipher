//nolint:funlen
package vigenere

import (
	"testing"
)

func Test_vigenereKeyShifts(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		key     string
		want    []int
		wantErr bool
	}{
		{
			name:    "Simple uppercase key",
			key:     "KEY",
			want:    []int{10, 4, 24},
			wantErr: false,
		},
		{
			name:    "Simple lowercase key",
			key:     "key",
			want:    []int{10, 4, 24},
			wantErr: false,
		},
		{
			name:    "Mixed case key",
			key:     "Key",
			want:    []int{10, 4, 24},
			wantErr: false,
		},
		{
			name:    "Key with non-alpha characters",
			key:     "KEY123",
			wantErr: true,
		},
		{
			name:    "Empty key",
			key:     "",
			wantErr: true,
		},
		{
			name:    "Key with only non-alpha characters",
			key:     "123!@#",
			wantErr: true,
		},
	}
	for _, testTable := range tests {
		t.Run(testTable.name, func(t *testing.T) {
			t.Parallel()

			got, gotErr := vigenereKeyShifts(testTable.key)
			if (gotErr != nil) != testTable.wantErr {
				t.Fatalf("vigenereKeyShifts() error = %v, wantErr %v", gotErr, testTable.wantErr)
			}

			if gotErr != nil { // If an error was expected and received, we can stop.
				return
			}

			if len(got) != len(testTable.want) {
				t.Fatalf("vigenereKeyShifts() len = %d, want len %d", len(got), len(testTable.want))
			}

			for i := range got {
				if got[i] != testTable.want[i] {
					t.Errorf("vigenereKeyShifts() = %v, want %v", got, testTable.want)

					break // Mismatch found, no need to check further
				}
			}
		})
	}
}

func Test_vigenere(t *testing.T) {
	t.Parallel()

	type args struct {
		input     string
		key       string
		operation Direction
	}

	tests := []struct {
		name    string
		args    args
		want    string
		wantErr bool
	}{
		{
			name: "Encrypt classic example",
			args: args{
				input:     "ATTACKATDAWN",
				key:       "LEMON",
				operation: EncryptDirection,
			},
			want:    "LXFOPVEFRNHR",
			wantErr: false,
		},
		{
			name: "Decrypt classic example",
			args: args{
				input:     "LXFOPVEFRNHR",
				key:       "LEMON",
				operation: DecryptDirection,
			},
			want:    "ATTACKATDAWN",
			wantErr: false,
		},
		{
			name: "Encrypt with mixed case and punctuation",
			args: args{
				input:     "Hello, World!",
				key:       "Key",
				operation: EncryptDirection,
			},
			want:    "Rijvs, Uyvjn!",
			wantErr: false,
		},
		{
			name: "Decrypt with mixed case and punctuation",
			args: args{
				input:     "Rijvs, Uyvjn!",
				key:       "Key",
				operation: DecryptDirection,
			},
			want:    "Hello, World!",
			wantErr: false,
		},
		{
			name: "Invalid key with numbers",
			args: args{
				input:     "some text",
				key:       "KEY1",
				operation: EncryptDirection,
			},
			wantErr: true,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := vigenere(testCase.args.input, testCase.args.key, testCase.args.operation)
			if (err != nil) != testCase.wantErr {
				t.Errorf("vigenere() error = %v, wantErr %v", err, testCase.wantErr)

				return
			}

			if got != testCase.want {
				t.Errorf("vigenere() = %v, want %v", got, testCase.want)
			}
		})
	}
}

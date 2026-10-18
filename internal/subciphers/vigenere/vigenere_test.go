//nolint:funlen
package vigenere_test

import (
	"testing"

	"github.com/pierow2k/subcipher/internal/subciphers/vigenere"
)

func TestVigenereEncrypt(t *testing.T) {
	t.Parallel()

	type args struct {
		plaintext string
		key       string
	}

	tests := []struct {
		name    string
		args    args
		want    string
		wantErr bool
	}{
		{
			name: "Classic example",
			args: args{plaintext: "ATTACKATDAWN", key: "LEMON"},
			want: "LXFOPVEFRNHR",
		},
		{
			name: "Mixed case plaintext and key",
			args: args{plaintext: "Hello, World!", key: "Key"},
			want: "Rijvs, Uyvjn!",
		},
		{
			name: "Key is longer than plaintext",
			args: args{plaintext: "HI", key: "SECRET"},
			want: "ZM",
		},
		{
			name: "Non-letter characters are passed through",
			args: args{plaintext: "Encrypt this message: 123!", key: "CIPHER"},
			want: "Gvrycgv bwpw dgahhkv: 123!",
		},
		{
			name: "Unicode characters are passed through",
			args: args{plaintext: "Test 🙂", key: "PASS"},
			want: "Iekl 🙂",
		},
		{
			name:    "Error on empty plaintext",
			args:    args{plaintext: "", key: "KEY"},
			wantErr: true,
		},
		{
			name:    "Error on empty key",
			args:    args{plaintext: "some text", key: ""},
			wantErr: true,
		},
		{
			name:    "Error on invalid key with numbers",
			args:    args{plaintext: "some text", key: "KEY1"},
			wantErr: true,
		},
		{
			name:    "Error on invalid key with symbols",
			args:    args{plaintext: "some text", key: "KEY!"},
			wantErr: true,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := vigenere.Encrypt(testCase.args.plaintext, testCase.args.key)
			if (err != nil) != testCase.wantErr {
				t.Errorf("VigenereEncrypt() error = %v, wantErr %v", err, testCase.wantErr)

				return
			}

			if got != testCase.want {
				t.Errorf("VigenereEncrypt() = %q, want %q", got, testCase.want)
			}
		})
	}
}

func TestVigenereDecrypt(t *testing.T) {
	t.Parallel()

	type args struct {
		ciphertext string
		key        string
	}

	tests := []struct {
		name    string
		args    args
		want    string
		wantErr bool
	}{
		{
			name: "Classic example round-trip",
			args: args{ciphertext: "LXFOPVEFRNHR", key: "LEMON"},
			want: "ATTACKATDAWN",
		},
		{
			name: "Mixed case ciphertext and key",
			args: args{ciphertext: "Rijvs, Uyvjn!", key: "Key"},
			want: "Hello, World!",
		},
		{
			name: "Key is longer than ciphertext",
			args: args{ciphertext: "ZM", key: "SECRET"},
			want: "HI",
		},
		{
			name: "Non-letter characters are passed through",
			args: args{ciphertext: "Gvrycgv bwpw dgahhkv: 123!", key: "CIPHER"},
			want: "Encrypt this message: 123!",
		},
		{
			name:    "Error on empty ciphertext",
			args:    args{ciphertext: "", key: "KEY"},
			wantErr: true,
		},
		{
			name:    "Error on empty key",
			args:    args{ciphertext: "some text", key: ""},
			wantErr: true,
		},
		{
			name:    "Error on invalid key with numbers",
			args:    args{ciphertext: "some text", key: "KEY1"},
			wantErr: true,
		},
	}
	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := vigenere.Decrypt(testCase.args.ciphertext, testCase.args.key)
			if (err != nil) != testCase.wantErr {
				t.Errorf("VigenereDecrypt() error = %v, wantErr %v", err, testCase.wantErr)

				return
			}

			if got != testCase.want {
				t.Errorf("VigenereDecrypt() = %q, want %q", got, testCase.want)
			}
		})
	}
}

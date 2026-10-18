package atbash_test

import (
	"testing"

	"github.com/pierow2k/subcipher/internal/subciphers/atbash"
)

func TestEncrypt(t *testing.T) {
	t.Parallel()

	cases := []struct{ in, want string }{
		{"", ""},
		{"HELLO", "SVOOL"},
		{"hello", "svool"},
		{"The quick brown fox", "Gsv jfrxp yildm ulc"},
		{"Attack at dawn!", "Zggzxp zg wzdm!"},
	}
	for _, c := range cases {
		if got := atbash.Encrypt(c.in); got != c.want {
			t.Errorf("Encrypt(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestDecrypt(t *testing.T) {
	t.Parallel()

	if got := atbash.Decrypt("SVOOL"); got != "HELLO" {
		t.Errorf(`Decrypt("SVOOL") = %q, want "HELLO"`, got)
	}
}

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	const msg = "Atbash is its own inverse — even with punctuation!"
	if got := atbash.Decrypt(atbash.Encrypt(msg)); got != msg {
		t.Errorf("round trip mismatch: got %q, want %q", got, msg)
	}
}

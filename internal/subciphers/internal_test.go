//nolint:funlen
package subciphers_test

import (
	"testing"

	"github.com/pierow2k/subcipher/internal/subciphers"
)

func Test_transformText(t *testing.T) {
	t.Parallel()

	type args struct {
		input     string
		nextShift func() int
	}

	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "Constant positive shift (Caesar-like)",
			args: args{
				input:     "Hello, World!",
				nextShift: func() int { return 3 },
			},
			want: "Khoor, Zruog!",
		},
		{
			name: "Constant negative shift (Caesar-like)",
			args: args{
				input:     "Khoor, Zruog!",
				nextShift: func() int { return -3 },
			},
			want: "Hello, World!",
		},
		{
			name: "Variable shift (Vigenere-like)",
			args: args{
				input: "ATTACKATDAWN",
				nextShift: func() func() int {
					shifts := []int{11, 4, 12, 14, 13} // LEMON
					i := 0

					return func() int {
						shift := shifts[i%len(shifts)]
						i++

						return shift
					}
				}(),
			},
			want: "LXFOPVEFRNHR",
		},
		{
			name: "Input with non-letters",
			args: args{
				input:     "Go 1.21 is cool!",
				nextShift: func() int { return 5 },
			},
			want: "Lt 1.21 nx httq!",
		},
		{
			name: "Empty input",
			args: args{
				input:     "",
				nextShift: func() int { return 1 },
			},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := subciphers.TransformText(tt.args.input, tt.args.nextShift); got != tt.want {
				t.Errorf("transformText() = %v, want %v", got, tt.want)
			}
		})
	}
}

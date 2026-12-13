% SUBCIPHER(1) Version {{version}}| General Commands Manual
%
% {{version}}

NAME
====

**subcipher** - A simple command-line tool for classic substitution ciphers.

SYNOPSIS
========

| **subcipher** \<operation\> \<cipher\> \[flags\] \[text\]

If \[text\] is omitted, input is read from stdin.

DESCRIPTION
===========

`subcipher` encrypts and decrypts text using classic substitution ciphers
Choose an operation (encrypt or decrypt), then a cipher (atbash, caesar,
or vigenere) Input can be provided as arguments or piped via stdin.

COMMANDS
========

`subcipher` supports two operations through the use of commands:

| Command   | Description                                                      |
| --------- | ---------------------------------------------------------------- |
| `encrypt` | Encrypt plaintext using the Atbash, Caesar, or Vigenère cipher.  |
| `decrypt` | Decrypt ciphertext using the Atbash, Caesar, or Vigenère cipher. |

CIPHER SUBCOMMANDS
=================

Each operation requires a cipher subcommand: `atbash`, `caesar`, or `vigenere`.
For example, `subcipher encrypt caesar` selects Caesar encryption, and
`subcipher decrypt vigenere` selects Vigenère decryption.

Atbash requires no key or shift. It mirrors ASCII letters (`A` becomes `Z`,
`B` becomes `Y`), preserves case, and leaves other characters unchanged.
Surrounding whitespace is trimmed, and empty input is rejected.

OPTIONS
=======

Cipher flags are local to their cipher commands:

| Command     | Flag                 | Description                                             |
| ----------- | -------------------- | ------------------------------------------------------- |
| `caesar`    | `-s`, `--shift int`  | Required Caesar shift; explicitly pass `0` for no shift |
| `vigenere`  | `-k`, `--key string` | Vigenère cipher key                                     |
| `vigenere`  | `--keyfile string`   | Path to a file containing the Vigenère key              |
| Any command | `-h`, `--help`       | Show help for that command                              |
| Root        | `-v`, `--version`    | Show version                                            |

Vigenère requires exactly one of `--key` or `--keyfile`. Neither value may
be empty. Key-file contents are trimmed before use and must not be empty.

EXAMPLES
========

Pass plaintext/ciphertext directly as an argument or pipe it via `stdin`.

```bash
# Atbash encrypt from an argument, without a key
subcipher encrypt atbash "Hello, World!"
# Output: Svool, Dliow!

# Atbash decrypt from stdin
echo "Svool, Dliow!" | subcipher decrypt atbash
# Output: Hello, World!

# Vigenère encrypt from an argument
subcipher encrypt vigenere --key "LEMON" "ATTACK AT DAWN"

# Vigenère decrypt from an argument
subcipher decrypt vigenere --key "LEMON" "LXFOPV EF RNHR"

# Vigenère encrypt using a key from a file
subcipher encrypt vigenere --keyfile /path/to/key.txt "SECRET MESSAGE"

# Vigenère decrypt using a key from a file
subcipher decrypt vigenere --keyfile /path/to/key.txt "LXFOPV EF RNHR"

# Vigenère decrypt from stdin
echo "LXFOPV EF RNHR" | subcipher decrypt vigenere --key "LEMON"

# Caesar encrypt with a shift of 3
subcipher encrypt caesar --shift 3 "THE QUICK BROWN FOX"

# Caesar decrypt with a shift of 3
subcipher decrypt caesar --shift 3 "WKH TXLFN EURZQ IRA"

# General help
subcipher --help

# Command help
subcipher encrypt --help
subcipher decrypt --help

# Cipher-specific help
subcipher encrypt atbash --help
subcipher encrypt caesar --help
subcipher decrypt vigenere --help
```

BUGS
====

Report issues via the GitHub issue tracker:
https://github.com/pierow2k/subcipher/issues

COPYRIGHT
=========

Copyright (C) {{copyright_date}} Pierow2K.

LICENSE
=======

subcipher is distributed under the MIT License. See the `LICENSE` file for details.

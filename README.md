<!-- markdownlint-disable no-inline-html no-emphasis-as-heading -->
# subcipher

![subcipher Banner](./assets/subcipher_banner.png)

**A command-line tool for classic substitution ciphers.**

## Table of Contents

- [Usage](#usage)
  - [Commands](#commands)
  - [Cipher selection & flags](#cipher-selection--flags)
  - [Examples](#examples)
- [Installation](#installation)
  - [Build from source](#build-from-source)
- [License](#license)

## Usage

```text
Usage:
  subcipher <operation> <cipher> [flags] [text]

If [text] is omitted, input is read from stdin.
```

You can pass plaintext/ciphertext directly as an argument or pipe it via `stdin`.

### Commands

`subcipher` supports two operations, `encrypt` and `decrypt`:

| Command   | Description                               |
| --------- | ----------------------------------------- |
| `encrypt` | Encrypt plaintext and produce ciphertext. |
| `decrypt` | Decrypt ciphertext and produce plaintext. |

### Cipher selection & flags

Choose a cipher after the operation:

- **Atbash**: `subcipher encrypt atbash` or `subcipher decrypt atbash`.
  No key or shift is needed. Atbash mirrors ASCII letters (`A` ↔ `Z`, `B` ↔ `Y`),
  preserves case, and leaves other characters unchanged.
  Surrounding whitespace is trimmed, and empty input is rejected.
- **Caesar**: `subcipher encrypt caesar` or `subcipher decrypt caesar`.
  Supply `--shift` (short: `-s`); zero and negative shifts are accepted.
- **Vigenère**: `subcipher encrypt vigenere` or `subcipher decrypt vigenere`.
  Supply exactly one of `--key` (short: `-k`) or `--keyfile`.
  Keys and key-file paths must not be empty; key files are trimmed before use.

Cipher flags are available only on their corresponding cipher commands.

| Command     | Flag                 | Description                                             |
| ----------- | -------------------- | ------------------------------------------------------- |
| `caesar`    | `-s`, `--shift int`  | Required Caesar shift; explicitly pass `0` for no shift |
| `vigenere`  | `-k`, `--key string` | Vigenère cipher key                                     |
| `vigenere`  | `--keyfile string`   | Path to a file containing the Vigenère key              |
| Any command | `-h`, `--help`       | Show help for that command                              |
| Root        | `-v`, `--version`    | Show version                                            |

Use `subcipher encrypt --help` to list ciphers and
`subcipher encrypt vigenere --help` to see that cipher's options.

### Examples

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

## Installation

Precompiled binaries are available for common platforms.
Download the appropriate file for your OS/architecture from the
**[Releases](https://github.com/pierow2k/subcipher/releases)** page.

### Build from source

`subcipher` is written in Go. You don’t need Go to run a prebuilt
binary, but you will need a working [Go toolchain](https://golang.org/dl/)
to build from source.

```bash
git clone https://github.com/pierow2k/subcipher.git
cd subcipher
go build
```

This produces a `subcipher` binary in the current directory.

## License

Distributed under the **MIT License**. See the [LICENSE](LICENSE) file for details.

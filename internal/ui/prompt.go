package ui

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/patrickbergner/bond/internal/crypto"
)

// ReadPassphrase asks for a passphrase without echoing it.
//
// When confirm is set the passphrase is asked for twice. That is not
// ceremony: a mistyped passphrase on a backup nobody can open again is
// indistinguishable from having no backup at all, and the mistake is only
// discovered when it matters most.
//
// asRead is nil, except as described at PassphraseLine.
func ReadPassphrase(prompt string, confirm bool) (pass, asRead []byte, err error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return readPassphraseFromPipe()
	}

	fmt.Fprint(os.Stderr, prompt+": ")
	first, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, nil, err
	}
	if len(first) == 0 {
		return nil, nil, errors.New("an empty passphrase is not a passphrase")
	}
	if !confirm {
		return first, nil, nil
	}

	fmt.Fprint(os.Stderr, "Repeat the passphrase: ")
	second, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(first, second) {
		for i := range second {
			second[i] = 0
		}
		return nil, nil, errors.New("the two passphrases differ")
	}
	return first, nil, nil
}

// readPassphraseFromPipe accepts a passphrase on standard input when there is
// no terminal, which is how a scheduled job supplies one without putting it on
// a command line.
func readPassphraseFromPipe() (pass, asRead []byte, err error) {
	pass, asRead, err = PassphraseLine(os.Stdin)
	if err != nil {
		// Nothing piped in, or no standard input at all, as in a scheduled task.
		return nil, nil, errors.New("no terminal to ask for a passphrase, and nothing on standard input")
	}
	if len(pass) == 0 {
		return nil, nil, errors.New("an empty passphrase is not a passphrase")
	}
	return pass, asRead, nil
}

// PassphraseLine reads the passphrase on the first line of a text file, or of
// what is piped in from one. It returns io.EOF if there is nothing at all.
//
// "First line" depends on how the text is encoded. Windows PowerShell writes
// UTF-16 when output is redirected with ">", and several editors put a byte order
// mark in front of UTF-8. Taken byte for byte, either makes a passphrase that
// nobody can type: the backup went through, and the day the file was gone the
// passphrase in the operator's head opened nothing.
//
// asRead is what reading it byte for byte gives, and is set only where that is
// different. BOND did read it that way up to version 2.4.0, so a container
// made from such a file then opens with asRead and with nothing else. It is for
// opening those, and never for a new container.
func PassphraseLine(r io.Reader) (pass, asRead []byte, err error) {
	// One byte at a time, so that nothing past the line is taken: on a pipe the
	// next line can be the answer to the next question.
	var (
		raw   = make([]byte, 0, 4096)
		order binary.ByteOrder // set for UTF-16, once its mark has been seen
		next  [1]byte
	)
	defer func() { crypto.Wipe(raw[:cap(raw)]) }()
	for {
		n, err := r.Read(next[:])
		if n == 0 && err == nil {
			continue
		}
		if n == 0 {
			if err != io.EOF {
				return nil, nil, err
			}
			if len(raw) == 0 {
				return nil, nil, io.EOF
			}
			break
		}
		raw = append(raw, next[0])
		if len(raw) == 2 {
			switch {
			case raw[0] == 0xff && raw[1] == 0xfe:
				order = binary.LittleEndian
			case raw[0] == 0xfe && raw[1] == 0xff:
				order = binary.BigEndian
			}
		}
		// In UTF-16 a byte that looks like a line feed can be half of another
		// character, so there it takes a whole one.
		if order == nil && next[0] == '\n' ||
			order != nil && len(raw)%2 == 0 && order.Uint16(raw[len(raw)-2:]) == '\n' {
			break
		}
	}

	bytewise, _, _ := bytes.Cut(raw, []byte("\n"))
	bytewise = bytes.TrimRight(bytewise, "\r")
	if order == nil {
		if text, marked := bytes.CutPrefix(bytewise, []byte("\ufeff")); marked {
			return bytes.Clone(text), bytes.Clone(bytewise), nil
		}
		return bytes.Clone(bytewise), nil, nil
	}
	units := make([]uint16, 0, len(raw)/2)
	for i := 2; i+1 < len(raw); i += 2 { // past the mark
		units = append(units, order.Uint16(raw[i:]))
	}
	pass = []byte{}
	for _, c := range utf16.Decode(units) {
		pass = utf8.AppendRune(pass, c)
	}
	return bytes.TrimRight(pass, "\r\n"), bytes.Clone(bytewise), nil
}

// Confirm asks a yes/no question, defaulting to no.
func Confirm(question string) bool {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return false
	}
	fmt.Fprintf(os.Stderr, "%s [y/N] ", question)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false
	}
	switch len(line) {
	case 0:
		return false
	default:
		return line[0] == 'y' || line[0] == 'Y'
	}
}

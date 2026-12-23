package ui

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
	"unicode/utf16"
)

func utf16File(order binary.AppendByteOrder, text string) []byte {
	out := order.AppendUint16(nil, 0xfeff)
	for _, unit := range utf16.Encode([]rune(text)) {
		out = order.AppendUint16(out, unit)
	}
	return out
}

// byteForByte is how the first line of a passphrase file was read up to BOND
// 2.4.0: everything before the first byte that is a line feed. Containers made
// then depend on it, so it is written out here and not shared with the code.
func byteForByte(data []byte) string {
	line, _, _ := strings.Cut(string(data), "\n")
	return strings.TrimRight(line, "\r")
}

func TestPassphraseLineReadsTheTextInTheFile(t *testing.T) {
	// The second one has a character whose UTF-16 form contains the byte 0x0A. In
	// the third, two halves of neighboring characters look like a line feed, in
	// either byte order.
	for _, want := range []string{"correct horse battery staple", "Grüße Ċ 秘密 🔑", "\u0a05\u0100\u0a05"} {
		text := want + "\r\nsecond line\r\n"
		for name, file := range map[string][]byte{
			"UTF-8":                     []byte(text),
			"UTF-8 without a last line": []byte(want),
			"UTF-8 with a mark":         []byte("\ufeff" + text),
			"UTF-16LE":                  utf16File(binary.LittleEndian, text),
			"UTF-16BE":                  utf16File(binary.BigEndian, text),
			"UTF-16LE, one line":        utf16File(binary.LittleEndian, want),
		} {
			pass, asRead, err := PassphraseLine(bytes.NewReader(file))
			if err != nil || string(pass) != want {
				t.Errorf("%s: read %q, %v; want %q", name, pass, err, want)
				continue
			}
			old := byteForByte(file)
			switch {
			case old == want && asRead != nil:
				t.Errorf("%s: a second reading %q, where there is only one", name, asRead)
			case old != want && string(asRead) != old:
				t.Errorf("%s: a container made by an earlier version needs %q, and is offered %q", name, old, asRead)
			}
		}
	}
	// What follows the line belongs to whoever reads next, such as the prompt for
	// a new passphrase after the one for the old.
	two := strings.NewReader("the old one\nthe new one\n")
	for _, want := range []string{"the old one", "the new one"} {
		if pass, _, err := PassphraseLine(two); err != nil || string(pass) != want {
			t.Errorf("read %q, %v; want %q", pass, err, want)
		}
	}
	if _, _, err := PassphraseLine(strings.NewReader("")); err != io.EOF {
		t.Errorf("an empty file gave %v, want io.EOF", err)
	}
	for _, blank := range [][]byte{[]byte("\n"), []byte("\ufeff\r\n"), utf16File(binary.LittleEndian, "\r\n")} {
		if pass, _, err := PassphraseLine(bytes.NewReader(blank)); err != nil || len(pass) != 0 {
			t.Errorf("a blank first line gave %q, %v", pass, err)
		}
	}
}

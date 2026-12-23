//go:build windows

package backup

import (
	"strings"
	"sync"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// namesCanCollide is where two different names can be one file. It goes by
// platform, not by asking the destination: a case-sensitive directory on Windows
// is refused a restore it could have taken, which is the safe direction to be
// wrong in, and --include is the way round it.
const namesCanCollide = true

// foldName brings a path to the form in which Windows compares names.
//
// NTFS puts every UTF-16 unit through one table of upper-case letters and
// compares what comes out. It does not normalize, and it does not fold: "Straße"
// and "Strasse" are two files, and so are the two spellings of an umlaut.
// Unicode case folding, which stood here before, calls each of those pairs one
// name. It disagreed with NTFS about a third of all characters it changes, and
// refused to restore a folder of German addresses on the machine it was backed
// up from.
func foldName(name string) string {
	ascii := true
	for i := 0; i < len(name); i++ {
		if name[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToUpper(name)
	}
	table := upcaseTable()
	units := utf16.Encode([]rune(name))
	for i, u := range units {
		units[i] = table[u]
	}
	return string(utf16.Decode(units))
}

// upcaseTable asks Windows for its own table, one character at a time and once.
// Every volume carries a copy of it from when it was formatted, so on an old
// volume a letter that was added since can be judged differently here.
var upcaseTable = sync.OnceValue(func() *[1 << 16]uint16 {
	table := new([1 << 16]uint16)
	upcase := windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlUpcaseUnicodeChar")
	for i := range table {
		unit, _, _ := upcase.Call(uintptr(i))
		table[i] = uint16(unit)
	}
	return table
})

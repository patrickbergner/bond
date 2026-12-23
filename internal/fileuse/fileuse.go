// Package fileuse is about one failure on Windows that goes away by itself.
//
// A file that was just written is opened by the virus scanner, and while the
// scanner has it nobody can rename it. BOND renames what it has just written all
// the time: a restored file over the old one, a finished container into its
// place. Once in many thousand files that lands in the wrong millisecond, and a
// restore of a whole disk must not end there.
package fileuse

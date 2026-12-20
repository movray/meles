package extract

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestUnsupported(t *testing.T) {
	elf := "\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 200)
	for _, tt := range []struct {
		name, head, want string
	}{
		{"lzop", "\x89LZO\x00\r\n\x1a\n\x10\x30", SigCompression},
		{"lzip", "LZIP\x01\x0c\x00\x00", SigCompression},
		{"compress", "\x1f\x9d\x90abc", SigCompression},
		{"UPX ELF", elf + "UPX!\x0d\x0c", SigPacked},
		{"makeself", "#!/bin/sh\n# This script was generated using Makeself 2.5.0\n", SigSelfExtracting},
		// Not these.
		{"plain ELF", elf, ""},
		{"UPX string far in an ELF", elf + strings.Repeat("x", 8000) + "UPX!", ""},
		{"shell script", "#!/bin/sh\necho Makeself\n", ""},
		{"compress magic with bad flags", "\x1f\x9d\x05abc", ""},
		{"lzip of another version", "LZIP\x07\x0c", ""},
		{"empty", "", ""},
	} {
		if got, reason := Unsupported([]byte(tt.head)); got != tt.want || (got != "") != (reason != "") {
			t.Errorf("%s: Unsupported = %q (%q), want %q", tt.name, got, reason, tt.want)
		}
	}
}

// zipOf is a zip archive of n entries stored with method and one more with
// last, if it is not 0xffff.
func zipOf(t *testing.T, n int, method, last uint16) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	add := func(name string, m uint16) {
		f, err := w.CreateRaw(&zip.FileHeader{Name: name, Method: m, CompressedSize64: 1, UncompressedSize64: 1})
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte("x"))
	}
	for i := range n {
		add(fmt.Sprintf("f/%d", i), method)
	}
	if last != 0xffff {
		add("last", last)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestZipMethods(t *testing.T) {
	for _, tt := range []struct {
		name string
		zip  []byte
		tail int // bytes of the end passed, 0 for all
		want string
	}{
		{"deflate and stored", zipOf(t, 3, zip.Deflate, zip.Store), 0, ""},
		{"zstd", zipOf(t, 2, zip.Deflate, 93), 0, "1 zstd"},
		{"xz and PPMd", zipOf(t, 2, 95, 98), 0, "1 PPMd, 2 xz"},
		{"bzip2, LZMA, deflate64 and AES", zipOf(t, 1, 12, 14), 0, ""},
		// ZIP64: Go writes the ZIP64 end record above 65535 entries.
		{"ZIP64", zipOf(t, 70000, zip.Store, 93), 0, "1 zstd"},
		{"tail with the central directory", zipOf(t, 100, zip.Store, 93), 8000, "1 zstd"},
		// The central directory is not in the tail: nothing reported.
		{"central directory beyond the tail", zipOf(t, 100, zip.Store, 93), 100, ""},
		{"no zip", []byte("hello"), 0, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tail := tt.zip
			if tt.tail > 0 {
				tail = tt.zip[len(tt.zip)-tt.tail:]
			}
			got := ZipMethods(tail, int64(len(tt.zip)))
			if (got == "") != (tt.want == "") || !strings.Contains(got, tt.want) {
				t.Errorf("ZipMethods = %q, want %q", got, tt.want)
			}
		})
	}
}

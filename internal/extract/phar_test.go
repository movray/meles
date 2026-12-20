package extract

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"testing"
)

type pharTestFile struct {
	name, content string
	gzip          bool
}

// pharOf is a PHAR archive in the native format with stub and files, and
// with a SHA256 signature if signed.
func pharOf(stub string, signed bool, files ...pharTestFile) []byte {
	le := binary.LittleEndian
	var entries, data []byte
	for _, f := range files {
		body := []byte(f.content)
		var flags uint32 = 0o644
		if f.gzip {
			var b bytes.Buffer
			w, _ := flate.NewWriter(&b, flate.BestCompression)
			w.Write(body)
			w.Close()
			body, flags = b.Bytes(), flags|pharEntryGzip
		}
		entries = le.AppendUint32(entries, uint32(len(f.name)))
		entries = append(entries, f.name...)
		entries = le.AppendUint32(entries, uint32(len(f.content)))
		entries = le.AppendUint32(entries, 0) // time
		entries = le.AppendUint32(entries, uint32(len(body)))
		entries = le.AppendUint32(entries, 0) // CRC32
		entries = le.AppendUint32(entries, flags)
		entries = le.AppendUint32(entries, 0) // metadata
		data = append(data, body...)
	}
	var flags uint32
	if signed {
		flags = pharSigned
	}
	var m []byte
	m = le.AppendUint32(m, uint32(len(files)))
	m = append(m, 0x11, 0x10) // API version
	m = le.AppendUint32(m, flags)
	m = le.AppendUint32(m, 0) // alias
	m = le.AppendUint32(m, 0) // metadata
	m = append(m, entries...)
	out := append([]byte(stub), le.AppendUint32(nil, uint32(len(m)))...)
	out = append(append(out, m...), data...)
	if signed {
		out = append(out, make([]byte, 32)...)
		out = le.AppendUint32(out, 3)
		out = append(out, "GBMB"...)
	}
	return out
}

const pharStub = "<?php Phar::mapPhar(); __HALT_COMPILER(); ?>\r\n"

// pharEntries walks b and lists its files as "name size content".
func pharEntries(b []byte) ([]string, error) {
	var out []string
	err := WalkPhar(bytes.NewReader(b), 0, func(e Member) error {
		content, err := io.ReadAll(e.Content)
		if err != nil {
			return err
		}
		out = append(out, fmt.Sprintf("%s %d %s", e.Name, e.Size, content))
		return nil
	})
	return out, err
}

func TestWalkPhar(t *testing.T) {
	files := []pharTestFile{{"src/a.php", "<?php echo 1;", false}, {"src/b.php", strings.Repeat("compressed ", 50), true}}
	want := []string{"src/a.php 13 <?php echo 1;", "src/b.php 550 " + strings.Repeat("compressed ", 50)}
	good := pharOf(pharStub, false, files...)
	tests := []struct {
		name    string
		in      []byte
		want    []string
		wantErr string
	}{
		{"files", good, want, ""},
		{"signed", pharOf(pharStub, true, files...), want, ""},
		{"stub with a shebang and \\n", pharOf("#!/usr/bin/env php\n<?php __HALT_COMPILER(); ?>\n", false, files...), want, ""},
		{"stub without ?>", pharOf("<?php __HALT_COMPILER();", false, files...), want, ""},
		{"empty directory entry", pharOf(pharStub, false, pharTestFile{"dir/", "", false}), nil, ""},

		// Anything WalkPhar cannot read is an error.
		{"no stub end", []byte("<?php echo 1;"), nil, "no PHAR stub end"},
		{"manifest cut off", good[:len(pharStub)+20], nil, "manifest"},
		{"file cut off", good[:len(good)-10], []string{"src/a.php 13 <?php echo 1;"}, "unexpected EOF"},
		{"data after the files", append(bytes.Clone(good), "hidden"...), want, "bytes after the files"},
		{"signature that does not fit", append(pharOf(pharStub, true, files...), "x"...), want, "no signature"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pharEntries(tt.in)
			if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("entries = %q, want %q", got, tt.want)
			}
		})
	}
}

// A stored file whose size in the manifest is smaller than what is stored
// would hide the rest: the manifest does not fit together.
func TestWalkPharSizes(t *testing.T) {
	b := pharOf(pharStub, false, pharTestFile{"a", "abcdef", false})
	// The uncompressed size of the file: 6 -> 3.
	i := bytes.Index(b, []byte("a\x06\x00\x00\x00"))
	b[i+1] = 3
	if _, err := pharEntries(b); err == nil || !strings.Contains(err.Error(), "bytes stored for") {
		t.Errorf("err = %v", err)
	}
	// Compressed data longer than its stream.
	c := pharOf(pharStub, false, pharTestFile{"a", "abcdef", true})
	j := bytes.Index(c, []byte("a\x06\x00\x00\x00"))
	le := binary.LittleEndian
	n := le.Uint32(c[j+9:])
	le.PutUint32(c[j+9:], n+4)
	c = append(c, "more"...)
	if _, err := pharEntries(c); err == nil || !strings.Contains(err.Error(), "after its compressed content") {
		t.Errorf("err = %v", err)
	}
}

func TestIsPhar(t *testing.T) {
	for _, tt := range []struct {
		name string
		head []byte
		want bool
	}{
		{"phar", pharOf(pharStub, false, pharTestFile{"a", "b", false}), true},
		{"shebang stub", pharOf("#!/usr/bin/env php\n<?php __HALT_COMPILER(); ?>\n", true), true},
		{"PHP file with data after the halt", []byte("<?php echo 1; __HALT_COMPILER(); ?>\nsome data that is no manifest at all"), false},
		{"halt in another file", []byte("text __HALT_COMPILER(); " + strings.Repeat("\x00", 40)), false},
		{"short", []byte("<?php __HALT_COMPILER();"), false},
	} {
		if got := isPhar(tt.head); got != tt.want {
			t.Errorf("%s: isPhar = %v, want %v", tt.name, got, tt.want)
		}
	}
}

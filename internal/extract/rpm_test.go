package extract

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/movray/meles/internal/testimage"
)

// rpmHeader is a header structure with entries index entries and size
// bytes of data, both zero.
func rpmHeader(entries, size uint32) []byte {
	b := []byte(rpmHeaderMagic + "\x00\x00\x00\x00")
	b = binary.BigEndian.AppendUint32(b, entries)
	b = binary.BigEndian.AppendUint32(b, size)
	return append(b, make([]byte, int(entries)*16+int(size))...)
}

// rpmOf is an RPM package with payload: the lead, a signature header of 5
// bytes of data padded to 8, and a main header.
func rpmOf(payload []byte) []byte {
	lead := append([]byte(rpmMagic+"\x03\x00"), make([]byte, rpmLeadSize-6)...)
	return cat(lead, rpmHeader(1, 5), make([]byte, 3), rpmHeader(2, 10), payload)
}

func TestWalkRpm(t *testing.T) {
	payload := testimage.Cpio(map[string]string{"/usr/bin/tool": "binary"})
	want := []string{"usr other", "usr/bin other", "usr/bin/tool 6 binary"}
	tests := []struct {
		name    string
		in      []byte
		want    []string
		wantErr string
	}{
		{"gzip payload", rpmOf(gz(t, payload)), want, ""},
		{"xz payload", rpmOf(xzc(t, payload)), want, ""},
		{"zstd payload", rpmOf(zst(t, payload)), want, ""},
		{"lzma payload", rpmOf(lzmac(t, payload)), want, ""},
		{"uncompressed payload", rpmOf(payload), want, ""},

		// Anything WalkRpm cannot read is an error.
		{"no package", []byte("hello"), nil, "no RPM package"},
		{"no header magic", cat(rpmOf(nil)[:rpmLeadSize], make([]byte, 100)), nil, "signature header: no header magic"},
		{"header too large", cat(rpmOf(nil)[:rpmLeadSize], []byte(rpmHeaderMagic+"\x00\x00\x00\x00\xff\xff\xff\xff\x00\x00\x00\x00")), nil, "entries"},
		{"cut off in a header", rpmOf(nil)[:rpmLeadSize+20], nil, "unexpected EOF"},
		{"no payload", rpmOf(nil), nil, "payload: no cpio archive"},
		{"payload of large files", rpmOf(gz(t, cat([]byte("07070X"), make([]byte, 100)))), nil, "payload"},
		// gzip looks for another member in it.
		{"data after the payload", rpmOf(cat(gz(t, payload), []byte("hidden"))), want, "payload"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []string
			err := WalkRpm(bytes.NewReader(tt.in), 0, func(e CpioEntry) error {
				if !e.Regular {
					got = append(got, e.Name+" other")
					return nil
				}
				b := new(strings.Builder)
				fmt.Fprint(b, e.Name, " ", e.Size, " ")
				buf := new(bytes.Buffer)
				buf.ReadFrom(e.Content)
				got = append(got, b.String()+buf.String())
				return nil
			})
			if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("entries = %q, want %q", got, tt.want)
			}
		})
	}
}

package scan

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/testimage"
)

// zipWith is a zip archive with a stored entry of size bytes of noise and
// one entry with method.
func zipWith(t *testing.T, size int, method uint16) string {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	f, err := w.CreateHeader(&zip.FileHeader{Name: "data.bin", Method: zip.Store})
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte(noise(3, size)))
	g, err := w.CreateRaw(&zip.FileHeader{Name: "packed", Method: method, CompressedSize64: 4, UncompressedSize64: 4})
	if err != nil {
		t.Fatal(err)
	}
	g.Write([]byte("data"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// Files clamd cannot look into and meles does not unpack are scanned as a
// whole and reported as skipped, never clean.
func TestScanUnsupported(t *testing.T) {
	elf := "\x7fELF\x02\x01\x01" + strings.Repeat("\x00", 200)
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{
		"/usr/bin/packed":  elf + "UPX!" + strings.Repeat("p", 1000),
		"/opt/install.run": "#!/bin/sh\n# This script was generated using Makeself 2.5.0\n" + strings.Repeat("x", 100),
		"/opt/data.lzo":    "\x89LZO\x00\r\n\x1a\n\x10\x30" + strings.Repeat("z", 100),
		"/opt/small.zip":   zipWith(t, 1000, 93),
		"/opt/large.zip":   zipWith(t, bufferLimit+1000, 95),
		"/opt/clean.jar":   zipWith(t, bufferLimit+1000, zip.Deflate),
		"/usr/bin/plain":   elf,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"img": img})
	s := newScanner(&fake.Engine{}, NewCache(10))
	s.Limits.MaxFileSize = 16 << 20
	s.Spool = spool.New(t.TempDir(), 64<<20)
	rep, err := s.Scan(context.Background(), reg.Ref("img"), source.PlatformFilter{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/opt/data.lzo " + extract.SigCompression,
		"/opt/install.run " + extract.SigSelfExtracting,
		"/opt/large.zip " + extract.SigZipMethod,
		"/opt/small.zip " + extract.SigZipMethod,
		"/usr/bin/packed " + extract.SigPacked,
	}
	if got := skippedEntries(rep); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("skipped = %v, want %v", got, want)
	}
	if len(rep.Findings()) != 0 || rep.Complete {
		t.Errorf("findings = %v, complete = %v", rep.Findings(), rep.Complete)
	}
}

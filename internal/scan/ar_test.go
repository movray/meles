package scan

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/testimage"
)

// arOf is an ar archive of members (name, content, ...), with GNU short
// names.
func arOf(members ...string) string {
	out := "!<arch>\n"
	for i := 0; i < len(members); i += 2 {
		name, content := members[i], members[i+1]
		out += fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "100644", len(content)) + content
		if len(content)%2 == 1 {
			out += "\n"
		}
	}
	return out
}

// clamd opens neither ar archives nor Debian packages: meles walks their
// members, and the files in the data archive of a package one by one.
func TestScanAr(t *testing.T) {
	eicar := testimage.EICAR()
	control := string(gzipOf(t, tarOf(t, "./control", "Package: tool\n")))
	data := tarOf(t, "./usr/bin/eicar.com", eicar, "./usr/share/doc/tool/README", "hello\n")
	deb := func(dataName, data string) string {
		return arOf("debian-binary", "2.0\n", "control.tar.gz", control, dataName, data)
	}
	debXz := deb("data.tar.xz", string(xzCompress(t, data)))
	if strings.Contains(debXz, eicar) {
		t.Fatal("EICAR is readable in the package: the test would not show what clamd misses")
	}
	build := func(files map[string]string) any {
		img, err := testimage.Build([]testimage.Layer{{Files: files}})
		if err != nil {
			t.Fatal(err)
		}
		return img
	}
	reg := serve(t, map[string]any{
		"deb":     build(map[string]string{"/var/cache/apt/archives/tool.deb": debXz}),
		"zst":     build(map[string]string{"/pkgs/tool.deb": deb("data.tar.zst", string(zstdOf(t, data)))}),
		"plain":   build(map[string]string{"/pkgs/tool.deb": deb("data.tar", string(data))}),
		"lib":     build(map[string]string{"/usr/lib/libtool.a": arOf("/", "\x00\x00\x00\x00", "tool.o/", "\x7fELF object", "eicar.o/", eicar)}),
		"broken":  build(map[string]string{"/pkgs/tool.deb": deb("data.tar.xz", "not xz at all")}),
		"cut":     build(map[string]string{"/usr/lib/libtool.a": arOf("tool.o/", "object", "eicar.o/", eicar)[:150]}),
		"in-zstd": build(map[string]string{"/pkgs/debs.tar.zst": string(zstdOf(t, tarOf(t, "tool.deb", debXz)))}),
	})

	tests := []struct {
		name         string
		ref          string
		spoolSize    int64 // 0: no spool, unpacking off
		wantFindings []string
		wantSkipped  []string
	}{
		{"Debian package with xz", "deb", 64 << 20, []string{"/var/cache/apt/archives/tool.deb!/data.tar.xz!/usr/bin/eicar.com present"}, nil},
		// The archive is scanned as a whole too, where the fake engine
		// finds EICAR if it is readable (zstd keeps a short file as is).
		{"Debian package with zstd", "zst", 64 << 20, []string{"/pkgs/tool.deb present", "/pkgs/tool.deb!/data.tar.zst!/usr/bin/eicar.com present"}, nil},
		{"Debian package uncompressed", "plain", 64 << 20, []string{"/pkgs/tool.deb present", "/pkgs/tool.deb!/data.tar!/usr/bin/eicar.com present"}, nil},
		{"static library", "lib", 64 << 20, []string{"/usr/lib/libtool.a present", "/usr/lib/libtool.a!/eicar.o present"}, nil},
		{"package in a compressed archive", "in-zstd", 64 << 20, []string{"/pkgs/debs.tar.zst!/tool.deb!/data.tar.xz!/usr/bin/eicar.com present"}, nil},
		{"broken data archive", "broken", 64 << 20, nil, []string{"/pkgs/tool.deb " + extract.SigArchive}},
		// The raw member is scanned before the archive is found cut off.
		{"cut off", "cut", 64 << 20, nil, []string{"/usr/lib/libtool.a " + extract.SigArchive}},
		// Not unpacked without a spool: skipped, never clean. The raw bytes
		// of the library hold EICAR as they are.
		{"unpacking off", "deb", 0, nil, []string{"/var/cache/apt/archives/tool.deb " + extract.SigArchive}},
		{"unpacking off, library", "lib", 0, []string{"/usr/lib/libtool.a present"}, []string{"/usr/lib/libtool.a " + extract.SigArchive}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, NewCache(10))
			s.Limits.MaxFileSize = 16 << 20
			dir := t.TempDir()
			if tt.spoolSize > 0 {
				s.Spool = spool.New(dir, tt.spoolSize)
			}
			rep, err := s.Scan(context.Background(), reg.Ref(tt.ref), source.PlatformFilter{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := findings(rep); fmt.Sprint(got) != fmt.Sprint(tt.wantFindings) {
				t.Errorf("findings = %v, want %v", got, tt.wantFindings)
			}
			if got := skippedEntries(rep); fmt.Sprint(got) != fmt.Sprint(tt.wantSkipped) || rep.Complete != (len(got) == 0) {
				t.Errorf("skipped = %v, complete = %v, want %v", got, rep.Complete, tt.wantSkipped)
			}
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("files left in the spool directory: %v", left)
			}
		})
	}
}

func gzipOf(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(b)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// rpmOf is an RPM package with payload: the lead, a signature header of 5
// bytes of data padded to 8, and a main header.
func rpmOf(payload []byte) string {
	hdr := func(entries, size uint32) string {
		b := []byte("\x8e\xad\xe8\x01\x00\x00\x00\x00")
		b = binary.BigEndian.AppendUint32(b, entries)
		b = binary.BigEndian.AppendUint32(b, size)
		return string(append(b, make([]byte, int(entries)*16+int(size))...))
	}
	lead := "\xed\xab\xee\xdb\x03\x00" + string(make([]byte, 90))
	return lead + hdr(1, 5) + "\x00\x00\x00" + hdr(2, 10) + string(payload)
}

// clamd does not open RPM packages: meles reads the files of the payload.
func TestScanRpm(t *testing.T) {
	eicar := testimage.EICAR()
	payload := testimage.Cpio(map[string]string{"/usr/bin/eicar.com": eicar, "/etc/tool.conf": "x = 1\n"})
	rpm := rpmOf(xzCompress(t, payload))
	if strings.Contains(rpm, eicar) {
		t.Fatal("EICAR is readable in the package: the test would not show what clamd misses")
	}
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{
		"/pkgs/tool.rpm":   rpm,
		"/pkgs/broken.rpm": rpmOf([]byte("not a payload")),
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
	if got, want := fmt.Sprint(findings(rep)), "[/pkgs/tool.rpm!/usr/bin/eicar.com present]"; got != want {
		t.Errorf("findings = %v, want %v", got, want)
	}
	if got, want := fmt.Sprint(skippedEntries(rep)), "[/pkgs/broken.rpm "+extract.SigArchive+"]"; got != want {
		t.Errorf("skipped = %v, want %v", got, want)
	}
}

// pharOf is a PHAR archive in the native format whose files (name,
// content, ...) are compressed with gzip (raw deflate, as PHP writes it).
func pharOf(t *testing.T, files ...string) string {
	t.Helper()
	le := binary.LittleEndian
	var entries, data []byte
	for i := 0; i < len(files); i += 2 {
		var b bytes.Buffer
		w, _ := flate.NewWriter(&b, flate.BestCompression)
		w.Write([]byte(files[i+1]))
		w.Close()
		entries = le.AppendUint32(entries, uint32(len(files[i])))
		entries = append(entries, files[i]...)
		entries = le.AppendUint32(entries, uint32(len(files[i+1])))
		entries = le.AppendUint32(entries, 0)
		entries = le.AppendUint32(entries, uint32(b.Len()))
		entries = le.AppendUint32(entries, 0)
		entries = le.AppendUint32(entries, 0o644|0x1000)
		entries = le.AppendUint32(entries, 0)
		data = append(data, b.Bytes()...)
	}
	m := le.AppendUint32(nil, uint32(len(files)/2))
	m = append(m, 0x11, 0x10)
	m = le.AppendUint32(m, 0)
	m = le.AppendUint32(m, 0)
	m = le.AppendUint32(m, 0)
	m = append(m, entries...)
	out := "#!/usr/bin/env php\n<?php Phar::mapPhar(); __HALT_COMPILER(); ?>\r\n"
	return out + string(le.AppendUint32(nil, uint32(len(m)))) + string(m) + string(data)
}

// clamd does not open PHAR archives: meles reads their files, also the
// compressed ones. The archive is scanned as a whole too (its stub).
func TestScanPhar(t *testing.T) {
	eicar := testimage.EICAR()
	phar := pharOf(t, "src/Tool.php", "<?php class Tool {}", "bin/eicar.com", strings.Repeat("padding ", 100)+eicar)
	if strings.Contains(phar, eicar) {
		t.Fatal("EICAR is readable in the archive: the test would not show what clamd misses")
	}
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{
		"/usr/local/bin/tool.phar": phar,
		"/usr/local/bin/cut.phar":  phar[:len(phar)-20],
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
	if got, want := fmt.Sprint(findings(rep)), "[/usr/local/bin/tool.phar!/bin/eicar.com present]"; got != want {
		t.Errorf("findings = %v, want %v", got, want)
	}
	if got, want := fmt.Sprint(skippedEntries(rep)), "[/usr/local/bin/cut.phar "+extract.SigArchive+"]"; got != want {
		t.Errorf("skipped = %v, want %v", got, want)
	}
}

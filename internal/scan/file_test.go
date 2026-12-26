package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ulikunitz/xz"

	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/ignore"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/testimage"
)

func xzOf(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(b)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// writeFile writes content to a new file in a temporary directory and
// returns its path.
func writeFile(t *testing.T, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newFileScanner(t *testing.T) *Scanner {
	return &Scanner{Engine: &fake.Engine{}, Limits: extract.Limits{MaxFileSize: 1 << 20}, Concurrency: 2, Spool: spool.New(t.TempDir(), 64<<20)}
}

// ScanFile walks a tar archive, plain or compressed, member by member, and
// scans any other file as one file at extract.FilePath, unpacked if meles
// reads its format.
func TestScanFile(t *testing.T) {
	eicar := testimage.EICAR()
	text := strings.Repeat("some text ", 1000) + eicar
	archive := tarOf(t, "usr/bin/eicar.com", eicar, "etc/hello", "hello\n")
	// Without EICAR: writing it to the temporary directory squashfs is built
	// in trips local virus scanners. The file count shows it was unpacked.
	sqfs, err := testimage.Squashfs(map[string]string{"etc/hello": "hello\n", "etc/world": "world\n"})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name         string
		content      []byte
		wantFindings []string
		wantFiles    int
	}{
		{"plain tar", archive, []string{"/usr/bin/eicar.com"}, 2},
		{"tar in gzip", gzipOf(t, archive), []string{"/usr/bin/eicar.com"}, 2},
		{"tar in zstd", zstdOf(t, archive), []string{"/usr/bin/eicar.com"}, 2},
		{"tar in xz", xzOf(t, archive), []string{"/usr/bin/eicar.com"}, 2},
		{"tar in lz4", lz4Of(t, archive, false), []string{"/usr/bin/eicar.com"}, 2},
		{"tar in lzma", lzmaOf(t, archive), []string{"/usr/bin/eicar.com"}, 2},
		{"clean tar", tarOf(t, "etc/hello", "hello\n"), nil, 1},
		{"other file", []byte(text), []string{extract.FilePath}, 1},
		{"empty file", nil, nil, 1},
		// clamd reads gzip itself: the file is scanned as it is.
		{"other file in gzip", gzipOf(t, []byte(text)), nil, 1},
		// clamd does not read zstd: meles decompresses it.
		{"other file in zstd", zstdOf(t, []byte(text)), []string{extract.FilePath + "!"}, 2},
		{"filesystem image", sqfs, nil, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := writeFile(t, "in.bin", tt.content)
			rep, err := newFileScanner(t).ScanFile(context.Background(), "firmware.bin", p)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range rep.Findings() {
				got = append(got, f.Path)
			}
			if strings.Join(got, ",") != strings.Join(tt.wantFindings, ",") {
				t.Errorf("findings = %v, want %v", got, tt.wantFindings)
			}
			if !rep.Complete {
				t.Errorf("report is not complete: %+v", rep.Skipped())
			}
			sum := sha256.Sum256(tt.content)
			digest := "sha256:" + hex.EncodeToString(sum[:])
			if rep.Ref != "firmware.bin" || rep.Input != p || rep.Digest != digest || !rep.File {
				t.Errorf("report ref %q, input %q, digest %s, file %v; want firmware.bin, %s, %s, true", rep.Ref, rep.Input, rep.Digest, rep.File, p, digest)
			}
			if len(rep.Platforms) != 1 || len(rep.Platforms[0].Layers) != 1 {
				t.Fatalf("platforms %+v, want one with one layer", rep.Platforms)
			}
			if l := rep.Platforms[0].Layers[0]; l.Digest != digest || l.Files != tt.wantFiles {
				t.Errorf("layer %+v, want digest %s and %d files", l, digest, tt.wantFiles)
			}
		})
	}
}

// meles only scans regular files: it is no host scanner.
func TestScanFileNotRegular(t *testing.T) {
	for name, p := range map[string]string{"directory": t.TempDir(), "device": os.DevNull} {
		t.Run(name, func(t *testing.T) {
			_, err := newFileScanner(t).ScanFile(context.Background(), filepath.Base(p), p)
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Errorf("err = %v, want not a regular file", err)
			}
		})
	}
	if _, err := newFileScanner(t).ScanFile(context.Background(), "missing", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("missing file: no error")
	}
}

// Data after the end of a compressed tar is no member of the archive and
// never dropped silently: decompressors that read on after the end of their
// stream fail the scan on it, lzma, which stops at its end marker, reports
// it as skipped.
func TestScanFileTrailingData(t *testing.T) {
	archive := tarOf(t, "etc/hello", "hello\n")
	junk := []byte(strings.Repeat("appended payload ", 100))
	for _, tt := range []struct {
		name       string
		compressed []byte
		wantErr    string // "": the appended data is skipped
	}{
		{"gzip", gzipOf(t, archive), "gzip: invalid header"},
		{"zstd", zstdOf(t, archive), "invalid input: magic number mismatch"},
		{"xz", xzOf(t, archive), "xz: invalid header magic bytes"},
		{"lz4", lz4Of(t, archive, false), "lz4: bad magic number"},
		{"lzma", lzmaOf(t, archive), ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := writeFile(t, "in", append(tt.compressed, junk...))
			rep, err := newFileScanner(t).ScanFile(context.Background(), "in", p)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), "read after the end of the archive: "+tt.wantErr) {
					t.Errorf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			sk := rep.Skipped()
			if rep.Complete || len(sk) != 1 || sk[0].Signature != extract.SigTrailingData || sk[0].Path != extract.TrailingDataPath {
				t.Fatalf("complete %v, skipped %+v; want the appended data skipped", rep.Complete, sk)
			}
			if sk[0].Size != int64(len(junk)) {
				t.Errorf("skipped size %d, want %d", sk[0].Size, len(junk))
			}
		})
	}
}

// An ignore rule's image matches the name a file was scanned under, as a
// glob and not as an image repository, or the digest of the file.
func TestScanFileIgnore(t *testing.T) {
	now := time.Now()
	content := tarOf(t, "usr/bin/eicar.com", testimage.EICAR())
	p := writeFile(t, "in", content)
	sum := sha256.Sum256(content)
	tests := []struct {
		name, image string
		ignored     bool
	}{
		{"name glob", "ontap-*.tgz", true},
		{"exact name", "ontap-9.1.tgz", true},
		{"other name", "asr9k-*.iso", false},
		{"no image", "", true},
		{"digest of the file", "sha256:" + hex.EncodeToString(sum[:]), true},
		{"other digest", "sha256:" + strings.Repeat("0", 64), false},
		// A file name is no image repository: Docker Hub names are not
		// expanded.
		{"repository", "docker.io/library/ontap-9.1.tgz", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rep, err := newFileScanner(t).ScanFile(context.Background(), "ontap-9.1.tgz", p)
			if err != nil {
				t.Fatal(err)
			}
			rules, errs := ignore.New([]ignore.Rule{{Path: "/usr/bin/eicar.com", Image: tt.image, Reason: "test", Evidence: []string{"test"}, Expires: now.Format("2006-01-02")}}, "test", now)
			if len(errs) > 0 {
				t.Fatal(errs)
			}
			rep.ApplyIgnore(rules, now)
			if got := len(rep.ActiveFindings()) == 0; got != tt.ignored {
				t.Errorf("ignored = %v, want %v", got, tt.ignored)
			}
		})
	}
}

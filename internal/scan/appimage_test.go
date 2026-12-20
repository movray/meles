package scan

import (
	"context"
	"encoding/binary"
	"fmt"
	"testing"

	"github.com/movray/meles/internal/engine/fake"
	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
	"github.com/movray/meles/internal/spool"
	"github.com/movray/meles/internal/testimage"
)

// appImageRuntimeELF is a minimal ELF64 with the AppImage type 2 magic and
// one segment that covers it: 120 bytes, the squashfs image follows.
func appImageRuntimeELF() []byte {
	le := binary.LittleEndian
	h := make([]byte, 64)
	copy(h, "\x7fELF\x02\x01\x01")
	copy(h[8:], "AI\x02")
	le.PutUint16(h[16:], 2)    // ET_EXEC
	le.PutUint16(h[18:], 0x3e) // x86-64
	le.PutUint32(h[20:], 1)
	le.PutUint64(h[32:], 64) // program headers
	le.PutUint16(h[52:], 64)
	le.PutUint16(h[54:], 56)
	le.PutUint16(h[56:], 1)
	p := make([]byte, 56)
	le.PutUint32(p, 1)        // PT_LOAD
	le.PutUint64(p[32:], 120) // file size
	return append(h, p...)
}

// The squashfs image of an AppImage is unpacked; clamd reads only the
// runtime ELF before it.
func TestScanAppImage(t *testing.T) {
	sq := squashfsImage(t, map[string]string{"/usr/bin/eicar.com": testimage.EICAR(), "/AppRun": "#!/bin/sh\n"})
	app := string(appImageRuntimeELF()) + sq
	img, err := testimage.Build([]testimage.Layer{{Files: map[string]string{
		"/opt/tool.AppImage":   app,
		"/opt/broken.AppImage": string(appImageRuntimeELF()) + "no squashfs image",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := serve(t, map[string]any{"img": img})
	for _, tt := range []struct {
		name         string
		spoolSize    int64
		wantFindings string
		wantSkipped  string
	}{
		{"unpacked", 64 << 20, "[/opt/tool.AppImage!/usr/bin/eicar.com present]", "[/opt/broken.AppImage " + extract.SigFilesystemImage + "]"},
		// Scanned as a whole, where the test image keeps EICAR readable.
		{"unpacking off", 0, "[/opt/tool.AppImage present]", "[/opt/broken.AppImage " + extract.SigFilesystemImage + " /opt/tool.AppImage " + extract.SigFilesystemImage + "]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newScanner(&fake.Engine{}, NewCache(10))
			s.Limits.MaxFileSize = 16 << 20
			if tt.spoolSize > 0 {
				s.Spool = spool.New(t.TempDir(), tt.spoolSize)
			}
			rep, err := s.Scan(context.Background(), reg.Ref("img"), source.PlatformFilter{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := fmt.Sprint(findings(rep)); got != tt.wantFindings {
				t.Errorf("findings = %v, want %v", got, tt.wantFindings)
			}
			if got := fmt.Sprint(skippedEntries(rep)); got != tt.wantSkipped {
				t.Errorf("skipped = %v, want %v", got, tt.wantSkipped)
			}
		})
	}
}

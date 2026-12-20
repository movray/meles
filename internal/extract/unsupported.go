package extract

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// Signatures of files that clamd scans as a whole without seeing their
// content, and that meles recognises but does not unpack.
const (
	// SigPacked marks an executable packed with UPX: clamd unpacks UPX in
	// Windows executables only, not in ELF files.
	SigPacked = "meles.Unsupported.Packed"
	// SigSelfExtracting marks a self-extracting shell archive (makeself),
	// whose archive after the script clamd does not open.
	SigSelfExtracting = "meles.Unsupported.SelfExtracting"
	// SigZipMethod marks a zip archive with entries compressed by a method
	// clamd does not decompress, such as zstd, xz or PPMd.
	SigZipMethod = "meles.Unsupported.ZipMethod"
)

// Unsupported returns the signature and reason for a file that starts
// with head if clamd cannot see its content and meles does not unpack it:
// compressed with lzop, lzip or compress (.Z), packed with UPX, a makeself
// archive. It returns "" for any other file. The caller checks
// DetectImage, Compression and Archive first.
func Unsupported(head []byte) (sig, reason string) {
	switch {
	case bytes.HasPrefix(head, []byte("\x89LZO\x00\r\n\x1a\n")):
		return SigCompression, "lzop-compressed: neither clamd nor meles decompresses it, its content was not scanned"
	case bytes.HasPrefix(head, []byte("LZIP")) && len(head) > 5 && head[4] == 1:
		return SigCompression, "lzip-compressed: neither clamd nor meles decompresses it, its content was not scanned"
	case len(head) > 3 && head[0] == 0x1f && head[1] == 0x9d && head[2]&0x60 == 0 && head[2]&0x1f >= 9 && head[2]&0x1f <= 16:
		return SigCompression, "compressed with compress (.Z): neither clamd nor meles decompresses it, its content was not scanned"
	case bytes.HasPrefix(head, []byte("\x7fELF")) && bytes.Contains(head[:min(len(head), 4096)], []byte("UPX!")):
		return SigPacked, "ELF packed with UPX: clamd unpacks UPX in Windows executables only, the packed program was not scanned"
	case bytes.HasPrefix(head, []byte("#!")) && bytes.Contains(head[:min(len(head), 16<<10)], []byte("generated using Makeself")):
		return SigSelfExtracting, "self-extracting shell archive (makeself): the archive after the script was not unpacked, its files were not scanned"
	}
	return "", ""
}

// IsZip reports whether head starts like a zip archive.
func IsZip(head []byte) bool { return bytes.HasPrefix(head, []byte("PK\x03\x04")) }

// ZipMethods reports the compression methods of entries of a zip archive
// of size bytes that clamd does not decompress, from tail, its last bytes
// (all of it for a small archive), as a reason, or "" if there are none.
// It reads the central directory: if that is not within tail, or cannot be
// parsed, it reports nothing; clamd reads the archive as it can.
func ZipMethods(tail []byte, size int64) string {
	// The end of central directory record: 22 bytes and a comment of up to
	// 64 KiB.
	i := bytes.LastIndex(tail[max(0, len(tail)-(22+65535)):], []byte("PK\x05\x06"))
	if i < 0 {
		return ""
	}
	eocd := tail[max(0, len(tail)-(22+65535))+i:]
	if len(eocd) < 22 {
		return ""
	}
	le := binary.LittleEndian
	cdSize, cdOff := int64(le.Uint32(eocd[12:])), int64(le.Uint32(eocd[16:]))
	if cdOff == 0xffffffff || cdSize == 0xffffffff {
		// ZIP64: the record before the locator in front of eocd.
		loc := len(tail) - len(eocd) - 20
		if loc < 0 || !bytes.Equal(tail[loc:loc+4], []byte("PK\x06\x07")) {
			return ""
		}
		rec := int64(le.Uint64(tail[loc+8:])) - (size - int64(len(tail)))
		if rec < 0 || rec+56 > int64(len(tail)) || !bytes.Equal(tail[rec:rec+4], []byte("PK\x06\x06")) {
			return ""
		}
		cdSize, cdOff = int64(le.Uint64(tail[rec+40:])), int64(le.Uint64(tail[rec+48:]))
	}
	start := cdOff - (size - int64(len(tail)))
	if start < 0 || cdSize < 0 || start+cdSize > int64(len(tail)) {
		return ""
	}
	cd := tail[start : start+cdSize]
	odd := map[uint16]int{}
	for len(cd) >= 46 && bytes.Equal(cd[:4], []byte("PK\x01\x02")) {
		if m := le.Uint16(cd[10:]); !zipMethodRead(m) {
			odd[m]++
		}
		n := 46 + int(le.Uint16(cd[28:])) + int(le.Uint16(cd[30:])) + int(le.Uint16(cd[32:]))
		if n > len(cd) {
			break
		}
		cd = cd[n:]
	}
	if len(odd) == 0 {
		return ""
	}
	var parts []string
	for m, n := range odd {
		parts = append(parts, fmt.Sprintf("%d %s", n, zipMethodName(m)))
	}
	sort.Strings(parts)
	return "zip archive with entries compressed by a method clamd does not decompress (" + strings.Join(parts, ", ") + "): they were not scanned"
}

// zipMethodRead reports whether clamd decompresses zip method m: stored,
// deflate, deflate64, bzip2 and LZMA (checked with ClamAV 1.4.7 and
// 1.5.5), shrink and implode (in its unzip code). AES (99) is encryption,
// which clamd reports itself.
func zipMethodRead(m uint16) bool {
	switch m {
	case 0, 1, 6, 8, 9, 12, 14, 99:
		return true
	}
	return false
}

func zipMethodName(m uint16) string {
	if n, ok := map[uint16]string{93: "zstd", 95: "xz", 98: "PPMd", 96: "JPEG", 97: "WavPack"}[m]; ok {
		return n
	}
	return fmt.Sprintf("method %d", m)
}

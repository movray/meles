package extract

import (
	"bufio"
	"bytes"
	"compress/bzip2"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// pharHalt ends the stub of a PHAR archive; the manifest follows.
	pharHalt = "__HALT_COMPILER();"
	// pharMaxStub bounds how far WalkPhar looks for pharHalt.
	pharMaxStub = 64 << 20
	// pharMaxManifest bounds the manifest, which is read into memory.
	pharMaxManifest = 64 << 20

	pharSigned    = 0x00010000
	pharEntryGzip = 0x00001000
	pharEntryBz2  = 0x00002000
)

// pharManifestStart returns where the manifest starts in rest, the bytes
// after pharHalt, as PHP reads it: " ?>" or "\n?>" may follow, then
// "\r\n" or "\n".
func pharManifestStart(rest []byte) int {
	n := 0
	if len(rest) >= 3 && (rest[0] == ' ' || rest[0] == '\n') && rest[1] == '?' && rest[2] == '>' {
		n = 3
		switch {
		case bytes.HasPrefix(rest[n:], []byte("\r\n")):
			n += 2
		case bytes.HasPrefix(rest[n:], []byte("\n")):
			n++
		}
	}
	return n
}

// isPhar reports whether head, the start of a file, holds the end of the
// stub of a PHAR archive in the native format followed by a plausible
// manifest. PHP files may contain pharHalt for other reasons, such as
// installers with data appended; the manifest fields must fit together.
// PHAR archives in the tar and zip formats are opened by clamd.
func isPhar(head []byte) bool {
	// A stub is PHP code, run by php or as a script.
	if !bytes.HasPrefix(head, []byte("<?php")) && !bytes.HasPrefix(head, []byte("#!")) {
		return false
	}
	i := bytes.Index(head, []byte(pharHalt))
	if i < 0 {
		return false
	}
	m := head[i+len(pharHalt):]
	m = m[pharManifestStart(m):]
	if len(m) < 26 {
		return false
	}
	size := binary.LittleEndian.Uint32(m)
	files := binary.LittleEndian.Uint32(m[4:])
	alias := binary.LittleEndian.Uint32(m[14:])
	// After the length: files, API version, flags, alias length, alias,
	// metadata length; each file at least 24 bytes and a name.
	return size >= 18 && size <= pharMaxManifest && uint64(files)*25 <= uint64(size) && uint64(alias)+18 <= uint64(size)
}

// WalkPhar reads the PHAR archive r in the native format, such as
// composer.phar, and calls fn for every file with content, decompressed if
// it is compressed with gzip or bzip2. It reads the archive to its end. At
// most max bytes are decompressed (0: no limit). Anything it cannot read
// is an error, so that no file is passed over: no end of the stub within
// pharMaxStub, a manifest that does not fit together, a file cut off or
// longer than its size, data after the files that is no signature. An
// error of fn is returned unchanged.
func WalkPhar(r io.Reader, max int64, fn func(Member) error) error {
	br := bufio.NewReader(r)
	if err := skipPharStub(br); err != nil {
		return err
	}
	rest, _ := br.Peek(5)
	if _, err := br.Discard(pharManifestStart(rest)); err != nil {
		return unexpectedEOF(err)
	}
	var n [4]byte
	if _, err := io.ReadFull(br, n[:]); err != nil {
		return fmt.Errorf("manifest: %w", unexpectedEOF(err))
	}
	size := binary.LittleEndian.Uint32(n[:])
	if size > pharMaxManifest {
		return fmt.Errorf("manifest of %d bytes", size)
	}
	manifest := make([]byte, size)
	if _, err := io.ReadFull(br, manifest); err != nil {
		return fmt.Errorf("manifest: %w", unexpectedEOF(err))
	}
	files, flags, err := parsePharManifest(manifest)
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	left := max
	for _, f := range files {
		raw := &exactReader{r: br, n: f.compressed}
		// An io.ByteReader: the decompressors read no further than the end
		// of their stream, so that data after it shows.
		rawBuf := bufio.NewReader(raw)
		var content io.Reader = rawBuf
		switch {
		case f.flags&pharEntryGzip != 0:
			content = flate.NewReader(rawBuf)
		case f.flags&pharEntryBz2 != 0:
			content = bzip2.NewReader(rawBuf)
		}
		if max > 0 {
			content = &maxReader{r: content, left: left}
		}
		body := &exactReader{r: content, n: f.size}
		if f.size > 0 {
			if err := fn(Member{Name: f.name, Size: f.size, Content: body}); err != nil {
				return err
			}
		}
		if _, err := io.Copy(io.Discard, body); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		// Nothing may be left of the compressed data: a file longer
		// than its size would hide the rest.
		if extra, err := content.Read(make([]byte, 1)); extra > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			return fmt.Errorf("%s: more data than its size of %d bytes", f.name, f.size)
		}
		if rawBuf.Buffered() > 0 || raw.n > 0 {
			return fmt.Errorf("%s: data after its compressed content", f.name)
		}
		left -= f.size
	}
	return checkPharSignature(br, flags)
}

// skipPharStub reads br up to and with the first pharHalt.
func skipPharStub(br *bufio.Reader) error {
	matched := 0
	for read := 0; read < pharMaxStub; read++ {
		c, err := br.ReadByte()
		if err != nil {
			return errors.New("no PHAR stub end")
		}
		switch {
		case c == pharHalt[matched]:
			matched++
			if matched == len(pharHalt) {
				return nil
			}
		case c == pharHalt[0]:
			matched = 1
		default:
			matched = 0
		}
	}
	return errors.New("no PHAR stub end")
}

type pharFile struct {
	name             string
	size, compressed int64
	flags            uint32
}

// parsePharManifest parses the manifest after its length field.
func parsePharManifest(m []byte) ([]pharFile, uint32, error) {
	p := pharParser{b: m}
	count := p.u32()
	p.skip(2) // API version
	flags := p.u32()
	p.skip(int(p.u32())) // alias
	p.skip(int(p.u32())) // metadata
	if p.err != nil {
		return nil, 0, p.err
	}
	if uint64(count)*24 > uint64(len(m)) {
		return nil, 0, fmt.Errorf("%d files in %d bytes", count, len(m))
	}
	files := make([]pharFile, 0, count)
	for range count {
		var f pharFile
		f.name = string(p.bytes(int(p.u32())))
		f.size = int64(p.u32())
		p.skip(4) // time
		f.compressed = int64(p.u32())
		p.skip(4) // CRC32
		f.flags = p.u32()
		p.skip(int(p.u32())) // metadata
		if p.err != nil {
			return nil, 0, p.err
		}
		if f.flags&(pharEntryGzip|pharEntryBz2) == 0 && f.compressed != f.size {
			return nil, 0, fmt.Errorf("%s: %d bytes stored for %d", f.name, f.compressed, f.size)
		}
		files = append(files, f)
	}
	if len(p.b) != 0 {
		return nil, 0, fmt.Errorf("%d bytes after the entries", len(p.b))
	}
	return files, flags, nil
}

// checkPharSignature reads what follows the files: nothing, or with the
// signature flag a signature of its type's length, its type and "GBMB".
func checkPharSignature(br *bufio.Reader, flags uint32) error {
	rest, err := io.ReadAll(io.LimitReader(br, 1<<20))
	if err != nil {
		return err
	}
	if flags&pharSigned == 0 {
		if len(rest) != 0 {
			return fmt.Errorf("%d bytes after the files", len(rest))
		}
		return nil
	}
	if len(rest) < 8 || !bytes.HasSuffix(rest, []byte("GBMB")) {
		return errors.New("no signature after the files")
	}
	sig := len(rest) - 8
	switch typ := binary.LittleEndian.Uint32(rest[sig:]); typ {
	case 0x01, 0x02, 0x03, 0x04: // MD5, SHA1, SHA256, SHA512
		if want := map[uint32]int{1: 16, 2: 20, 3: 32, 4: 64}[typ]; sig != want {
			return fmt.Errorf("signature of %d bytes, want %d", sig, want)
		}
	case 0x10, 0x11, 0x12: // OpenSSL: the signature, then its length
		if sig < 4 || int(binary.LittleEndian.Uint32(rest[sig-4:])) != sig-4 {
			return errors.New("OpenSSL signature does not fit its length")
		}
	default:
		return fmt.Errorf("unknown signature type %#x", typ)
	}
	return nil
}

// pharParser reads little-endian fields; the first error sticks.
type pharParser struct {
	b   []byte
	err error
}

func (p *pharParser) bytes(n int) []byte {
	if p.err != nil {
		return nil
	}
	if n < 0 || n > len(p.b) {
		p.err = errors.New("manifest cut off")
		return nil
	}
	b := p.b[:n]
	p.b = p.b[n:]
	return b
}

func (p *pharParser) skip(n int) { p.bytes(n) }

func (p *pharParser) u32() uint32 {
	b := p.bytes(4)
	if b == nil {
		return 0
	}
	return binary.LittleEndian.Uint32(b)
}

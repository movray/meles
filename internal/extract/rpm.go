package extract

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	rpmLeadSize = 96
	rpmMagic    = "\xed\xab\xee\xdb"
	// rpmHeaderMagic starts the signature and the main header.
	rpmHeaderMagic = "\x8e\xad\xe8\x01"
	// rpmMaxHeader bounds a header; rpm itself allows 256 MiB of data and
	// writes far less.
	rpmMaxHeader = 64 << 20
)

// WalkRpm reads the RPM package r and calls fn for every entry of its
// payload, the cpio archive of the files, as WalkCpio does. It skips the
// lead, the signature and the main header by their length fields without
// reading their tags, and reads the payload, compressed with gzip, xz,
// zstd, bzip2, lz4 or lzma, to the end of r. At most max bytes are
// decompressed (0: no limit). Anything it cannot read is an error: a
// header that is no RPM header, a payload that is no cpio archive in the
// newc format (such as the format of packages with files of 4 GiB and
// more), data after the payload. An error of fn is returned unchanged.
func WalkRpm(r io.Reader, max int64, fn func(CpioEntry) error) error {
	br := bufio.NewReader(r)
	lead := make([]byte, rpmLeadSize)
	if _, err := io.ReadFull(br, lead); err != nil || string(lead[:4]) != rpmMagic {
		return errors.New("no RPM package")
	}
	// The signature header is padded to a multiple of 8 bytes.
	if err := skipRpmHeader(br, true); err != nil {
		return fmt.Errorf("signature header: %w", err)
	}
	if err := skipRpmHeader(br, false); err != nil {
		return fmt.Errorf("header: %w", err)
	}
	var fnErr error
	err := WalkCpio(br, max, func(e CpioEntry) error {
		fnErr = fn(e)
		return fnErr
	})
	if err != nil && err != fnErr {
		return fmt.Errorf("payload: %w", err)
	}
	return err
}

// skipRpmHeader reads past a header structure: magic, reserved bytes, the
// number of index entries and the size of the data, then 16 bytes per
// entry and the data.
func skipRpmHeader(br *bufio.Reader, pad bool) error {
	var h [16]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return unexpectedEOF(err)
	}
	if string(h[:4]) != rpmHeaderMagic {
		return errors.New("no header magic")
	}
	entries := int64(binary.BigEndian.Uint32(h[8:]))
	size := int64(binary.BigEndian.Uint32(h[12:]))
	n := entries*16 + size
	if n > rpmMaxHeader {
		return fmt.Errorf("%d entries and %d bytes of data", entries, size)
	}
	if pad {
		n += (8 - size%8) % 8
	}
	if _, err := io.CopyN(io.Discard, br, n); err != nil {
		return unexpectedEOF(err)
	}
	return nil
}

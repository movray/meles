package extract

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	arMagic      = "!<arch>\n"
	arHeaderSize = 60
	// arMaxNames bounds the table of long names (GNU "//" member) that is
	// kept in memory.
	arMaxNames = 1 << 20
	// arMaxName bounds a name stored in front of the content (BSD "#1/n").
	arMaxName = 4096
)

// Member is a member of an ar archive or a file of a PHAR archive, as
// WalkAr and WalkPhar pass them on.
type Member struct {
	// Name as in the archive, with the long names of GNU and BSD ar
	// resolved, such as data.tar.xz or object.o.
	Name string
	// Size and Content of the member. Reading Content fails with
	// io.ErrUnexpectedEOF if the archive ends before Size bytes.
	Size    int64
	Content io.Reader
}

// Archive returns the name of an archive format of a file that starts
// with head if clamd does not open it, else "": "deb" for a Debian package,
// "ar" for any other ar archive, such as a static library, "rpm" for an
// RPM package, "phar" for a PHAR archive in the native format.
func Archive(head []byte) string {
	if at(head, 0, rpmMagic) {
		return "rpm"
	}
	if isPhar(head) {
		return "phar"
	}
	if !bytes.HasPrefix(head, []byte(arMagic)) {
		return ""
	}
	if at(head, len(arMagic), "debian-binary") {
		return "deb"
	}
	return "ar"
}

// WalkAr reads the ar archive r, such as a static library or a Debian
// package, and calls fn for every member with content, except the symbol
// tables of GNU and BSD ar and the table of long names, which it reads
// itself. It reads the archive to its end. Anything it cannot read is an
// error, so that no member is passed over: a header that is no ar header,
// a name it cannot resolve, a member cut off. An error of fn is returned
// unchanged.
func WalkAr(r io.Reader, fn func(Member) error) error {
	br := bufio.NewReader(r)
	magic := make([]byte, len(arMagic))
	if _, err := io.ReadFull(br, magic); err != nil || string(magic) != arMagic {
		return errors.New("no ar archive")
	}
	var names []byte
	for {
		var h [arHeaderSize]byte
		n, err := io.ReadFull(br, h[:])
		if n == 0 && errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("header: %w", unexpectedEOF(err))
		}
		if string(h[58:60]) != "`\n" {
			return errors.New("invalid header: no ar header magic")
		}
		size, err := strconv.ParseInt(strings.TrimRight(string(h[48:58]), " "), 10, 64)
		if err != nil || size < 0 {
			return fmt.Errorf("invalid header: size %q", h[48:58])
		}
		name := strings.TrimRight(string(h[:16]), " ")
		total := size
		content := io.Reader(&exactReader{r: br, n: size})
		switch {
		case name == "/" || name == "/SYM64/" || name == "__.SYMDEF" || name == "__.SYMDEF SORTED":
			// Symbol table: offsets of the symbols in the objects.
			name = ""
		case name == "//":
			if size > arMaxNames {
				return fmt.Errorf("table of long names of %d bytes", size)
			}
			if names, err = io.ReadAll(content); err != nil {
				return fmt.Errorf("table of long names: %w", err)
			}
			name = ""
		case strings.HasPrefix(name, "#1/"):
			// BSD: the name is the start of the content.
			n, err := strconv.ParseInt(name[3:], 10, 64)
			if err != nil || n < 0 || n > arMaxName || n > size {
				return fmt.Errorf("invalid name %q", name)
			}
			b := make([]byte, n)
			if _, err := io.ReadFull(content, b); err != nil {
				return fmt.Errorf("name: %w", unexpectedEOF(err))
			}
			name = strings.TrimRight(string(b), "\x00")
			size -= n
		case len(name) > 1 && name[0] == '/' && name[1] >= '0' && name[1] <= '9':
			// GNU: offset into the table of long names, each ending in "/\n".
			off, err := strconv.Atoi(name[1:])
			if err != nil || off >= len(names) {
				return fmt.Errorf("invalid long name %q", name)
			}
			end := bytes.Index(names[off:], []byte("/\n"))
			if end < 0 {
				return fmt.Errorf("invalid long name %q", name)
			}
			name = string(names[off : off+end])
		default:
			// GNU ends short names with a slash.
			name = strings.TrimSuffix(name, "/")
		}
		if name != "" {
			if err := fn(Member{Name: name, Size: size, Content: content}); err != nil {
				return err
			}
		}
		if _, err := io.Copy(io.Discard, content); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		// Members start at even offsets.
		if total%2 == 1 {
			if _, err := br.Discard(1); err != nil && !errors.Is(err, io.EOF) {
				return err
			}
		}
	}
}

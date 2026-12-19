package extract

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// arHeader is an ar member header for name and size.
func arHeader(name string, size int) string {
	return fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "100644", size)
}

// arMember is a member with its header and padding.
func arMember(name, content string) string {
	m := arHeader(name, len(content)) + content
	if len(content)%2 == 1 {
		m += "\n"
	}
	return m
}

// arEntries walks b and lists its members as "name size content".
func arEntries(b []byte) ([]string, error) {
	var out []string
	err := WalkAr(bytes.NewReader(b), func(e ArEntry) error {
		content, err := io.ReadAll(e.Content)
		if err != nil {
			return err
		}
		out = append(out, fmt.Sprintf("%s %d %s", e.Name, e.Size, content))
		return nil
	})
	return out, err
}

func TestWalkAr(t *testing.T) {
	long := "a-very-long-object-file-name.o"
	gnuNames := long + "/\n" + "second-long-name-object.o/\n"
	tests := []struct {
		name    string
		in      string
		want    []string
		wantErr string
	}{
		{"members", arMagic + arMember("hello.o/", "hello") + arMember("b.o/", "bb"),
			[]string{"hello.o 5 hello", "b.o 2 bb"}, ""},
		{"Debian package", arMagic + arMember("debian-binary", "2.0\n") + arMember("control.tar.xz", "ctl") + arMember("data.tar.xz", "data"),
			[]string{"debian-binary 4 2.0\n", "control.tar.xz 3 ctl", "data.tar.xz 4 data"}, ""},
		{"GNU symbol table and long names", arMagic + arMember("/", "\x00\x00\x00\x00") + arMember("//", gnuNames) +
			arMember("/0", "first") + arMember(fmt.Sprintf("/%d", len(long)+2), "second"),
			[]string{long + " 5 first", "second-long-name-object.o 6 second"}, ""},
		{"BSD long name", arMagic + arMember("#1/20", "long-bsd-name.o\x00\x00\x00\x00\x00content") + arMember("x.o", "x"),
			[]string{"long-bsd-name.o 7 content", "x.o 1 x"}, ""},
		{"BSD symbol table", arMagic + arMember("__.SYMDEF", "symbols") + arMember("x.o", "x"), []string{"x.o 1 x"}, ""},
		{"empty archive", arMagic, nil, ""},
		{"last padding missing", arMagic + arHeader("odd.o", 3) + "abc", []string{"odd.o 3 abc"}, ""},

		// Anything WalkAr cannot read is an error, never the end.
		{"no archive", "hello", nil, "no ar archive"},
		{"bad header magic", arMagic + strings.Repeat("x", 60), nil, "invalid header"},
		{"bad size", arMagic + fmt.Sprintf("%-16s%-12s%-6s%-6s%-8s%-10s`\n", "x", "0", "0", "0", "0", "-1"), nil, "invalid header"},
		{"cut off in a member", arMagic + arHeader("a.o", 10) + "abc", nil, "unexpected EOF"},
		{"cut off in a header", arMagic + arMember("a.o", "aa") + "a.o   ", []string{"a.o 2 aa"}, "unexpected EOF"},
		{"long name without a table", arMagic + arMember("/0", "x"), nil, "invalid long name"},
		{"long name past the table", arMagic + arMember("//", "a/\n") + arMember("/10", "x"), nil, "invalid long name"},
		{"BSD name longer than the member", arMagic + arMember("#1/20", "short"), nil, "invalid name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := arEntries([]byte(tt.in))
			if (err == nil) != (tt.wantErr == "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if fmt.Sprint(got) != fmt.Sprint(tt.want) {
				t.Errorf("entries = %q, want %q", got, tt.want)
			}
		})
	}
}

// An error of the caller ends the walk unchanged, and content the caller
// does not read is skipped.
func TestWalkArCallback(t *testing.T) {
	in := arMagic + arMember("a.o", "aaaa") + arMember("b.o", "bbb") + arMember("c.o", "c")
	var names []string
	stop := errors.New("stop")
	err := WalkAr(strings.NewReader(in), func(e ArEntry) error {
		names = append(names, e.Name)
		if e.Name == "b.o" {
			return stop
		}
		return nil
	})
	if err != stop || fmt.Sprint(names) != "[a.o b.o]" {
		t.Errorf("err = %v, names = %v", err, names)
	}
}

func TestArchive(t *testing.T) {
	for in, want := range map[string]string{
		arMagic + arHeader("debian-binary", 4): "deb",
		arMagic + arHeader("libfoo.o/", 4):     "ar",
		arMagic:                                "ar",
		"!<arch":                               "",
		"hello":                                "",
	} {
		if got := Archive([]byte(in)); got != want {
			t.Errorf("Archive(%q) = %q, want %q", in, got, want)
		}
	}
}

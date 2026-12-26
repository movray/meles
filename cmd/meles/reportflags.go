package main

import (
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/spf13/pflag"

	"github.com/movray/meles/internal/ignore"
	"github.com/movray/meles/internal/report"
	"github.com/movray/meles/internal/scan"
)

// reportFlags are the flags of the CLI scan commands that decide how the
// reports are written and which exit code they give.
type reportFlags struct {
	format     string
	exitCode   int
	skipped    int
	ignoreFile string
}

func (f *reportFlags) register(fs *pflag.FlagSet) {
	fs.StringVar(&f.format, "format", "table", "output format: table, json, sarif (e.g. for GitHub code scanning)")
	fs.IntVar(&f.exitCode, "exit-code", exitFound, "exit code when malware is found (0 = report only; 2 is reserved for errors)")
	fs.IntVar(&f.skipped, "skipped-exit-code", exitFound, "exit code when files were not scanned (e.g. above --max-file-size): 1 = treat as finding, 2 = treat as error, 0 = report only")
	fs.StringVar(&f.ignoreFile, "ignorefile", "", "YAML file with ignore rules (path, signature, image, sha256; each with reason and expires): matching findings and skipped files are listed but do not count")
}

// rules validates the flags and returns the ignore rules, nil without
// --ignorefile.
func (f *reportFlags) rules() (*ignore.Rules, error) {
	if f.exitCode == exitError || f.exitCode < 0 || f.exitCode > 255 {
		return nil, fmt.Errorf("--exit-code %d: must be 0..255 and not %d, which is reserved for errors", f.exitCode, exitError)
	}
	if f.skipped < 0 || f.skipped > 255 {
		return nil, fmt.Errorf("--skipped-exit-code %d: must be 0..255", f.skipped)
	}
	if !slices.Contains(report.Formats, f.format) {
		return nil, fmt.Errorf("--format %q: supported are %s", f.format, strings.Join(report.Formats, ", "))
	}
	if f.ignoreFile == "" {
		return nil, nil
	}
	return loadIgnoreFile(f.ignoreFile)
}

// write writes the reports and returns the exit code they give as an
// exitCodeError, nil for exitClean.
func (f *reportFlags) write(w io.Writer, reps []*scan.Report, inv report.Invocation) error {
	if err := report.Write(w, f.format, reps, inv); err != nil {
		return err
	}
	// Errors win over findings: a failed scan must never pass.
	switch {
	case len(inv.Failed) > 0:
		return exitCodeError{exitError}
	case anyInfected(reps) && f.exitCode != exitClean:
		return exitCodeError{f.exitCode}
	case anyIncomplete(reps) && f.skipped != exitClean:
		return exitCodeError{f.skipped}
	}
	return nil
}

func anyIncomplete(reps []*scan.Report) bool {
	for _, r := range reps {
		if !r.Complete {
			return true
		}
	}
	return false
}

func anyInfected(reps []*scan.Report) bool {
	for _, r := range reps {
		if r.Infected() {
			return true
		}
	}
	return false
}

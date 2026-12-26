package scan

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/movray/meles/internal/extract"
	"github.com/movray/meles/internal/source"
)

// filePlatform names the one platform of a file report.
const filePlatform = "file"

// ScanFile scans the regular file at path like a layer and reports it under
// name: a tar archive, plain or compressed (extract.Decompress), member by
// member, any other file as one file at extract.FilePath, unpacked if meles
// reads its format. An error means the file was not fully scanned; it must
// never be treated as clean.
func (s *Scanner) ScanFile(ctx context.Context, name, path string) (*Report, error) {
	started := time.Now()
	version, err := s.Engine.Version(ctx)
	if err != nil {
		return nil, &EngineError{fmt.Errorf("engine version: %w", err)}
	}
	f, err := openRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	res := &layerResult{}
	var sum string
	workers := max(s.Concurrency, 1)
	jobs := make(chan scanJob, workers)
	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error {
		defer close(jobs)
		var err error
		sum, err = s.walkFile(gctx, f, res, jobs)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return nil
	})
	s.startWorkers(gctx, g, workers, jobs)
	if err := g.Wait(); err != nil {
		return nil, err
	}

	digest := "sha256:" + sum
	rep := &Report{Ref: name, Input: path, Digest: digest, Engine: version, Platform: filePlatform, StartedAt: started, File: true}
	layer := LayerReport{Index: 1, Digest: digest, Files: res.meta.Files + res.unpacked, Bytes: res.meta.Bytes}
	noConfig := &layerResult{meta: &extract.Layer{}}
	rep.Platforms = []PlatformReport{buildPlatformReport(source.PlatformImage{Platform: filePlatform, Digest: digest},
		ConfigReport{}, noConfig, []LayerReport{layer}, []*layerResult{res})}
	rep.Complete = len(rep.Skipped()) == 0
	rep.FinishedAt = time.Now()
	return rep, nil
}

// openRegular opens the file at path if it is a regular file: meles is no
// host scanner, it does not walk directories or read devices. The mode is
// checked before the file is opened, as opening a named pipe waits for a
// writer, and again on the open file, in case path was replaced meanwhile.
func openRegular(path string) (*os.File, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !os.SameFile(fi, opened) {
		f.Close()
		return nil, fmt.Errorf("%s changed while it was opened", path)
	}
	return f, nil
}

// walkFile queues the files of f and returns its sha256, hex. Data after
// the end of a compressed tar that the decompressor did not read is
// reported as skipped; most decompressors read on and fail on it.
func (s *Scanner) walkFile(ctx context.Context, f *os.File, res *layerResult, jobs chan<- scanJob) (string, error) {
	compression, tar, err := sniffFile(f)
	if err != nil {
		return "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	raw := bufio.NewReaderSize(io.TeeReader(f, h), extract.DetectPeek)
	content := raw
	// Only a tar archive is decompressed here: any other compressed file is
	// one file, decompressed by the engine or by meles like a file in a
	// layer.
	if tar && compression != "" {
		_, dr := extract.Decompress(raw)
		content = bufio.NewReaderSize(dr, extract.DetectPeek)
	}
	if res.meta, err = s.walkContent(ctx, content, tar, extract.FilePath, res, jobs); err != nil {
		return "", err
	}
	th := sha256.New()
	n, err := io.Copy(th, raw)
	if err != nil {
		return "", fmt.Errorf("read: %w", err)
	}
	if n > 0 {
		res.meta.Skipped = append(res.meta.Skipped, extract.Skipped{Path: extract.TrailingDataPath, Size: n,
			Reason: "data after the end of the " + compression + " stream", Signature: extract.SigTrailingData, SHA256: hex.EncodeToString(th.Sum(nil))})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sniffFile returns the compression of f (as extract.Decompress names it, ""
// for none) and whether its content, decompressed, is a tar archive. It
// reads from the current offset.
func sniffFile(f *os.File) (compression string, tar bool, err error) {
	br := bufio.NewReaderSize(f, extract.DetectPeek)
	if c, dr := extract.Decompress(br); dr != nil {
		return c, extract.StartsWithTar(bufio.NewReaderSize(dr, extract.DetectPeek)), nil
	}
	return "", extract.StartsWithTar(br), nil
}

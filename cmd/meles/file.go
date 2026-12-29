package main

import (
	"log/slog"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/movray/meles/internal/report"
	"github.com/movray/meles/internal/scan"
)

func newFileCmd() *cobra.Command {
	var (
		sf scanFlags
		rf reportFlags
	)
	cmd := &cobra.Command{
		Use:   "file <path>...",
		Short: "Scan local files like image layers",
		Long: `file scans each regular file like a layer of an image: a tar archive,
plain or compressed with gzip, zstd, xz, bzip2, lz4 or lzma, member by member,
any other file as one file, unpacked if it is a filesystem or disk image,
package or initramfs. Directories, devices and named pipes are not scanned.

A file is reported under its base name, its findings under the path of the
member, such as /usr/bin/x or /netboot/rootfs.img!/etc/x, or /(file content)
for a file that is no tar archive. In ignore rules, image is a glob of the
base name (e.g. "firmware-*.tgz") or the sha256 digest of the file.`,
		Example: `  meles file firmware.tgz
  meles file --ignorefile meles-ignore.yaml downloads/*.iso
  meles file --format json --spool-dir /data/spool --max-spool-size 8G update.iso`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, paths []string) error {
			rules, err := rf.rules()
			if err != nil {
				return err
			}
			s, err := sf.scanner(nil)
			if err != nil {
				return err
			}
			var reps []*scan.Report
			inv := report.Invocation{Version: version}
			for _, p := range paths {
				rep, err := s.ScanFile(cmd.Context(), filepath.Base(p), p)
				if err != nil {
					slog.Error("scan failed", "path", p, "err", err)
					inv.Failed = append(inv.Failed, report.Failure{Ref: p, Err: err.Error()})
					continue
				}
				rep.ApplyIgnore(rules, time.Now())
				reps = append(reps, rep)
			}
			return rf.write(cmd.OutOrStdout(), reps, inv)
		},
	}
	sf.registerEngine(cmd.Flags())
	rf.register(cmd.Flags())
	return cmd
}

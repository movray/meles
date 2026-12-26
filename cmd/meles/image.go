package main

import (
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/movray/meles/internal/report"
	"github.com/movray/meles/internal/scan"
	"github.com/movray/meles/internal/source"
)

func newImageCmd() *cobra.Command {
	var (
		sf        scanFlags
		rf        reportFlags
		platforms string
		input     string
	)
	cmd := &cobra.Command{
		Use:   "image <ref>... | --input <path> [name]",
		Short: "Scan container images from a registry or a local archive",
		Long: `image scans container images layer by layer: from a registry, without a
Docker daemon, or with --input from a local OCI image layout or docker save
archive, so that CI can scan an image before pushing it.

--input takes a directory with an OCI image layout, or a tar of one (docker
save since Docker 25, docker buildx build --output type=oci,dest=app.tar,
podman save --format oci-archive, skopeo copy ... oci-archive:app.tar), or a
docker save archive of older Docker versions (also podman save). Tars may be
gzip or zstd compressed; a compressed tar is unpacked into one temporary file
(TMPDIR) first. If the input holds several images, name the one to scan.`,
		Example: `  meles image alpine:3.20
  meles image --platform host --format json ghcr.io/org/app:1.2
  meles image --format sarif ghcr.io/org/app:1.2 > meles.sarif
  MELES_CLAMD=tcp://clamd:3310 meles image registry.example.com/app@sha256:...
  meles image --ignorefile meles-ignore.yaml nextcloud:33
  docker save app:1.4 -o app.tar && meles image --input app.tar
  meles image --input oci-layout/ registry.example.com/app:1.4`,
		Args: func(cmd *cobra.Command, args []string) error {
			if input != "" {
				return cobra.MaximumNArgs(1)(cmd, args)
			}
			return cobra.MinimumNArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, refs []string) error {
			rules, err := rf.rules()
			if err != nil {
				return err
			}
			pf, err := source.ParsePlatforms(platforms)
			if err != nil {
				return fmt.Errorf("--platform: %w", err)
			}
			s, err := sf.scanner(scan.NewCache(1000))
			if err != nil {
				return err
			}

			var opts []scan.Option
			if input != "" {
				opts = append(opts, scan.WithInput(input))
				if len(refs) == 0 {
					refs = []string{""}
				}
			}
			var reps []*scan.Report
			inv := report.Invocation{Version: version}
			for _, ref := range refs {
				rep, err := s.Scan(cmd.Context(), ref, pf, nil, opts...)
				if err != nil {
					what := ref
					if input != "" {
						what = strings.TrimSpace(input + " " + ref)
					}
					slog.Error("scan failed", "ref", what, "err", err)
					inv.Failed = append(inv.Failed, report.Failure{Ref: what, Err: err.Error()})
					continue
				}
				rep.ApplyIgnore(rules, time.Now())
				reps = append(reps, rep)
			}
			return rf.write(cmd.OutOrStdout(), reps, inv)
		},
	}
	sf.register(cmd.Flags())
	rf.register(cmd.Flags())
	cmd.Flags().StringVar(&input, "input", "", "read the image from a local OCI image layout (directory or tar) or docker save archive instead of a registry; the argument then names the image in it, if it holds several")
	cmd.Flags().StringVar(&platforms, "platform", "all", "platforms of multi-arch images: all, host or a list like linux/amd64,linux/arm64")
	return cmd
}

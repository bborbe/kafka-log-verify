// Copyright (c) 2026 Benjamin Borbe All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package cli implements the kafka-log-verify command.
package cli

import (
	"context"
	"encoding/json"
	stderrors "errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"github.com/bborbe/errors"
	"github.com/spf13/cobra"

	"github.com/bborbe/kafka-log-verify/pkg/scanner"
)

var version = "dev"

// unrepairableError is returned when corrupt batches remain that cannot be
// repaired; Execute maps it to exit code 3.
type unrepairableError struct {
	count int
}

func (e *unrepairableError) Error() string {
	return fmt.Sprintf("%d unrepairable corrupt batch(es) found", e.count)
}

// Execute runs the CLI and exits with a non-zero code on failure.
func Execute() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		cancel()
	}()

	if err := Run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		var target *unrepairableError
		if stderrors.As(err, &target) {
			os.Exit(3)
		}
		os.Exit(1)
	}
}

// Run parses args and runs the scanner.
func Run(ctx context.Context, args []string) error {
	var dir string
	var repair bool
	var reportPath string
	var alertCmd string
	var verbose bool

	rootCmd := &cobra.Command{
		Use:          "kafka-log-verify",
		Short:        "Verify Kafka .log segment CRC32C and repair single-byte corruption",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			level := slog.LevelInfo
			if verbose {
				level = slog.LevelDebug
			}
			slog.SetDefault(
				slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})),
			)

			report, err := scanner.Scan(ctx, scanner.Options{Dir: dir, Repair: repair})
			if err != nil {
				return err
			}
			for _, f := range report.Findings {
				slog.Warn(
					"corrupt batch",
					"topic", f.Topic, "partition", f.Partition, "offset", f.BaseOffset,
					"file", f.File, "byte_position", f.BytePosition,
					"stored_crc", fmt.Sprintf("%08x", f.StoredCRC),
					"computed_crc", fmt.Sprintf("%08x", f.ComputedCRC),
					"candidates", f.CandidateCount, "repaired", f.Repaired,
					"unrepairable", f.Unrepairable, "reason", f.Reason,
				)
			}
			summary, err := json.Marshal(map[string]any{
				"dir": report.Dir, "files": report.Files, "batches": report.Batches,
				"corrupt": report.Corrupt, "repaired": report.Repaired,
				"unrepairable": report.Unrepairable,
			})
			if err != nil {
				return errors.Wrapf(ctx, err, "marshal summary")
			}
			fmt.Println(string(summary))
			if reportPath != "" {
				if err := scanner.WriteReport(ctx, reportPath, report); err != nil {
					return err
				}
			}
			if report.Unrepairable > 0 {
				postAlerts(ctx, alertCmd, report.Findings)
				return &unrepairableError{count: report.Unrepairable}
			}
			return nil
		},
	}

	rootCmd.Flags().StringVar(&dir, "dir", "", "Kafka data dir (or a single partition dir) to scan")
	rootCmd.Flags().
		BoolVar(&repair, "repair", false, "repair uniquely repairable single-byte corruption in place")
	rootCmd.Flags().StringVar(&reportPath, "report", "", "write a JSON report to this path")
	rootCmd.Flags().
		StringVar(&alertCmd, "alert-cmd", "attention-ask", "command used to alert on unrepairable corruption (empty disables)")
	rootCmd.Flags().BoolVar(&verbose, "verbose", false, "enable debug logging")
	rootCmd.Version = version
	_ = rootCmd.MarkFlagRequired("dir")

	rootCmd.SetArgs(args)
	return rootCmd.ExecuteContext(ctx)
}

// postAlerts posts one attention-board card per unrepairable finding. An
// alert failure is logged and never blocks the report or the exit code.
func postAlerts(ctx context.Context, alertCmd string, findings []scanner.Finding) {
	if alertCmd == "" {
		return
	}
	for _, f := range findings {
		if !f.Unrepairable {
			continue
		}
		if err := postAlert(ctx, alertCmd, f); err != nil {
			slog.Error("alert failed", "topic", f.Topic, "partition", f.Partition,
				"offset", f.BaseOffset, "err", err)
		}
	}
}

// postAlert posts an attention-board card naming the unrepairable batch.
func postAlert(ctx context.Context, alertCmd string, f scanner.Finding) error {
	key := fmt.Sprintf("kafka-log-verify:%s:%s:%d", f.Topic, f.Partition, f.BaseOffset)
	payload := fmt.Sprintf(
		"Kafka log corruption not repairable: topic=%s partition=%s offset=%d file=%s byte_position=%d stored_crc=%08x computed_crc=%08x reason=%s",
		f.Topic,
		f.Partition,
		f.BaseOffset,
		f.File,
		f.BytePosition,
		f.StoredCRC,
		f.ComputedCRC,
		f.Reason,
	)
	cmd := exec.CommandContext(ctx, alertCmd, "post", "--dedup-key", key, "--payload", payload)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return errors.Wrapf(ctx, err, "run %s: %s", alertCmd, strings.TrimSpace(string(out)))
	}
	slog.Info("alert posted", "dedup_key", key, "output", strings.TrimSpace(string(out)))
	return nil
}

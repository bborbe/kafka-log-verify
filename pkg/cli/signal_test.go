// Copyright (c) 2026 Benjamin Borbe All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cli_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	stderrors "errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var (
	signalBuildOnce sync.Once
	signalBinary    string
	errSignalBuild  error
)

func cliBinary() string {
	signalBuildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "kafka-log-verify-signal-bin-*")
		if err != nil {
			errSignalBuild = err
			return
		}
		signalBinary = filepath.Join(dir, "kafka-log-verify")
		cmd := exec.Command("go", "build", "-o", signalBinary, "github.com/bborbe/kafka-log-verify")
		out, err := cmd.CombinedOutput()
		if err != nil {
			errSignalBuild = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	Expect(errSignalBuild).NotTo(HaveOccurred())
	return signalBinary
}

type signalRun struct {
	exitCode int
	elapsed  time.Duration
	stdout   string
	stderr   string
}

// runUntilSignal starts the binary with stdin left open, waits for it to reach
// its blocking state, confirms it is still running, sends sig and waits for
// exit. A process that already exited before the signal is a test failure.
func runUntilSignal(sig syscall.Signal, args ...string) signalRun {
	GinkgoHelper()
	cmd := exec.Command(cliBinary(), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	Expect(err).NotTo(HaveOccurred())
	defer func() { _ = stdin.Close() }()
	Expect(cmd.Start()).To(Succeed())

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	time.Sleep(time.Second)
	select {
	case waitErr := <-done:
		Fail(
			fmt.Sprintf(
				"process exited before signal (%v):\nstdout: %s\nstderr: %s",
				waitErr,
				stdout.String(),
				stderr.String(),
			),
		)
	default:
	}

	Expect(cmd.Process.Signal(sig)).To(Succeed())
	start := time.Now()
	select {
	case waitErr := <-done:
		elapsed := time.Since(start)
		code := 0
		if waitErr != nil {
			var exitErr *exec.ExitError
			if !stderrors.As(waitErr, &exitErr) {
				Fail(fmt.Sprintf("wait: %v", waitErr))
			}
			code = exitErr.ExitCode()
		}
		return signalRun{
			exitCode: code,
			elapsed:  elapsed,
			stdout:   stdout.String(),
			stderr:   stderr.String(),
		}
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		Fail(
			fmt.Sprintf(
				"process still running 5s after %s:\nstdout: %s\nstderr: %s",
				sig,
				stdout.String(),
				stderr.String(),
			),
		)
		return signalRun{}
	}
}

func expectNonZeroWithin(result signalRun, sig syscall.Signal) {
	GinkgoHelper()
	Expect(
		result.exitCode,
	).NotTo(Equal(0), "exit status 0 after %s\nstdout: %s\nstderr: %s", sig, result.stdout, result.stderr)
	Expect(
		result.elapsed,
	).To(BeNumerically("<", time.Second), "exit took %v after %s", result.elapsed, sig)
}

// writeLargeSegment writes a valid .log segment of at least size bytes into
// partDir. When corruptLast is set, the last batch carries a repairable
// single-byte flip in its payload.
func writeLargeSegment(partDir string, size int64, corruptLast bool) string {
	GinkgoHelper()
	Expect(os.MkdirAll(partDir, 0o755)).To(Succeed())
	path := filepath.Join(partDir, "00000000000000000000.log")
	f, err := os.Create(path)
	Expect(err).NotTo(HaveOccurred())
	defer func() { _ = f.Close() }()
	valid := buildBatch(0, []byte("value-0123456789"))
	corrupt := append([]byte{}, valid...)
	corrupt[21+15] ^= 0x04
	w := bufio.NewWriterSize(f, 1024*1024)
	var written int64
	for written < size {
		chunk := valid
		if corruptLast && written+int64(len(valid)) >= size {
			chunk = corrupt
		}
		_, err := w.Write(chunk)
		Expect(err).NotTo(HaveOccurred())
		written += int64(len(chunk))
	}
	Expect(w.Flush()).To(Succeed())
	return path
}

func fileHash(path string) string {
	GinkgoHelper()
	data, err := os.ReadFile(path)
	Expect(err).NotTo(HaveOccurred())
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

var _ = Describe("Signal handling", func() {
	DescribeTable("a long scan ends on signal with a non-zero status within 1s",
		func(sig syscall.Signal) {
			tmpDir, err := os.MkdirTemp("", "kafka-log-verify-signal-scan-*")
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() { _ = os.RemoveAll(tmpDir) })
			writeLargeSegment(filepath.Join(tmpDir, "develop-test-0"), 105*1024*1024, false)

			expectNonZeroWithin(runUntilSignal(sig, "--dir", tmpDir, "--alert-cmd", ""), sig)
		},
		Entry("SIGINT", syscall.SIGINT),
		Entry("SIGTERM", syscall.SIGTERM),
	)

	DescribeTable("a .log named pipe open ends on signal with a non-zero status within 1s",
		func(sig syscall.Signal) {
			tmpDir, err := os.MkdirTemp("", "kafka-log-verify-signal-pipe-*")
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() { _ = os.RemoveAll(tmpDir) })
			partDir := filepath.Join(tmpDir, "develop-test-0")
			Expect(os.MkdirAll(partDir, 0o755)).To(Succeed())
			Expect(
				syscall.Mkfifo(filepath.Join(partDir, "00000000000000000000.log"), 0o600),
			).To(Succeed())

			expectNonZeroWithin(runUntilSignal(sig, "--dir", tmpDir, "--alert-cmd", ""), sig)
		},
		Entry("SIGINT", syscall.SIGINT),
		Entry("SIGTERM", syscall.SIGTERM),
	)

	DescribeTable("a repair interrupted by signal leaves the log unchanged or clean",
		func(sig syscall.Signal) {
			tmpDir, err := os.MkdirTemp("", "kafka-log-verify-signal-repair-*")
			Expect(err).NotTo(HaveOccurred())
			DeferCleanup(func() { _ = os.RemoveAll(tmpDir) })
			path := writeLargeSegment(filepath.Join(tmpDir, "develop-test-0"), 105*1024*1024, true)
			before := fileHash(path)

			expectNonZeroWithin(
				runUntilSignal(sig, "--dir", tmpDir, "--repair", "--alert-cmd", ""),
				sig,
			)

			if fileHash(path) == before {
				return
			}
			reportPath := filepath.Join(tmpDir, "report.json")
			verify := exec.Command(
				cliBinary(),
				"--dir",
				tmpDir,
				"--report",
				reportPath,
				"--alert-cmd",
				"",
			)
			out, err := verify.CombinedOutput()
			Expect(err).NotTo(HaveOccurred(), string(out))
			data, err := os.ReadFile(reportPath)
			Expect(err).NotTo(HaveOccurred())
			Expect(string(data)).To(ContainSubstring(`"corrupt": 0`))
		},
		Entry("SIGINT", syscall.SIGINT),
		Entry("SIGTERM", syscall.SIGTERM),
	)
})

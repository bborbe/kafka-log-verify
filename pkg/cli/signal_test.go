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
	"strings"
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

// runUntilSignal starts the binary with stdin left open, waits for proveBlocked
// to confirm it reached the blocked state (never a bare sleep: a signal sent
// before the handler is installed kills the process by default and reads as a
// false pass), sends sig and waits for exit. A process that already exited
// before the signal is a test failure.
func runUntilSignal(sig syscall.Signal, proveBlocked func(*exec.Cmd), args ...string) signalRun {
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

	proveBlocked(cmd)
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

// runSignalled retries when the process died from the default signal action
// (exit code -1, the handler was not installed yet) so that race can never
// pass and does not flake.
func runSignalled(sig syscall.Signal, proveBlocked func(*exec.Cmd), args ...string) signalRun {
	GinkgoHelper()
	var result signalRun
	for attempt := 0; attempt < 3; attempt++ {
		result = runUntilSignal(sig, proveBlocked, args...)
		if result.exitCode != -1 {
			return result
		}
	}
	return result
}

// waitFileOpen waits until lsof reports the process holds path open, proving
// the scan has begun. Without lsof it falls back to waiting past startup.
func waitFileOpen(path string) func(*exec.Cmd) {
	return func(cmd *exec.Cmd) {
		lsofPath, err := exec.LookPath("lsof")
		if err != nil {
			time.Sleep(2 * time.Second)
			return
		}
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			out, _ := exec.Command(lsofPath, "-p", fmt.Sprint(cmd.Process.Pid), "-Fn").Output()
			if strings.Contains(string(out), path) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		Fail(fmt.Sprintf("scan did not open %s within 15s", path))
	}
}

// waitPastStartup waits a fixed window after the process was started, so the
// process has installed its signal handler before the signal is sent.
func waitPastStartup(_ *exec.Cmd) {
	time.Sleep(2 * time.Second)
}

func expectNonZeroWithin(result signalRun, sig syscall.Signal) {
	GinkgoHelper()
	// Exit code -1 is a signal-killed process, not the fix's non-zero exit.
	Expect(
		result.exitCode,
	).To(BeNumerically(">", 0), "exit status %d after %s\nstdout: %s\nstderr: %s", result.exitCode, sig, result.stdout, result.stderr)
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
			path := writeLargeSegment(filepath.Join(tmpDir, "develop-test-0"), 105*1024*1024, false)

			expectNonZeroWithin(
				runSignalled(sig, waitFileOpen(path), "--dir", tmpDir, "--alert-cmd", ""),
				sig,
			)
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

			expectNonZeroWithin(
				runSignalled(sig, waitPastStartup, "--dir", tmpDir, "--alert-cmd", ""),
				sig,
			)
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
				runSignalled(
					sig,
					waitFileOpen(path),
					"--dir",
					tmpDir,
					"--repair",
					"--alert-cmd",
					"",
				),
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

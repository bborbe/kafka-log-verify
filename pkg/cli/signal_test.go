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
	"testing"
	"time"
)

var (
	buildOnce sync.Once
	builtBin  string
	errBuild  error
)

func cliBinary(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "kafka-log-verify-signal-bin-*")
		if err != nil {
			errBuild = err
			return
		}
		builtBin = filepath.Join(dir, "kafka-log-verify")
		cmd := exec.Command("go", "build", "-o", builtBin, "github.com/bborbe/kafka-log-verify")
		out, err := cmd.CombinedOutput()
		if err != nil {
			errBuild = fmt.Errorf("go build: %v\n%s", err, out)
		}
	})
	if errBuild != nil {
		t.Fatalf("build kafka-log-verify binary: %v", errBuild)
	}
	return builtBin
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
func runUntilSignal(t *testing.T, sig syscall.Signal, args ...string) signalRun {
	t.Helper()
	cmd := exec.Command(cliBinary(t), args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	defer func() { _ = stdin.Close() }()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	time.Sleep(time.Second)
	select {
	case err := <-done:
		t.Fatalf(
			"process exited before signal (%v):\nstdout: %s\nstderr: %s",
			err,
			stdout.String(),
			stderr.String(),
		)
	default:
	}

	if err := cmd.Process.Signal(sig); err != nil {
		t.Fatalf("send %s: %v", sig, err)
	}
	start := time.Now()
	select {
	case err := <-done:
		elapsed := time.Since(start)
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if !stderrors.As(err, &exitErr) {
				t.Fatalf("wait: %v", err)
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
		t.Fatalf(
			"process still running 5s after %s:\nstdout: %s\nstderr: %s",
			sig,
			stdout.String(),
			stderr.String(),
		)
		return signalRun{}
	}
}

func requireNonZeroWithin(t *testing.T, result signalRun, sig syscall.Signal) {
	t.Helper()
	if result.exitCode == 0 {
		t.Errorf(
			"exit status = 0 after %s, want non-zero\nstdout: %s\nstderr: %s",
			sig,
			result.stdout,
			result.stderr,
		)
	}
	if result.elapsed >= time.Second {
		t.Errorf("exit took %v after %s, want under 1s", result.elapsed, sig)
	}
}

// writeLargeSegment writes a valid .log segment of at least size bytes into
// partDir. When corruptLast is set, the last batch carries a repairable
// single-byte flip in its payload.
func writeLargeSegment(t *testing.T, partDir string, size int64, corruptLast bool) string {
	t.Helper()
	if err := os.MkdirAll(partDir, 0o755); err != nil {
		t.Fatalf("create partition dir: %v", err)
	}
	path := filepath.Join(partDir, "00000000000000000000.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create segment: %v", err)
	}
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
		if _, err := w.Write(chunk); err != nil {
			t.Fatalf("write segment: %v", err)
		}
		written += int64(len(chunk))
	}
	if err := w.Flush(); err != nil {
		t.Fatalf("flush segment: %v", err)
	}
	return path
}

func fileHash(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestScanStopsOnSignalDuringLongScan(t *testing.T) {
	tmpDir := t.TempDir()
	partDir := filepath.Join(tmpDir, "develop-test-0")
	writeLargeSegment(t, partDir, 105*1024*1024, false)

	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			result := runUntilSignal(t, sig, "--dir", tmpDir, "--alert-cmd", "")
			requireNonZeroWithin(t, result, sig)
		})
	}
}

func TestScanStopsOnSignalOpeningNamedPipe(t *testing.T) {
	tmpDir := t.TempDir()
	partDir := filepath.Join(tmpDir, "develop-test-0")
	if err := os.MkdirAll(partDir, 0o755); err != nil {
		t.Fatalf("create partition dir: %v", err)
	}
	pipePath := filepath.Join(partDir, "00000000000000000000.log")
	if err := syscall.Mkfifo(pipePath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			result := runUntilSignal(t, sig, "--dir", tmpDir, "--alert-cmd", "")
			requireNonZeroWithin(t, result, sig)
		})
	}
}

func TestRepairLeavesLogUnchangedOrCleanOnSignal(t *testing.T) {
	tmpDir := t.TempDir()
	partDir := filepath.Join(tmpDir, "develop-test-0")
	path := writeLargeSegment(t, partDir, 105*1024*1024, true)

	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
		t.Run(sig.String(), func(t *testing.T) {
			before := fileHash(t, path)
			result := runUntilSignal(t, sig, "--dir", tmpDir, "--repair", "--alert-cmd", "")
			requireNonZeroWithin(t, result, sig)
			if after := fileHash(t, path); after == before {
				return
			}
			reportPath := filepath.Join(t.TempDir(), "report.json")
			verify := exec.Command(
				cliBinary(t),
				"--dir",
				tmpDir,
				"--report",
				reportPath,
				"--alert-cmd",
				"",
			)
			out, err := verify.CombinedOutput()
			if err != nil {
				t.Fatalf("re-run verify: %v\n%s", err, out)
			}
			data, err := os.ReadFile(reportPath)
			if err != nil {
				t.Fatalf("read report: %v", err)
			}
			if !strings.Contains(string(data), `"corrupt": 0`) {
				t.Errorf("file changed and re-run is not clean: %s", string(data))
			}
		})
	}
}

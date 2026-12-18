// Copyright (c) 2026 Benjamin Borbe All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package cli_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/bborbe/kafka-log-verify/pkg/cli"
	"github.com/bborbe/kafka-log-verify/pkg/scanner"
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

func encodeVarint(v int64) []byte {
	u := uint64(v<<1) ^ uint64(v>>63)
	var out []byte
	for u >= 0x80 {
		out = append(out, byte(u)|0x80)
		u >>= 7
	}
	return append(out, byte(u))
}

func buildBatch(baseOffset int64, value []byte) []byte {
	body := make([]byte, 1, 64)
	body = append(body, encodeVarint(0)...)
	body = append(body, encodeVarint(0)...)
	body = append(body, encodeVarint(3)...)
	body = append(body, []byte("key")...)
	body = append(body, encodeVarint(int64(len(value)))...)
	body = append(body, value...)
	body = append(body, encodeVarint(0)...)
	record := append(encodeVarint(int64(len(body))), body...)

	payload := make([]byte, 40, 64)
	binary.BigEndian.PutUint64(payload[6:14], 1000)
	binary.BigEndian.PutUint64(payload[14:22], 1000)
	binary.BigEndian.PutUint64(payload[22:30], ^uint64(0))
	binary.BigEndian.PutUint16(payload[30:32], 0xffff)
	binary.BigEndian.PutUint32(payload[32:36], 0xffffffff)
	binary.BigEndian.PutUint32(payload[36:40], 1)
	payload = append(payload, record...)

	batch := make([]byte, 0, 21+len(payload))
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint64(hdr[0:8], uint64(baseOffset))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(4+1+4+len(payload)))
	batch = append(batch, hdr...)
	batch = append(batch, make([]byte, 4)...)
	batch = append(batch, 2)
	crc := make([]byte, 4)
	binary.BigEndian.PutUint32(crc, crc32.Checksum(payload, castagnoli))
	batch = append(batch, crc...)
	return append(batch, payload...)
}

var _ = Describe("CLI", func() {
	var (
		ctx     context.Context
		tmpDir  string
		partDir string
	)

	BeforeEach(func() {
		ctx = context.Background()
		var err error
		tmpDir, err = os.MkdirTemp("", "kafka-log-verify-cli-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpDir) })
		partDir = filepath.Join(tmpDir, "develop-test-0")
		Expect(os.MkdirAll(partDir, 0o755)).To(Succeed())
	})

	It("repairs a single-byte flip and writes the JSON report", func() {
		original := buildBatch(0, []byte("the original value"))
		corrupt := append([]byte{}, original...)
		corrupt[21+15] ^= 0x04
		segment := filepath.Join(partDir, "00000000000000000000.log")
		Expect(os.WriteFile(segment, corrupt, 0o600)).To(Succeed())
		reportPath := filepath.Join(tmpDir, "report.json")

		err := cli.Run(ctx, []string{
			"--dir", tmpDir, "--repair", "--report", reportPath, "--alert-cmd", "",
		})
		Expect(err).NotTo(HaveOccurred())

		data, err := os.ReadFile(reportPath)
		Expect(err).NotTo(HaveOccurred())
		var report scanner.Report
		Expect(json.Unmarshal(data, &report)).To(Succeed())
		Expect(report.Files).To(Equal(1))
		Expect(report.Batches).To(Equal(1))
		Expect(report.Corrupt).To(Equal(1))
		Expect(report.Repaired).To(Equal(1))
		Expect(report.Unrepairable).To(Equal(0))
		Expect(report.Findings).To(HaveLen(1))
		Expect(report.Findings[0].Topic).To(Equal("develop-test"))
		Expect(report.Findings[0].Partition).To(Equal("0"))

		repaired, err := os.ReadFile(segment)
		Expect(err).NotTo(HaveOccurred())
		Expect(repaired).To(Equal(original))
	})

	It("returns an error and posts an alert for an unrepairable batch without writing", func() {
		original := buildBatch(0, []byte("the original value"))
		corrupt := append([]byte{}, original...)
		corrupt[21+10] ^= 0x01
		corrupt[21+25] ^= 0x02
		segment := filepath.Join(partDir, "00000000000000000000.log")
		Expect(os.WriteFile(segment, corrupt, 0o600)).To(Succeed())

		argsPath := filepath.Join(tmpDir, "alert-args.txt")
		alertScript := filepath.Join(tmpDir, "fake-attention-ask")
		script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsPath + "\n"
		Expect(os.WriteFile(alertScript, []byte(script), 0o755)).To(Succeed())

		err := cli.Run(ctx, []string{
			"--dir", tmpDir, "--repair", "--alert-cmd", alertScript,
		})
		Expect(err).To(HaveOccurred())
		Expect(err.Error()).To(ContainSubstring("unrepairable"))

		args, err := os.ReadFile(argsPath)
		Expect(err).NotTo(HaveOccurred())
		Expect(string(args)).To(ContainSubstring("post"))
		Expect(string(args)).To(ContainSubstring("--dedup-key"))
		Expect(string(args)).To(ContainSubstring("kafka-log-verify:develop-test:0:0"))
		Expect(string(args)).To(ContainSubstring("--payload"))

		after, err := os.ReadFile(segment)
		Expect(err).NotTo(HaveOccurred())
		Expect(after).To(Equal(corrupt))
	})
})

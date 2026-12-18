// Copyright (c) 2026 Benjamin Borbe All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package scanner_test

import (
	"context"
	"encoding/binary"
	"hash/crc32"
	"os"
	"path/filepath"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/bborbe/kafka-log-verify/pkg/scanner"
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// encodeVarint encodes a signed int64 as a zigzag varint.
func encodeVarint(v int64) []byte {
	u := uint64(v<<1) ^ uint64(v>>63)
	var out []byte
	for u >= 0x80 {
		out = append(out, byte(u)|0x80)
		u >>= 7
	}
	return append(out, byte(u))
}

// encodeRecord builds one magic-2 record body prefixed by its length.
func encodeRecord(offsetDelta int64, value []byte) []byte {
	body := make([]byte, 1, 64) // attributes
	body = append(body, encodeVarint(0)...)
	body = append(body, encodeVarint(offsetDelta)...)
	body = append(body, encodeVarint(3)...) // key length
	body = append(body, []byte("key")...)
	body = append(body, encodeVarint(int64(len(value)))...)
	body = append(body, value...)
	body = append(body, encodeVarint(0)...) // header count
	out := encodeVarint(int64(len(body)))
	return append(out, body...)
}

// buildBatch builds a valid magic-2 batch with one record per value.
func buildBatch(baseOffset int64, values ...[]byte) []byte {
	payload := make([]byte, 40, 64)
	binary.BigEndian.PutUint32(payload[2:6], uint32(len(values)-1)) // lastOffsetDelta
	binary.BigEndian.PutUint64(payload[6:14], 1000)                 // baseTimestamp
	binary.BigEndian.PutUint64(payload[14:22], 1000)                // maxTimestamp
	binary.BigEndian.PutUint64(payload[22:30], ^uint64(0))          // producerId
	binary.BigEndian.PutUint16(payload[30:32], 0xffff)              // producerEpoch
	binary.BigEndian.PutUint32(payload[32:36], 0xffffffff)          // baseSequence
	binary.BigEndian.PutUint32(payload[36:40], uint32(len(values))) // recordsCount
	for i, v := range values {
		payload = append(payload, encodeRecord(int64(i), v)...)
	}
	batch := make([]byte, 0, 21+len(payload))
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint64(hdr[0:8], uint64(baseOffset))
	binary.BigEndian.PutUint32(hdr[8:12], uint32(4+1+4+len(payload))) // batchLength
	batch = append(batch, hdr...)
	batch = append(batch, make([]byte, 4)...) // partitionLeaderEpoch
	batch = append(batch, 2)                  // magic
	crc := make([]byte, 4)
	binary.BigEndian.PutUint32(crc, crc32.Checksum(payload, castagnoli))
	batch = append(batch, crc...)
	return append(batch, payload...)
}

func writeSegment(dir, name string, batches ...[]byte) string {
	GinkgoHelper()
	Expect(os.MkdirAll(dir, 0o755)).To(Succeed())
	path := filepath.Join(dir, name)
	data := []byte{}
	for _, b := range batches {
		data = append(data, b...)
	}
	Expect(os.WriteFile(path, data, 0o600)).To(Succeed())
	return path
}

var _ = Describe("Scan", func() {
	var (
		ctx     context.Context
		tmpDir  string
		partDir string
	)

	BeforeEach(func() {
		ctx = context.Background()
		var err error
		tmpDir, err = os.MkdirTemp("", "kafka-log-verify-*")
		Expect(err).NotTo(HaveOccurred())
		DeferCleanup(func() { _ = os.RemoveAll(tmpDir) })
		partDir = filepath.Join(tmpDir, "develop-core-candle-v1-event-0")
	})

	It("reports a clean segment with zero corrupt batches", func() {
		writeSegment(partDir, "00000000000000000000.log",
			buildBatch(0, []byte("first-value")),
			buildBatch(1, []byte("second-value")),
		)
		report, err := scanner.Scan(ctx, scanner.Options{Dir: tmpDir})
		Expect(err).NotTo(HaveOccurred())
		Expect(report.Files).To(Equal(1))
		Expect(report.Batches).To(Equal(2))
		Expect(report.Corrupt).To(Equal(0))
		Expect(report.Unrepairable).To(Equal(0))
	})

	It(
		"reports the corrupt batch with topic, partition, offset and byte position (positive control)",
		func() {
			first := buildBatch(0, []byte("first-value"))
			second := buildBatch(1, []byte("second-value"))
			secondCopy := append([]byte{}, second...)
			secondCopy[21+20] ^= 0x01 // flip one payload byte in the second batch
			writeSegment(partDir, "00000000000000000000.log", first, secondCopy)

			report, err := scanner.Scan(ctx, scanner.Options{Dir: tmpDir})
			Expect(err).NotTo(HaveOccurred())
			Expect(report.Batches).To(Equal(2))
			Expect(report.Corrupt).To(Equal(1))
			Expect(report.Findings).To(HaveLen(1))
			f := report.Findings[0]
			Expect(f.Topic).To(Equal("develop-core-candle-v1-event"))
			Expect(f.Partition).To(Equal("0"))
			Expect(f.BaseOffset).To(Equal(int64(1)))
			Expect(f.BytePosition).To(Equal(int64(len(first))))
			Expect(f.CandidateCount).To(Equal(1))
			Expect(f.PayloadOffset).To(Equal(20))
			Expect(f.Repaired).To(BeFalse())
			Expect(f.Unrepairable).To(BeFalse())
		},
	)

	It("repairs a unique single-byte flip in place and leaves the stored CRC matching", func() {
		original := buildBatch(0, []byte("the original value"))
		corrupt := append([]byte{}, original...)
		corrupt[21+15] ^= 0x04
		path := writeSegment(partDir, "00000000000000000000.log", corrupt)

		report, err := scanner.Scan(ctx, scanner.Options{Dir: tmpDir, Repair: true})
		Expect(err).NotTo(HaveOccurred())
		Expect(report.Corrupt).To(Equal(1))
		Expect(report.Repaired).To(Equal(1))
		Expect(report.Unrepairable).To(Equal(0))
		Expect(report.Findings[0].Repaired).To(BeTrue())

		repaired, err := os.ReadFile(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(repaired).To(Equal(original))

		again, err := scanner.Scan(ctx, scanner.Options{Dir: tmpDir})
		Expect(err).NotTo(HaveOccurred())
		Expect(again.Corrupt).To(Equal(0))
	})

	It("reports a two-byte flip as unrepairable and does not write", func() {
		original := buildBatch(0, []byte("the original value"))
		corrupt := append([]byte{}, original...)
		corrupt[21+10] ^= 0x01
		corrupt[21+25] ^= 0x02
		path := writeSegment(partDir, "00000000000000000000.log", corrupt)

		report, err := scanner.Scan(ctx, scanner.Options{Dir: tmpDir, Repair: true})
		Expect(err).NotTo(HaveOccurred())
		Expect(report.Corrupt).To(Equal(1))
		Expect(report.Repaired).To(Equal(0))
		Expect(report.Unrepairable).To(Equal(1))
		f := report.Findings[0]
		Expect(f.Reason).NotTo(BeEmpty())
		Expect(f.CandidateCount).NotTo(Equal(1))

		after, err := os.ReadFile(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(after).To(Equal(corrupt))
	})

	It("refuses a unique candidate whose restored payload does not parse", func() {
		// Build a CRC-valid batch whose records are malformed, then flip one
		// byte: the single-byte candidate restores the CRC but the record
		// parse still fails, so the batch must be reported, not written.
		bad := buildBatch(0, []byte("the original value"))
		bad[21+40] ^= 0x02 // break the record-length varint
		binary.BigEndian.PutUint32(bad[17:21], crc32.Checksum(bad[21:], castagnoli))
		corrupt := append([]byte{}, bad...)
		corrupt[21+15] ^= 0x04
		path := writeSegment(partDir, "00000000000000000000.log", corrupt)

		report, err := scanner.Scan(ctx, scanner.Options{Dir: tmpDir, Repair: true})
		Expect(err).NotTo(HaveOccurred())
		Expect(report.Corrupt).To(Equal(1))
		Expect(report.Repaired).To(Equal(0))
		Expect(report.Unrepairable).To(Equal(1))
		Expect(report.Findings[0].CandidateCount).To(Equal(1))
		Expect(report.Findings[0].Reason).To(ContainSubstring("record parse"))

		after, err := os.ReadFile(path)
		Expect(err).NotTo(HaveOccurred())
		Expect(after).To(Equal(corrupt))
	})

	It("reports a batch shorter than the batch header as unrepairable without panicking", func() {
		short := make([]byte, 16)
		binary.BigEndian.PutUint64(short[0:8], 0)
		binary.BigEndian.PutUint32(
			short[8:12],
			4,
		) // batchLength 4 → shorter than the 21-byte header
		writeSegment(partDir, "00000000000000000000.log", short)

		report, err := scanner.Scan(ctx, scanner.Options{Dir: tmpDir, Repair: true})
		Expect(err).NotTo(HaveOccurred())
		Expect(report.Corrupt).To(Equal(1))
		Expect(report.Repaired).To(Equal(0))
		Expect(report.Unrepairable).To(Equal(1))
		Expect(report.Findings).To(HaveLen(1))
		Expect(report.Findings[0].Reason).To(Equal("batch shorter than header"))
	})

	It("reports a base offset above MaxInt64 as unrepairable instead of failing", func() {
		batch := buildBatch(0, []byte("the original value"))
		binary.BigEndian.PutUint64(batch[0:8], ^uint64(0)) // base offset > math.MaxInt64
		writeSegment(partDir, "00000000000000000000.log", batch)

		report, err := scanner.Scan(ctx, scanner.Options{Dir: tmpDir, Repair: true})
		Expect(err).NotTo(HaveOccurred())
		Expect(report.Corrupt).To(Equal(1))
		Expect(report.Repaired).To(Equal(0))
		Expect(report.Unrepairable).To(Equal(1))
		Expect(report.Findings).To(HaveLen(1))
		Expect(report.Findings[0].Reason).To(Equal("base offset out of range"))
	})

	It("parses a partition directory name into topic and partition", func() {
		topic, partition := scanner.ParsePartitionDir(
			"develop-core-candle-v1-event-capitalcom-eurnzd-0",
		)
		Expect(topic).To(Equal("develop-core-candle-v1-event-capitalcom-eurnzd"))
		Expect(partition).To(Equal("0"))
		topic, partition = scanner.ParsePartitionDir("plain")
		Expect(topic).To(Equal("plain"))
		Expect(partition).To(Equal(""))
	})
})

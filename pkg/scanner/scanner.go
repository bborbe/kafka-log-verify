// Copyright (c) 2026 Benjamin Borbe All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package scanner verifies the CRC32C of every record batch in Kafka .log
// segment files and repairs single-byte corruption in place.
package scanner

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/bborbe/errors"
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// Finding describes one corrupt batch found in a .log segment.
type Finding struct {
	Topic          string `json:"topic"`
	Partition      string `json:"partition"`
	File           string `json:"file"`
	BytePosition   int64  `json:"byte_position"`
	BaseOffset     int64  `json:"base_offset"`
	BatchLength    int64  `json:"batch_length"`
	StoredCRC      uint32 `json:"stored_crc"`
	ComputedCRC    uint32 `json:"computed_crc"`
	CandidateCount int    `json:"candidate_count"`
	PayloadOffset  int    `json:"payload_offset"`
	OldByte        byte   `json:"old_byte"`
	NewByte        byte   `json:"new_byte"`
	Repaired       bool   `json:"repaired"`
	Unrepairable   bool   `json:"unrepairable"`
	Reason         string `json:"reason,omitempty"`
}

// Report is the result of scanning a Kafka data directory.
type Report struct {
	Dir          string    `json:"dir"`
	Files        int       `json:"files"`
	Batches      int       `json:"batches"`
	Corrupt      int       `json:"corrupt"`
	Repaired     int       `json:"repaired"`
	Unrepairable int       `json:"unrepairable"`
	Findings     []Finding `json:"findings"`
}

// Options configures a scan.
type Options struct {
	Dir    string
	Repair bool
}

// Scan walks every partition directory under opts.Dir, verifies each batch's
// CRC32C and, when opts.Repair is set, repairs uniquely repairable single-byte
// corruption in place. Unrepairable findings are reported, never written.
func Scan(ctx context.Context, opts Options) (*Report, error) {
	if opts.Dir == "" {
		return nil, errors.New(ctx, "dir must not be empty")
	}
	dirs, err := partitionDirs(ctx, opts.Dir)
	if err != nil {
		return nil, errors.Wrapf(ctx, err, "collect partition dirs in %s", opts.Dir)
	}
	report := &Report{Dir: opts.Dir, Findings: []Finding{}}
	for _, dir := range dirs {
		if err := scanPartitionDir(ctx, dir, opts.Repair, report); err != nil {
			return nil, err
		}
	}
	return report, nil
}

// scanPartitionDir scans every .log segment in one partition directory and
// adds the results to report.
func scanPartitionDir(ctx context.Context, dir string, repair bool, report *Report) error {
	topic, partition := ParsePartitionDir(filepath.Base(dir))
	files, err := filepath.Glob(filepath.Join(dir, "*.log"))
	if err != nil {
		return errors.Wrapf(ctx, err, "glob log files in %s", dir)
	}
	sort.Strings(files)
	for _, file := range files {
		report.Files++
		batches, findings, err := scanFile(ctx, file, topic, partition, repair)
		if err != nil {
			return errors.Wrapf(ctx, err, "scan %s", file)
		}
		report.Batches += batches
		report.addFindings(findings)
	}
	return nil
}

func (r *Report) addFindings(findings []Finding) {
	for _, f := range findings {
		r.Corrupt++
		if f.Repaired {
			r.Repaired++
		}
		if f.Unrepairable {
			r.Unrepairable++
		}
		r.Findings = append(r.Findings, f)
	}
}

// partitionDirs returns every directory under root that directly contains a
// .log file. root itself is included when it holds .log files.
func partitionDirs(ctx context.Context, root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, errors.Wrapf(ctx, err, "stat %s", root)
	}
	if !info.IsDir() {
		return nil, errors.Errorf(ctx, "%s is not a directory", root)
	}
	var dirs []string
	err = filepath.Walk(root, func(path string, fi os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if fi.IsDir() {
			return nil
		}
		if strings.HasSuffix(fi.Name(), ".log") {
			dir := filepath.Dir(path)
			if len(dirs) == 0 || dirs[len(dirs)-1] != dir {
				dirs = append(dirs, dir)
			}
		}
		return nil
	})
	if err != nil {
		return nil, errors.Wrapf(ctx, err, "walk %s", root)
	}
	return dirs, nil
}

// ParsePartitionDir splits a Kafka partition directory name
// ("<topic>-<partition>") into topic and partition. A name without a numeric
// suffix is returned whole as the topic with an empty partition.
func ParsePartitionDir(name string) (string, string) {
	i := strings.LastIndex(name, "-")
	if i <= 0 || i == len(name)-1 {
		return name, ""
	}
	if _, err := strconv.Atoi(name[i+1:]); err != nil {
		return name, ""
	}
	return name[:i], name[i+1:]
}

// openLogFile opens path for scanning. A named pipe would block open(2) until
// a writer connects, and a pipe has no size to scan, so instead of opening it
// wait for cancellation: the caller returns promptly on SIGINT/SIGTERM with no
// goroutine or file descriptor left behind.
func openLogFile(ctx context.Context, path string, repair bool) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeNamedPipe != 0 {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	flag := os.O_RDONLY
	if repair {
		flag = os.O_RDWR
	}
	return os.OpenFile(path, flag, 0)
}

// readBatch reads the batch at pos. A nil buf means the batch header is invalid
// or the batch is truncated, and bad carries the position and length read.
func readBatch(
	ctx context.Context, f *os.File, path string, pos, size int64,
) (buf []byte, bad Finding, err error) {
	hdr := make([]byte, 12)
	if _, err := f.ReadAt(hdr, pos); err != nil {
		return nil, Finding{}, errors.Wrapf(ctx, err, "read batch header at %d in %s", pos, path)
	}
	baseU := binary.BigEndian.Uint64(hdr[0:8])
	if baseU > math.MaxInt64 {
		return nil, Finding{
			BytePosition: pos,
			Reason:       "base offset out of range",
		}, nil
	}
	base := int64(baseU)
	blen := int64(binary.BigEndian.Uint32(hdr[8:12]))
	if blen <= 0 || pos+12+blen > size {
		return nil, Finding{BytePosition: pos, BaseOffset: base, BatchLength: blen}, nil
	}
	if blen < 9 {
		return nil, Finding{
			BytePosition: pos, BaseOffset: base, BatchLength: blen,
			Reason: "batch shorter than header",
		}, nil
	}
	buf = make([]byte, 12+blen)
	if _, err := f.ReadAt(buf, pos); err != nil {
		return nil, Finding{}, errors.Wrapf(ctx, err, "read batch at %d in %s", pos, path)
	}
	return buf, Finding{BytePosition: pos, BaseOffset: base, BatchLength: blen}, nil
}

func scanFile(
	ctx context.Context,
	path string,
	topic, partition string,
	repair bool,
) (int, []Finding, error) {
	f, err := openLogFile(ctx, path, repair)
	if err != nil {
		return 0, nil, errors.Wrapf(ctx, err, "open %s", path)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, nil, errors.Wrapf(ctx, err, "stat %s", path)
	}
	size := info.Size()
	var findings []Finding
	var pending []pendingWrite
	batches := 0
	var pos int64
	for pos+12 <= size {
		select {
		case <-ctx.Done():
			return 0, nil, ctx.Err()
		default:
		}
		buf, meta, err := readBatch(ctx, f, path, pos, size)
		if err != nil {
			return 0, nil, err
		}
		if buf == nil {
			meta.Topic, meta.Partition, meta.File = topic, partition, path
			meta.Unrepairable = true
			if meta.Reason == "" {
				meta.Reason = "bad batchLength or truncated batch"
			}
			findings = append(findings, meta)
			break
		}
		batches++
		finding, corrupt := checkBatch(
			path, topic, partition, pos, buf, meta.BaseOffset, meta.BatchLength, repair, &pending,
		)
		if corrupt {
			findings = append(findings, finding)
		}
		pos += int64(len(buf))
	}
	// Apply repairs only after the whole file is scanned: a signal during the
	// scan leaves the file byte-identical instead of partially repaired. Once
	// writing starts it runs to completion so a signal mid-write cannot leave
	// some batches repaired and others not.
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	for _, w := range pending {
		if err := writeBatch(ctx, f, path, w.pos, w.buf); err != nil {
			return 0, nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	return batches, findings, nil
}

// pendingWrite is one repaired batch buffered until the scan of its file
// completes.
type pendingWrite struct {
	pos int64
	buf []byte
}

// checkBatch verifies one batch's CRC32C and, when repair is set, queues a
// uniquely repairable single-byte corruption for writing after the scan
// completes. corrupt is false for a valid batch.
func checkBatch(
	path, topic, partition string,
	pos int64,
	buf []byte,
	base, blen int64,
	repair bool,
	pending *[]pendingWrite,
) (Finding, bool) {
	if buf[16] != 2 {
		return Finding{
			Topic: topic, Partition: partition, File: path, BytePosition: pos,
			BaseOffset: base, BatchLength: blen, Unrepairable: true,
			Reason: "unsupported magic " + strconv.Itoa(int(buf[16])),
		}, true
	}
	stored := binary.BigEndian.Uint32(buf[17:21])
	payload := buf[21:]
	calc := crc32.Checksum(payload, castagnoli)
	if stored == calc {
		return Finding{}, false
	}
	finding, repairedBuf := examineCorrupt(
		topic,
		partition,
		path,
		pos,
		base,
		blen,
		stored,
		calc,
		payload,
	)
	repairable := finding.Reason == "" && finding.CandidateCount == 1
	switch {
	case repair && repairable:
		repaired := make([]byte, len(buf))
		copy(repaired, buf)
		binary.BigEndian.PutUint32(repaired[17:21], crc32.Checksum(repairedBuf, castagnoli))
		copy(repaired[21:], repairedBuf)
		*pending = append(*pending, pendingWrite{pos: pos, buf: repaired})
		finding.Repaired = true
	case !repairable:
		finding.Unrepairable = true
		if finding.Reason == "" {
			if finding.CandidateCount == 0 {
				finding.Reason = "no single-byte candidate"
			} else {
				finding.Reason = "ambiguous: multiple single-byte candidates"
			}
		}
	}
	return finding, true
}

// examineCorrupt looks for single-byte repair candidates in a corrupt batch.
// It returns the finding and, when a unique candidate exists and the batch
// still parses with it applied, the repaired payload. A non-empty
// finding.Reason means the batch is unrepairable; the payload is never written.
func examineCorrupt(
	topic, partition, path string,
	pos int64,
	base int64,
	blen int64,
	stored, calc uint32,
	payload []byte,
) (Finding, []byte) {
	finding := Finding{
		Topic: topic, Partition: partition, File: path, BytePosition: pos,
		BaseOffset: base, BatchLength: blen, StoredCRC: stored, ComputedCRC: calc,
	}
	cands := singleByteCandidates(payload, stored^calc)
	finding.CandidateCount = len(cands)
	if len(cands) != 1 {
		return finding, nil
	}
	c := cands[0]
	finding.PayloadOffset = c.offset
	finding.OldByte = payload[c.offset]
	finding.NewByte = payload[c.offset] ^ c.delta
	fixed := make([]byte, len(payload))
	copy(fixed, payload)
	fixed[c.offset] ^= c.delta
	if err := recordsParse(fixed); err != nil {
		finding.Reason = "candidate fails record parse: " + err.Error()
		return finding, nil
	}
	if crc32.Checksum(fixed, castagnoli) != stored {
		finding.Reason = "candidate does not restore the stored CRC"
		return finding, nil
	}
	return finding, fixed
}

func writeBatch(ctx context.Context, f *os.File, path string, pos int64, buf []byte) error {
	if _, err := f.WriteAt(buf, pos); err != nil {
		return errors.Wrapf(ctx, err, "write repaired batch at %d in %s", pos, path)
	}
	if err := f.Sync(); err != nil {
		return errors.Wrapf(ctx, err, "sync %s", path)
	}
	return nil
}

type candidate struct {
	offset int
	delta  byte
}

// singleByteCandidates returns every (offset, xor-delta) pair in payload whose
// application would change the batch CRC32C by syndrome. CRC32C is linear, so
// the effect of flipping one byte depends only on the XOR delta and the byte's
// distance from the end of the payload.
func singleByteCandidates(payload []byte, syndrome uint32) []candidate {
	var out []candidate
	effect := make([]uint32, 256)
	for v := 0; v < 256; v++ {
		effect[v] = castagnoli[v]
	}
	next := make([]uint32, 256)
	for d := 0; d < len(payload); d++ {
		for v := 0; v < 256; v++ {
			if effect[v] == syndrome {
				out = append(out, candidate{offset: len(payload) - 1 - d, delta: byte(v)})
			}
		}
		for v := 0; v < 256; v++ {
			e := effect[v]
			next[v] = castagnoli[e&0xff] ^ (e >> 8)
		}
		effect, next = next, effect
	}
	return out
}

// recordsParse validates that the batch payload is a well-formed magic-2
// record set: the record count matches and every record's length-prefixed
// fields consume exactly the payload.
func recordsParse(payload []byte) error {
	if len(payload) < 40 {
		return errors.Errorf(
			context.Background(),
			"payload shorter than batch header: %d",
			len(payload),
		)
	}
	recordCountU := binary.BigEndian.Uint32(payload[36:40])
	if recordCountU > math.MaxInt32 {
		return errors.Errorf(context.Background(), "record count too large %d", recordCountU)
	}
	recordCount := int(recordCountU)
	pos := 40
	for i := 0; i < recordCount; i++ {
		rlen, n, err := readVarint(payload, pos)
		if err != nil {
			return errors.Wrapf(context.Background(), err, "record %d length", i)
		}
		if rlen < 0 {
			return errors.Errorf(context.Background(), "record %d negative length %d", i, rlen)
		}
		pos += n
		end := pos + int(rlen)
		if end > len(payload) {
			return errors.Errorf(context.Background(), "record %d overruns payload", i)
		}
		if err := recordParse(payload[pos:end]); err != nil {
			return errors.Wrapf(context.Background(), err, "record %d", i)
		}
		pos = end
	}
	if pos != len(payload) {
		return errors.Errorf(
			context.Background(),
			"batch has %d trailing bytes after %d records",
			len(payload)-pos,
			recordCount,
		)
	}
	return nil
}

func recordParse(rec []byte) error {
	ctx := context.Background()
	if len(rec) < 1 {
		return errors.New(ctx, "empty record")
	}
	p := 1 // attributes
	for _, name := range []string{"timestampDelta", "offsetDelta"} {
		_, n, err := readVarint(rec, p)
		if err != nil {
			return errors.Wrapf(ctx, err, "%s", name)
		}
		p += n
	}
	var err error
	if p, err = skipBytesField(rec, p, "key"); err != nil {
		return err
	}
	if p, err = skipBytesField(rec, p, "value"); err != nil {
		return err
	}
	headerCount, n, err := readVarint(rec, p)
	if err != nil {
		return errors.Wrap(ctx, err, "headerCount")
	}
	if headerCount < 0 {
		return errors.New(ctx, "negative header count")
	}
	p += n
	for h := 0; h < int(headerCount); h++ {
		if p, err = skipBytesField(rec, p, "header key"); err != nil {
			return err
		}
		if p, err = skipBytesField(rec, p, "header value"); err != nil {
			return err
		}
	}
	if p != len(rec) {
		return errors.Errorf(ctx, "parsed %d of %d bytes", p, len(rec))
	}
	return nil
}

// skipBytesField skips a length-prefixed byte field (key, value, header) whose
// length is a zigzag varint; a length of -1 means null and consumes no bytes.
func skipBytesField(rec []byte, p int, name string) (int, error) {
	ctx := context.Background()
	length, n, err := readVarint(rec, p)
	if err != nil {
		return 0, errors.Wrapf(ctx, err, "%s length", name)
	}
	if length < -1 {
		return 0, errors.Errorf(ctx, "%s invalid length %d", name, length)
	}
	p += n
	if length >= 0 {
		if p+int(length) > len(rec) {
			return 0, errors.Errorf(ctx, "%s overruns record", name)
		}
		p += int(length)
	}
	return p, nil
}

func readVarint(b []byte, pos int) (int64, int, error) {
	var x uint64
	var s uint
	for i := 0; i < 10; i++ {
		if pos+i >= len(b) {
			return 0, 0, errors.New(context.Background(), "varint truncated")
		}
		c := b[pos+i]
		if c < 0x80 {
			x |= uint64(c) << s
			return int64(x>>1) ^ -int64(x&1), i + 1, nil
		}
		x |= uint64(c&0x7f) << s
		s += 7
	}
	return 0, 0, errors.New(context.Background(), "varint too long")
}

// WriteReport writes the report as indented JSON to path.
func WriteReport(ctx context.Context, path string, report *Report) error {
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return errors.Wrapf(ctx, err, "marshal report")
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return errors.Wrapf(ctx, err, "write report %s", path)
	}
	return nil
}

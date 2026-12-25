package file

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"tun/internal/wire"
)

// idxHeaderLen is transfer_key(32) + size(8) + mtime_ns(8) + chunk_size(4).
const idxHeaderLen = 52

// SendOptions tunes the source side of a transfer.
type SendOptions struct {
	RateLimit uint64
	Timeout   time.Duration
	Progress  func(done uint64)
}

// limiter is a token bucket that only charges payload bytes.
type limiter struct {
	rate   uint64
	burst  float64
	tokens float64
	last   time.Time
}

func newLimiter(rate uint64) *limiter {
	if rate == 0 {
		return nil
	}
	burst := float64(rate) / 10
	if burst < float64(wire.FileChunkSize) {
		burst = float64(wire.FileChunkSize)
	}
	return &limiter{rate: rate, burst: burst, tokens: burst, last: time.Now()}
}

// wait charges n payload bytes and blocks until the bucket allows them. It
// returns as soon as the context is cancelled, so a paused or cancelled
// transfer never has to sit out a rate limit that would take hours.
func (l *limiter) wait(ctx context.Context, n int) error {
	if l == nil {
		return nil
	}
	now := time.Now()
	elapsed := now.Sub(l.last).Seconds()
	l.last = now
	l.tokens += elapsed * float64(l.rate)
	if l.tokens > l.burst {
		l.tokens = l.burst
	}
	l.tokens -= float64(n)
	if l.tokens >= 0 {
		return nil
	}
	sleep := time.Duration(-l.tokens / float64(l.rate) * float64(time.Second))
	l.tokens = 0
	l.last = time.Now()
	if sleep <= 0 {
		return nil
	}
	timer := time.NewTimer(sleep)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return wire.NewError(wire.CodeFileAborted, "transfer aborted")
	}
}

// Send performs the source side of a transfer (03 §4.8).
func Send(ctx context.Context, st io.ReadWriter, src *os.File, hdr Header, opts SendOptions) (Result, error) {
	var zero Result
	if opts.Timeout <= 0 {
		opts.Timeout = 60 * time.Second
	}
	if err := writeRecord(st, RecHeader, hdr.Encode()); err != nil {
		return zero, err
	}

	typ, body, err := readRecord(st)
	if err != nil {
		return zero, err
	}
	if typ != RecAck {
		return zero, wire.NewError(wire.CodeProtocolError, "expected a file ack, got record %d", typ)
	}
	ack, err := DecodeAck(body)
	if err != nil {
		return zero, err
	}
	if ack.AcceptedOffset > hdr.Size || ack.AcceptedOffset%uint64(wire.FileChunkSize) != 0 {
		return zero, wire.NewError(wire.CodeFileResumeInvalid, "receiver accepted an invalid offset")
	}

	chunkSize := int(wire.FileChunkSize)
	hasher := sha256.New()
	buf := make([]byte, chunkSize)

	// Hash the already verified prefix without resending it.
	if ack.AcceptedOffset > 0 {
		if _, err := src.Seek(0, io.SeekStart); err != nil {
			return zero, wire.NewError(wire.CodeFileIOError, "cannot seek the source file")
		}
		if _, err := io.CopyN(hasher, src, int64(ack.AcceptedOffset)); err != nil {
			return zero, wire.NewError(wire.CodeFileIOError, "cannot read the verified prefix")
		}
	}
	if _, err := src.Seek(int64(ack.AcceptedOffset), io.SeekStart); err != nil {
		return zero, wire.NewError(wire.CodeFileIOError, "cannot seek the source file")
	}

	lim := newLimiter(opts.RateLimit)
	offset := ack.AcceptedOffset
	lastProgress := time.Now()
	for offset < hdr.Size {
		select {
		case <-ctx.Done():
			return zero, wire.NewError(wire.CodeFileAborted, "transfer aborted")
		default:
		}
		remaining := hdr.Size - offset
		want := chunkSize
		if remaining < uint64(want) {
			want = int(remaining)
		}
		n, err := io.ReadFull(src, buf[:want])
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return zero, wire.NewError(wire.CodeFileIOError, "read error: %v", err)
		}
		if n == 0 {
			return zero, wire.NewError(wire.CodeFileChanged, "source file shrank during the transfer")
		}
		sum := sha256.Sum256(buf[:n])
		hasher.Write(buf[:n])

		chunk := Chunk{Index: uint32(offset / uint64(chunkSize)), Sum: sum, Data: buf[:n]}
		if err := lim.wait(ctx, n); err != nil {
			return zero, err
		}
		if err := writeRecord(st, RecChunk, chunk.Encode()); err != nil {
			return zero, err
		}
		offset += uint64(n)
		if opts.Progress != nil {
			opts.Progress(offset)
		}
		if time.Since(lastProgress) > opts.Timeout {
			return zero, wire.NewError(wire.CodeFileTimeout, "no progress for %s", opts.Timeout)
		}
		lastProgress = time.Now()
	}

	// The source must not have changed while it was being read.
	info, err := src.Stat()
	if err != nil {
		return zero, wire.NewError(wire.CodeFileIOError, "cannot stat the source file")
	}
	if uint64(info.Size()) != hdr.Size || uint64(info.ModTime().UnixNano()) != hdr.MtimeNs {
		return zero, wire.NewError(wire.CodeFileChanged, "source file changed during the transfer")
	}

	var full [32]byte
	copy(full[:], hasher.Sum(nil))
	trailer := Trailer{TotalSize: hdr.Size, Sum: full, MtimeNs: hdr.MtimeNs}
	if err := writeRecord(st, RecTrailer, trailer.Encode()); err != nil {
		return zero, err
	}

	typ, body, err = readRecord(st)
	if err != nil {
		return zero, err
	}
	if typ != RecResult {
		return zero, wire.NewError(wire.CodeProtocolError, "expected a file result, got record %d", typ)
	}
	res, err := DecodeResult(body)
	if err != nil {
		return zero, err
	}
	if res.Status != 0 {
		return zero, wire.NewError(wire.CodeFileChecksumMismatch, "receiver rejected the transfer")
	}
	if res.Sum != full {
		return zero, wire.NewError(wire.CodeFileChecksumMismatch, "receiver reported a different checksum")
	}
	return res, nil
}

// RecvOptions tunes the receiving side of a transfer.
type RecvOptions struct {
	Resume      bool
	ExpectedKey [32]byte
	HasKey      bool
	MaxSize     uint64
	Timeout     time.Duration
	Progress    func(done uint64)
	// ExistingAllowed permits landing on an existing final file only when the
	// caller has already checked the rules.
	ExistingAllowed bool
}

// Receive performs the receiving side of a transfer: it writes a .tun-part
// file, verifies every chunk and the whole file, then atomically renames it
// into place.
func Receive(ctx context.Context, st io.ReadWriter, finalPath string, opts RecvOptions) (Result, error) {
	var zero Result
	if opts.Timeout <= 0 {
		opts.Timeout = 60 * time.Second
	}

	typ, body, err := readRecord(st)
	if err != nil {
		return zero, err
	}
	if typ != RecHeader {
		return zero, wire.NewError(wire.CodeProtocolError, "expected a file header, got record %d", typ)
	}
	hdr, err := DecodeHeader(body)
	if err != nil {
		return zero, err
	}
	if opts.MaxSize > 0 && hdr.Size > opts.MaxSize {
		return zero, wire.NewError(wire.CodeFileTooLarge, "file exceeds the configured maximum size")
	}
	if opts.HasKey && hdr.TransferKey != opts.ExpectedKey {
		return zero, wire.NewError(wire.CodeFileResumeInvalid, "transfer key mismatch")
	}

	if err := prepareDestination(finalPath, hdr, opts); err != nil {
		return zero, err
	}

	partPath, idxPath := TempPaths(finalPath)
	accepted, resumed, err := resumeOffset(partPath, idxPath, hdr, opts.Resume)
	if err != nil {
		return zero, err
	}

	ack := Ack{AcceptedOffset: accepted, ChunkSize: wire.FileChunkSize}
	if resumed {
		ack.Flags = AckResumed
	}
	if err := writeRecord(st, RecAck, ack.Encode()); err != nil {
		return zero, err
	}

	part, err := OpenNoFollow(partPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return zero, wire.NewError(wire.CodeFileIOError, "cannot open the temporary file")
	}
	defer part.Close()
	if err := part.Truncate(int64(accepted)); err != nil {
		return zero, wire.NewError(wire.CodeFileIOError, "cannot size the temporary file")
	}
	if _, err := part.Seek(int64(accepted), io.SeekStart); err != nil {
		return zero, wire.NewError(wire.CodeFileIOError, "cannot seek the temporary file")
	}

	idx, err := openIdx(idxPath, hdr, accepted)
	if err != nil {
		return zero, err
	}
	defer idx.Close()

	written := accepted
	lastProgress := time.Now()
	for {
		select {
		case <-ctx.Done():
			return zero, wire.NewError(wire.CodeFileAborted, "transfer aborted")
		default:
		}
		typ, body, err := readRecord(st)
		if err != nil {
			return zero, err
		}
		switch typ {
		case RecChunk:
			chunk, err := DecodeChunk(body)
			if err != nil {
				return zero, err
			}
			expected := uint32(written / uint64(wire.FileChunkSize))
			if chunk.Index != expected {
				return zero, wire.NewError(wire.CodeProtocolError, "chunk %d out of order (want %d)", chunk.Index, expected)
			}
			if sha256.Sum256(chunk.Data) != chunk.Sum {
				return zero, wire.NewError(wire.CodeFileChecksumMismatch, "chunk %d failed verification", chunk.Index)
			}
			if err := CheckSpace(filepath.Dir(finalPath), hdr.Size-written); err != nil {
				return zero, err
			}
			if _, err := part.Write(chunk.Data); err != nil {
				return zero, wire.NewError(wire.CodeFileIOError, "write error: %v", err)
			}
			if _, err := idx.Write(chunk.Sum[:]); err != nil {
				return zero, wire.NewError(wire.CodeFileIOError, "index write error: %v", err)
			}
			written += uint64(len(chunk.Data))
			if opts.Progress != nil {
				opts.Progress(written)
			}
			if time.Since(lastProgress) > opts.Timeout {
				return zero, wire.NewError(wire.CodeFileTimeout, "no progress for %s", opts.Timeout)
			}
			lastProgress = time.Now()
		case RecTrailer:
			trailer, err := DecodeTrailer(body)
			if err != nil {
				return zero, err
			}
			if trailer.TotalSize != written || written != hdr.Size {
				return zero, wire.NewError(wire.CodeFileChecksumMismatch, "size mismatch: trailer %d, written %d, header %d", trailer.TotalSize, written, hdr.Size)
			}
			sum, err := hashFile(partPath)
			if err != nil {
				return zero, err
			}
			if sum != trailer.Sum {
				return zero, wire.NewError(wire.CodeFileChecksumMismatch, "whole file checksum mismatch")
			}
			if err := part.Sync(); err != nil {
				return zero, wire.NewError(wire.CodeFileIOError, "cannot fsync the temporary file")
			}
			part.Close()
			idx.Close()
			if err := os.Rename(partPath, finalPath); err != nil {
				return zero, wire.NewError(wire.CodeFileIOError, "cannot move the file into place")
			}
			_ = os.Remove(idxPath)
			res := Result{Status: 0, BytesWritten: written, Sum: sum}
			if err := writeRecord(st, RecResult, res.Encode()); err != nil {
				return zero, err
			}
			return res, nil
		default:
			return zero, wire.NewError(wire.CodeProtocolError, "unexpected record type %d", typ)
		}
	}
}

// prepareDestination validates the final path rules before any byte is written.
func prepareDestination(finalPath string, hdr Header, opts RecvOptions) error {
	if err := ValidatePath(finalPath); err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Dir(finalPath)); err != nil {
		return wire.NewError(wire.CodeFileNotFound, "parent directory does not exist")
	}
	resolved, err := ResolveParent(finalPath)
	if err != nil {
		return wire.NewError(wire.CodeFilePathInvalid, "cannot resolve the parent directory")
	}
	if resolved != finalPath && !sameFilePath(resolved, finalPath) {
		// A symlinked parent is acceptable as long as the caller authorised the
		// resolved path; the prefix check happens in the caller.
		_ = resolved
	}
	info, err := os.Lstat(finalPath)
	if err == nil {
		if !info.Mode().IsRegular() {
			return wire.NewError(wire.CodeFileNotRegular, "destination is not a regular file")
		}
		if !opts.ExistingAllowed {
			return wire.NewError(wire.CodeFileExists, "destination already exists")
		}
	} else if !os.IsNotExist(err) {
		return wire.NewError(wire.CodeFileIOError, "cannot inspect the destination")
	}
	if hdr.Size > 0 {
		if err := CheckSpace(filepath.Dir(finalPath), hdr.Size); err != nil {
			return err
		}
	}
	return nil
}

func sameFilePath(a, b string) bool {
	return filepath.Clean(a) == filepath.Clean(b)
}

// resumeOffset validates existing resume state by rehashing every chunk; it
// never trusts the index file.
func resumeOffset(partPath, idxPath string, hdr Header, resume bool) (uint64, bool, error) {
	if !resume {
		_ = os.Remove(partPath)
		_ = os.Remove(idxPath)
		return 0, false, nil
	}
	partInfo, err := os.Stat(partPath)
	if err != nil {
		_ = os.Remove(idxPath)
		return 0, false, nil
	}
	idxRaw, err := os.ReadFile(idxPath)
	if err != nil {
		_ = os.Remove(partPath)
		return 0, false, nil
	}
	if len(idxRaw) < idxHeaderLen {
		return 0, false, wire.NewError(wire.CodeFileResumeInvalid, "index file is truncated")
	}
	var key [32]byte
	copy(key[:], idxRaw[0:32])
	size := binary.BigEndian.Uint64(idxRaw[32:40])
	mtime := binary.BigEndian.Uint64(idxRaw[40:48])
	chunkSize := binary.BigEndian.Uint32(idxRaw[48:52])
	if key != hdr.TransferKey || size != hdr.Size || mtime != hdr.MtimeNs || chunkSize != wire.FileChunkSize {
		return 0, false, wire.NewError(wire.CodeFileResumeInvalid, "resume state does not match this transfer")
	}

	chunk := int(wire.FileChunkSize)
	partSize := uint64(partInfo.Size())
	full := (partSize / uint64(chunk)) * uint64(chunk)
	if full > hdr.Size {
		full = (hdr.Size / uint64(chunk)) * uint64(chunk)
	}
	hashes := (len(idxRaw) - idxHeaderLen) / 32
	if uint64(hashes)*uint64(chunk) < full {
		full = uint64(hashes) * uint64(chunk)
	}

	f, err := os.Open(partPath)
	if err != nil {
		return 0, false, wire.NewError(wire.CodeFileIOError, "cannot open the temporary file")
	}
	defer f.Close()
	buf := make([]byte, chunk)
	verified := uint64(0)
	for verified < full {
		n, err := io.ReadFull(f, buf)
		if err != nil && n == 0 {
			break
		}
		idx := idxHeaderLen + int(verified/uint64(chunk))*32
		var want [32]byte
		copy(want[:], idxRaw[idx:idx+32])
		if sha256.Sum256(buf[:n]) != want {
			break
		}
		verified += uint64(n)
	}
	if verified < full {
		// Truncate to the last verified chunk boundary.
		if err := os.Truncate(partPath, int64(verified)); err != nil {
			return 0, false, wire.NewError(wire.CodeFileIOError, "cannot truncate the temporary file")
		}
		if err := os.Truncate(idxPath, int64(idxHeaderLen)+int64(verified/uint64(chunk))*32); err != nil {
			return 0, false, wire.NewError(wire.CodeFileIOError, "cannot truncate the index")
		}
	}
	return verified, verified > 0, nil
}

func openIdx(path string, hdr Header, accepted uint64) (*os.File, error) {
	flag := os.O_WRONLY | os.O_CREATE
	if accepted == 0 {
		flag |= os.O_TRUNC
	}
	f, err := OpenNoFollow(path, flag, 0o600)
	if err != nil {
		return nil, wire.NewError(wire.CodeFileIOError, "cannot open the index file")
	}
	if accepted == 0 {
		head := make([]byte, idxHeaderLen)
		copy(head[0:32], hdr.TransferKey[:])
		binary.BigEndian.PutUint64(head[32:40], hdr.Size)
		binary.BigEndian.PutUint64(head[40:48], hdr.MtimeNs)
		binary.BigEndian.PutUint32(head[48:52], wire.FileChunkSize)
		if _, err := f.Write(head); err != nil {
			f.Close()
			return nil, wire.NewError(wire.CodeFileIOError, "cannot write the index header")
		}
		return f, nil
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return nil, wire.NewError(wire.CodeFileIOError, "cannot seek the index file")
	}
	return f, nil
}

func hashFile(path string) ([32]byte, error) {
	var out [32]byte
	f, err := os.Open(path)
	if err != nil {
		return out, wire.NewError(wire.CodeFileIOError, "cannot read the temporary file")
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return out, wire.NewError(wire.CodeFileIOError, "cannot hash the temporary file")
	}
	copy(out[:], h.Sum(nil))
	return out, nil
}

// RemoveTemp deletes the temporary files of a final path.
func RemoveTemp(finalPath string) (removed bool) {
	part, idx := TempPaths(finalPath)
	removed = false
	for _, p := range []string{part, idx} {
		if err := os.Remove(p); err == nil {
			removed = true
		}
	}
	return removed
}

var _ = sync.Mutex{}

package capture

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
)

// RotatingPcapWriter writes packets to a PCAP file and automatically rotates
// files when MaxBytes is exceeded, keeping at most MaxFiles files on disk
// (base, base.1, ..., base.<MaxFiles-1>). All files are created with 0o600.
type RotatingPcapWriter struct {
	mu       sync.Mutex
	basePath string
	maxBytes int64
	maxFiles int

	file    *os.File
	pw      *PcapWriter
	written int64
}

// NewRotatingPcapWriter creates a rotating PCAP writer at basePath.
// If maxBytes <= 0, rotation is disabled (writes to basePath indefinitely).
// If maxFiles <= 0, defaults to 5.
func NewRotatingPcapWriter(basePath string, maxBytes int64, maxFiles int) (*RotatingPcapWriter, error) {
	if maxFiles <= 0 {
		maxFiles = 5
	}
	rw := &RotatingPcapWriter{
		basePath: basePath,
		maxBytes: maxBytes,
		maxFiles: maxFiles,
	}
	if err := rw.openCurrentLocked(); err != nil {
		return nil, err
	}
	return rw, nil
}

func (rw *RotatingPcapWriter) openCurrentLocked() error {
	f, err := os.OpenFile(rw.basePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	rw.file = f
	rw.pw = NewPcapWriter(f)
	if err := rw.pw.WriteHeader(); err != nil {
		_ = f.Close()
		rw.file = nil
		rw.pw = nil
		return err
	}
	rw.written = 24 // PCAP global header
	return nil
}

func (rw *RotatingPcapWriter) rotateLocked() error {
	if rw.file != nil {
		if err := rw.file.Close(); err != nil {
			return err
		}
		rw.file = nil
		rw.pw = nil
	}
	// Remove oldest file if beyond retention limit, then shift base.(i-1) -> base.i
	if rw.maxFiles <= 1 {
		_ = os.Remove(rw.basePath)
		return rw.openCurrentLocked()
	}
	oldest := fmt.Sprintf("%s.%d", rw.basePath, rw.maxFiles-1)
	_ = os.Remove(oldest)
	for i := rw.maxFiles - 2; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", rw.basePath, i)
		dst := fmt.Sprintf("%s.%d", rw.basePath, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}
	if _, err := os.Stat(rw.basePath); err == nil {
		if err := os.Rename(rw.basePath, rw.basePath+".1"); err != nil {
			return err
		}
	}
	return rw.openCurrentLocked()
}

// WritePacket writes one packet record, rotating first if writing it would
// exceed maxBytes (and at least one packet has already been written).
func (rw *RotatingPcapWriter) WritePacket(timestamp float64, data []byte) error {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.pw == nil {
		return fmt.Errorf("rotating pcap writer is closed")
	}
	recBytes := int64(16 + len(data))
	if rw.maxBytes > 0 && rw.written > 24 && rw.written+recBytes > rw.maxBytes {
		if err := rw.rotateLocked(); err != nil {
			return err
		}
	}
	if err := rw.pw.WritePacket(timestamp, data); err != nil {
		return err
	}
	rw.written += recBytes
	return nil
}

// Close closes the active PCAP file.
func (rw *RotatingPcapWriter) Close() error {
	rw.mu.Lock()
	defer rw.mu.Unlock()
	if rw.file == nil {
		return nil
	}
	err := rw.file.Close()
	rw.file = nil
	rw.pw = nil
	return err
}

// ParseByteSize parses human-readable byte sizes such as "100MB", "50M", "1GB",
// "512KB", or plain integer bytes. Empty string or "0" returns 0.
func ParseByteSize(s string) (int64, error) {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" || s == "0" {
		return 0, nil
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "GB"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "GB")
	case strings.HasSuffix(s, "G"):
		mult = 1 << 30
		s = strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "MB"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "MB")
	case strings.HasSuffix(s, "M"):
		mult = 1 << 20
		s = strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "KB"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "KB")
	case strings.HasSuffix(s, "K"):
		mult = 1 << 10
		s = strings.TrimSuffix(s, "K")
	case strings.HasSuffix(s, "B"):
		s = strings.TrimSuffix(s, "B")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid byte size %q", s)
	}
	if mult > 1 && n > math.MaxInt64/mult {
		return 0, fmt.Errorf("byte size %q overflows int64", s)
	}
	return n * mult, nil
}

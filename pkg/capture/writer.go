package capture

import (
	"encoding/binary"
	"io"
	"sync"
)

// PcapWriter writes packets in classic little-endian PCAP format (microsecond
// timestamps, LINKTYPE_ETHERNET). Pure Go — pairs with the reader for testing
// and lets `lamprey sniff` persist a live capture.
type PcapWriter struct {
	mu          sync.Mutex
	w           io.Writer
	wroteHeader bool
}

// NewPcapWriter creates a writer over w.
func NewPcapWriter(w io.Writer) *PcapWriter {
	return &PcapWriter{w: w}
}

// WriteHeader writes the 24-byte global header. Called automatically by
// WritePacket if not already written.
func (p *PcapWriter) WriteHeader() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.writeHeaderLocked()
}

func (p *PcapWriter) writeHeaderLocked() error {
	if p.wroteHeader {
		return nil
	}
	var h [24]byte
	binary.LittleEndian.PutUint32(h[0:4], PcapMagicLE)
	binary.LittleEndian.PutUint16(h[4:6], 2)        // version major
	binary.LittleEndian.PutUint16(h[6:8], 4)        // version minor
	binary.LittleEndian.PutUint32(h[16:20], 262144) // snaplen
	binary.LittleEndian.PutUint32(h[20:24], 1)      // LINKTYPE_ETHERNET
	if _, err := p.w.Write(h[:]); err != nil {
		return err
	}
	p.wroteHeader = true
	return nil
}

// WritePacket writes one packet record. timestamp is seconds since the epoch.
func (p *PcapWriter) WritePacket(timestamp float64, data []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.writeHeaderLocked(); err != nil {
		return err
	}
	sec := uint32(timestamp)
	usec := uint32((timestamp - float64(sec)) * 1_000_000.0)
	var rec [16]byte
	binary.LittleEndian.PutUint32(rec[0:4], sec)
	binary.LittleEndian.PutUint32(rec[4:8], usec)
	binary.LittleEndian.PutUint32(rec[8:12], uint32(len(data)))
	binary.LittleEndian.PutUint32(rec[12:16], uint32(len(data)))
	if _, err := p.w.Write(rec[:]); err != nil {
		return err
	}
	_, err := p.w.Write(data)
	return err
}

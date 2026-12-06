package capture

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRotatingPcapWriterAndParseByteSize(t *testing.T) {
	if n, err := ParseByteSize("100MB"); err != nil || n != 100<<20 {
		t.Fatalf("ParseByteSize(100MB): n=%d err=%v", n, err)
	}
	if n, err := ParseByteSize("512KB"); err != nil || n != 512<<10 {
		t.Fatalf("ParseByteSize(512KB): n=%d err=%v", n, err)
	}
	if _, err := ParseByteSize("-5MB"); err == nil {
		t.Error("expected error for negative byte size")
	}
	if _, err := ParseByteSize("99999999999GB"); err == nil {
		t.Error("expected overflow error for huge GB byte size")
	}

	dir := t.TempDir()
	base := filepath.Join(dir, "cap.pcap")
	// Each packet record is 16 + 60 = 76 bytes; header is 24 bytes.
	// MaxBytes = 120 forces rotation after 1 packet per file, retaining at most 3 files.
	rw, err := NewRotatingPcapWriter(base, 120, 3)
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 60)
	for i := 0; i < 5; i++ {
		if err := rw.WritePacket(float64(1700000000+i), frame); err != nil {
			t.Fatalf("WritePacket %d: %v", i, err)
		}
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}

	// Expect cap.pcap, cap.pcap.1, cap.pcap.2 to exist and parse cleanly; cap.pcap.3 must NOT exist.
	for _, p := range []string{base, base + ".1", base + ".2"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatalf("expected rotated file %s: %v", p, err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("expected 0600 perms on %s, got %o", p, fi.Mode().Perm())
		}
		pc := NewPacketCapture()
		pkts, err := pc.LoadPcap(p)
		if err != nil || len(pkts) != 1 {
			t.Errorf("rotated file %s failed to parse cleanly: len=%d err=%v", p, len(pkts), err)
		}
	}
	if _, err := os.Stat(base + ".3"); !os.IsNotExist(err) {
		t.Error("cap.pcap.3 should have been pruned by MaxFiles=3")
	}
}

package geoip

import (
	"sync"
	"testing"
)

func TestMMDBPointerCycleAndHugeMapNoCrash(t *testing.T) {
	// Self-referential pointer at offset 0: ctrl = 0x20 (type 1, psize 0, val 0), next byte 0x00
	dec := &decoder{data: []byte{0x20, 0x00}, base: 0}
	if _, err := dec.decodeAt(0); err == nil {
		t.Error("expected pointer cycle error")
	}

	// Huge map size (case 31 -> 65821 + 0xFFFFFF = 16.8M entries) with only 5 bytes remaining
	hugeMap := []byte{(7 << 5) | 31, 0xFF, 0xFF, 0xFF, 0x00}
	dec2 := &decoder{data: hugeMap, base: 0}
	if _, err := dec2.decodeAt(0); err == nil {
		t.Error("expected error for oversized MMDB map")
	}
}

func TestCSVOverlappingCIDRAndConcurrentLookup(t *testing.T) {
	db := New()
	csvData := "10.0.0.0/8,US,AS100\n10.1.0.0/16,DE,AS200\n"
	if _, err := db.LoadCSV([]byte(csvData)); err != nil {
		t.Fatal(err)
	}

	// Overlapping lookup: 10.2.0.1 is in 10.0.0.0/8 (not in 10.1.0.0/16)
	loc, ok := db.Lookup("10.2.0.1")
	if !ok || loc.Country != "US" {
		t.Errorf("expected US for 10.2.0.1, got %+v ok=%v", loc, ok)
	}
	// Specific lookup: 10.1.2.3 should match narrower 10.1.0.0/16
	loc2, ok := db.Lookup("10.1.2.3")
	if !ok || loc2.Country != "DE" {
		t.Errorf("expected DE for 10.1.2.3, got %+v ok=%v", loc2, ok)
	}

	// Concurrent lookups must be race-free
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				db.Lookup("10.2.0.1")
				db.Lookup("10.1.2.3")
			}
		}()
	}
	wg.Wait()
}

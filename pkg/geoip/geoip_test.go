package geoip

import "testing"

func TestCIDRLookup(t *testing.T) {
	db := New()
	n, err := db.LoadCSV([]byte("8.8.8.0/24,US,AS15169\n1.1.1.0/24,AU,AS13335\n"))
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected 2 ranges, got %d", n)
	}
	loc, ok := db.Lookup("8.8.8.8")
	if !ok || loc.Country != "US" || loc.ASN != "AS15169" {
		t.Errorf("lookup wrong: %+v %v", loc, ok)
	}
	if _, ok := db.Lookup("9.9.9.9"); ok {
		t.Error("unexpected match for 9.9.9.9")
	}
}

func TestRangeLookup(t *testing.T) {
	db := New()
	if _, err := db.LoadCSV([]byte("10.0.0.0,10.0.0.255,XX\n")); err != nil {
		t.Fatal(err)
	}
	if loc, ok := db.Lookup("10.0.0.5"); !ok || loc.Country != "XX" {
		t.Errorf("range lookup failed: %+v %v", loc, ok)
	}
	if _, ok := db.Lookup("10.0.1.1"); ok {
		t.Error("out-of-range should not match")
	}
}

func TestEmptyDBInert(t *testing.T) {
	db := New()
	if _, ok := db.Lookup("1.2.3.4"); ok {
		t.Error("empty DB should not match")
	}
}

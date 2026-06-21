package geoip

import "testing"

// --- MMDB encoder helpers (mirror the decoder) used to build a fixture ---

func encStr(s string) []byte {
	b := []byte{byte(2<<5) | byte(len(s))} // type 2, size in low 5 bits (len<29)
	return append(b, []byte(s)...)
}

func encUint(v uint64) []byte {
	// minimal big-endian bytes
	var raw []byte
	if v == 0 {
		raw = []byte{}
	}
	for v > 0 {
		raw = append([]byte{byte(v & 0xff)}, raw...)
		v >>= 8
	}
	return append([]byte{byte(6<<5) | byte(len(raw))}, raw...) // type 6 (uint32)
}

func encMap(pairs ...[]byte) []byte {
	out := []byte{byte(7<<5) | byte(len(pairs)/2)}
	for _, p := range pairs {
		out = append(out, p...)
	}
	return out
}

// buildMMDB assembles a minimal valid MMDB: 1 node (record_size 24), both
// records pointing at one data record describing US / AS15169.
func buildMMDB() []byte {
	// Tree: node 0, both records = 17 (-> data offset 0 since 17-1-16=0).
	tree := []byte{0x00, 0x00, 0x11, 0x00, 0x00, 0x11}
	sep := make([]byte, 16)

	data := encMap(
		encStr("country"), encMap(encStr("iso_code"), encStr("US")),
		encStr("autonomous_system_number"), encUint(15169),
	)

	meta := encMap(
		encStr("node_count"), encUint(1),
		encStr("record_size"), encUint(24),
		encStr("ip_version"), encUint(4),
	)

	out := append([]byte{}, tree...)
	out = append(out, sep...)
	out = append(out, data...)
	out = append(out, metadataMarker...)
	out = append(out, meta...)
	return out
}

func TestMMDBLookup(t *testing.T) {
	db := New()
	if err := db.Load(buildMMDB()); err != nil {
		t.Fatalf("load mmdb: %v", err)
	}
	loc, ok := db.Lookup("8.8.8.8")
	if !ok {
		t.Fatal("expected a lookup hit")
	}
	if loc.Country != "US" {
		t.Errorf("country wrong: %q", loc.Country)
	}
	if loc.ASN != "AS15169" {
		t.Errorf("ASN wrong: %q", loc.ASN)
	}
}

func TestOpenMMDBRejectsNonMMDB(t *testing.T) {
	if _, err := OpenMMDB([]byte("8.8.8.0/24,US")); err == nil {
		t.Error("expected error for non-MMDB data")
	}
}

func TestExtractLocation(t *testing.T) {
	rec := map[string]interface{}{
		"country":                  map[string]interface{}{"iso_code": "DE"},
		"autonomous_system_number": uint64(3320),
	}
	loc := extractLocation(rec)
	if loc.Country != "DE" || loc.ASN != "AS3320" {
		t.Errorf("extract wrong: %+v", loc)
	}
}

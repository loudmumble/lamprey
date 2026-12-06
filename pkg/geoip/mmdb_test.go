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

// buildIPv6MMDBWithV4Subnet builds an ip_version=6 MMDB where the ::/96 prefix
// (96 zero bits) points to a data record for JP/AS2497, while ::ffff:0:0/96
// (where bit 80 is 1) points to node_count (not found). This verifies MaxMind's
// ::/96 IPv4 mapping in v6 trees.
func buildIPv6MMDBWithV4Subnet() []byte {
	const nodeCount = 96
	tree := make([]byte, nodeCount*6) // 24-bit records -> 6 bytes/node
	putRec := func(node, idx int, val uint32) {
		off := node*6 + idx*3
		tree[off] = byte(val >> 16)
		tree[off+1] = byte(val >> 8)
		tree[off+2] = byte(val)
	}
	for i := 0; i < nodeCount-1; i++ {
		putRec(i, 0, uint32(i+1))       // bit 0 descends toward ::/96
		putRec(i, 1, uint32(nodeCount)) // bit 1 -> no data
	}
	// Node 95 (96th bit, index 95): bit 0 -> data offset 0 (nodeCount + 16)
	putRec(nodeCount-1, 0, uint32(nodeCount+16))
	putRec(nodeCount-1, 1, uint32(nodeCount))

	sep := make([]byte, 16)
	data := encMap(
		encStr("country"), encMap(encStr("iso_code"), encStr("JP")),
		encStr("autonomous_system_number"), encUint(2497),
	)
	meta := encMap(
		encStr("node_count"), encUint(nodeCount),
		encStr("record_size"), encUint(24),
		encStr("ip_version"), encUint(6),
	)
	out := append([]byte{}, tree...)
	out = append(out, sep...)
	out = append(out, data...)
	out = append(out, metadataMarker...)
	out = append(out, meta...)
	return out
}

func TestMMDBIPv4InIPv6TreeUsesZero96Prefix(t *testing.T) {
	db, err := OpenMMDB(buildIPv6MMDBWithV4Subnet())
	if err != nil {
		t.Fatalf("open ipv6 mmdb: %v", err)
	}
	loc, ok := db.Lookup("203.0.113.5")
	if !ok {
		t.Fatal("expected IPv4 lookup in ip_version=6 MMDB to resolve via ::/96")
	}
	if loc.Country != "JP" || loc.ASN != "AS2497" {
		t.Errorf("unexpected location: %+v", loc)
	}
}

package scanner

import "testing"

func TestSuricataHeaderNegatedContentAndFlowbits(t *testing.T) {
	rules := `
alert tcp 10.0.0.0/8 any -> any [80,8080] (msg:"HTTP Admin"; content:"GET /admin"; content:!"X-Safe: 1"; flowbits:set,saw_admin; sid:2001;)
alert tcp any any <> any 443 (msg:"Bidirectional TLS"; content:"evil"; flowbits:isset,saw_admin; flowbits:unset,saw_admin; sid:2002;)
alert udp any any -> any 53 (msg:"DNS Only"; content:"bad.tld"; flowbits:isnotset,saw_admin; sid:2003;)
`
	eng := NewRuleEngine()
	n, err := eng.LoadSuricataRulesFull([]byte(rules))
	if err != nil || n != 3 {
		t.Fatalf("LoadSuricataRulesFull: n=%d err=%v", n, err)
	}

	// Wrong port (443 instead of [80,8080]) must NOT match SID 2001
	meta443 := &PacketMeta{Proto: "tcp", SrcIP: "10.1.2.3", DstIP: "1.2.3.4", SrcPort: 50000, DstPort: 443}
	if hits := eng.ScanWithMeta([]byte("GET /admin HTTP/1.1"), "f1", meta443); len(hits) != 0 {
		t.Errorf("expected no hit on wrong port, got %+v", hits)
	}

	// Negated content present ("X-Safe: 1") must suppress SID 2001
	meta80 := &PacketMeta{Proto: "tcp", SrcIP: "10.1.2.3", DstIP: "1.2.3.4", SrcPort: 50000, DstPort: 80}
	if hits := eng.ScanWithMeta([]byte("GET /admin HTTP/1.1\r\nX-Safe: 1"), "f1", meta80); len(hits) != 0 {
		t.Errorf("negated content should have suppressed hit, got %+v", hits)
	}

	// Valid match sets flowbits:saw_admin
	hits := eng.ScanWithMeta([]byte("GET /admin HTTP/1.1"), "f1", meta80)
	if len(hits) != 1 || hits[0].SID != 2001 {
		t.Fatalf("expected SID 2001, got %+v", hits)
	}

	// Bidirectional <> matches reverse direction (srcPort=443) and unsets saw_admin
	metaRev443 := &PacketMeta{Proto: "tcp", SrcIP: "1.2.3.4", DstIP: "10.1.2.3", SrcPort: 443, DstPort: 50000}
	hits2 := eng.ScanWithMeta([]byte("evil payload"), "f1", metaRev443)
	if len(hits2) != 1 || hits2[0].SID != 2002 {
		t.Fatalf("expected SID 2002 via bidirectional <> + flowbits:isset, got %+v", hits2)
	}

	// After unset, flowbits:isnotset on UDP/53 should now match SID 2003
	metaDNS := &PacketMeta{Proto: "udp", SrcIP: "10.1.2.3", DstIP: "8.8.8.8", SrcPort: 55555, DstPort: 53}
	hits3 := eng.ScanWithMeta([]byte("query bad.tld"), "f1", metaDNS)
	if len(hits3) != 1 || hits3[0].SID != 2003 {
		t.Fatalf("expected SID 2003 after flowbits:unset, got %+v", hits3)
	}
}

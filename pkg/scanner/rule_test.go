package scanner

import "testing"

func TestMultiContentDistanceWithin(t *testing.T) {
	rules := `alert tcp any any -> any any (msg:"two contents"; content:"GET "; content:"/admin"; distance:0; within:20; sid:1;)`
	e := NewRuleEngine()
	n, err := e.LoadSuricataRulesFull([]byte(rules))
	if err != nil || n != 1 {
		t.Fatalf("load: n=%d err=%v", n, err)
	}
	if hits := e.Scan([]byte("GET /admin HTTP/1.1"), "f1"); len(hits) != 1 {
		t.Errorf("expected match, got %d", len(hits))
	}
	// /admin too far away (beyond within) -> no match.
	if hits := e.Scan([]byte("GET /xxxxxxxxxxxxxxxxxxxxxxxxxxxx/admin"), "f2"); len(hits) != 0 {
		t.Errorf("expected no match when beyond within, got %d", len(hits))
	}
}

func TestContentOffsetDepth(t *testing.T) {
	rules := `alert tcp any any -> any any (msg:"early"; content:"PASS"; offset:0; depth:4; sid:2;)`
	e := NewRuleEngine()
	e.LoadSuricataRulesFull([]byte(rules))
	if len(e.Scan([]byte("PASS word"), "a")) != 1 {
		t.Error("expected match within depth")
	}
	if len(e.Scan([]byte("xxxxPASS"), "b")) != 0 {
		t.Error("expected no match beyond depth")
	}
}

func TestPCRE(t *testing.T) {
	rules := `alert tcp any any -> any any (msg:"pcre"; pcre:"/user=[a-z]+&pass/i"; sid:3;)`
	e := NewRuleEngine()
	e.LoadSuricataRulesFull([]byte(rules))
	if len(e.Scan([]byte("X USER=admin&PASS=1"), "a")) != 1 {
		t.Error("expected pcre match (case-insensitive)")
	}
	if len(e.Scan([]byte("nothing here"), "b")) != 0 {
		t.Error("unexpected pcre match")
	}
}

func TestFlowbits(t *testing.T) {
	rules := `
alert tcp any any -> any any (msg:"stage1"; content:"STAGE1"; flowbits:set,evil; flowbits:noalert; sid:10;)
alert tcp any any -> any any (msg:"stage2"; content:"STAGE2"; flowbits:isset,evil; sid:11;)
`
	e := NewRuleEngine()
	n, _ := e.LoadSuricataRulesFull([]byte(rules))
	if n != 2 {
		t.Fatalf("expected 2 rules, got %d", n)
	}
	// STAGE2 alone (flowbit not set) -> no alert.
	if len(e.Scan([]byte("STAGE2 only"), "flowA")) != 0 {
		t.Error("stage2 should not fire before stage1 sets the bit")
	}
	// STAGE1 sets the bit (noalert -> no hit).
	if hits := e.Scan([]byte("STAGE1 here"), "flowA"); len(hits) != 0 {
		t.Errorf("stage1 is noalert, expected 0 hits, got %d", len(hits))
	}
	// Now STAGE2 fires because the bit is set for this flow.
	if len(e.Scan([]byte("STAGE2 now"), "flowA")) != 1 {
		t.Error("stage2 should fire after stage1 set the flowbit")
	}
	// A different flow must not have the bit.
	if len(e.Scan([]byte("STAGE2 now"), "flowB")) != 0 {
		t.Error("flowbits must be per-flow")
	}
}

func TestTokenizeQuotedSemicolons(t *testing.T) {
	rules := `alert tcp any any -> any any (msg:"a;b"; content:"x;y"; sid:5;)`
	r, ok, err := ParseSuricataRuleFull(rules)
	if err != nil || !ok {
		t.Fatalf("parse: ok=%v err=%v", ok, err)
	}
	if r.Name != "a;b" {
		t.Errorf("msg with semicolon wrong: %q", r.Name)
	}
	if len(r.Contents) != 1 || string(r.Contents[0].Pattern) != "x;y" {
		t.Errorf("content with semicolon wrong: %+v", r.Contents)
	}
}

func TestMultiPCREAndFlowbitsIsNotSetOnly(t *testing.T) {
	rules := `
alert tcp any any -> any any (msg:"multi-pcre"; pcre:"/alpha/i"; pcre:"/beta[0-9]+/"; sid:100;)
alert tcp any any -> any any (msg:"notset-only"; flowbits:isnotset,auth_ok; sid:101;)
`
	e := NewRuleEngine()
	n, err := e.LoadSuricataRulesFull([]byte(rules))
	if err != nil || n != 2 {
		t.Fatalf("load multi-pcre/isnotset: n=%d err=%v", n, err)
	}
	// Only first PCRE matches -> multi-pcre must NOT fire; notset-only fires.
	hits := e.Scan([]byte("ALPHA only"), "f1")
	if len(hits) != 1 || hits[0].Name != "notset-only" {
		t.Fatalf("expected only notset-only hit, got %+v", hits)
	}
	// Both PCREs match -> both fire.
	hits = e.Scan([]byte("ALPHA beta42"), "f2")
	if len(hits) != 2 {
		t.Fatalf("expected 2 hits when both PCREs match, got %+v", hits)
	}

	// Verify .suricata extension in LoadRulesAuto.
	sc := NewScanner()
	loaded, err := sc.LoadRulesAuto("custom.SURICATA", []byte(`alert tcp any any -> any any (msg:"s"; content:"EVIL"; sid:1;)`))
	if err != nil || loaded != 1 {
		t.Fatalf("LoadRulesAuto(.SURICATA): loaded=%d err=%v", loaded, err)
	}
}

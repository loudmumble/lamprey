package scanner

import (
	"testing"
)

func TestRuleWithinBacktrackingAndInvalidPCRE(t *testing.T) {
	// First "foo" is NOT followed by "bar" within 5 bytes, second "foo" IS.
	ruleLine := `alert tcp any any -> any any (msg:"backtrack"; content:"foo"; content:"bar"; within:5; sid:1001;)`
	r, ok, err := ParseSuricataRuleFull(ruleLine)
	if err != nil || !ok {
		t.Fatalf("parse failed: ok=%v err=%v", ok, err)
	}
	eng := NewRuleEngine()
	eng.AddRule(r)

	// "bar" before "foo" must NOT match `within:5`
	if hits := eng.Scan([]byte("bar..........foo"), "f1"); len(hits) != 0 {
		t.Errorf("within matched before first content: %+v", hits)
	}
	// Backtracking must find the second "foo" followed by "bar"
	if hits := eng.Scan([]byte("foo..........foo12bar"), "f2"); len(hits) != 1 {
		t.Errorf("expected backtracking match, got %+v", hits)
	}

	// Invalid PCRE must return an error, not silently drop
	badPCRE := `alert tcp any any -> any any (msg:"bad"; content:"foo"; pcre:"/(?<=lookbehind)/"; sid:1002;)`
	if _, _, err := ParseSuricataRuleFull(badPCRE); err == nil {
		t.Error("expected error for unsupported/invalid PCRE")
	}

	// Escaped quote inside content must not split token
	escLine := `alert tcp any any -> any any (msg:"esc"; content:"a\";b"; sid:1003;)`
	rEsc, ok, err := ParseSuricataRuleFull(escLine)
	if err != nil || !ok || string(rEsc.Contents[0].Pattern) != `a";b` {
		t.Errorf("escaped quote parsing failed: ok=%v err=%v pat=%q", ok, err, string(rEsc.Contents[0].Pattern))
	}
}

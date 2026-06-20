package scanner

import (
	"sort"
	"testing"
)

func names(fs []Finding) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.SignatureName
	}
	sort.Strings(out)
	return out
}

func TestMultiPatternMatch(t *testing.T) {
	s := NewScanner()
	s.AddSignature(Signature{Name: "he", Pattern: []byte("he"), Severity: "low"})
	s.AddSignature(Signature{Name: "she", Pattern: []byte("she"), Severity: "low"})
	s.AddSignature(Signature{Name: "his", Pattern: []byte("his"), Severity: "low"})
	s.AddSignature(Signature{Name: "hers", Pattern: []byte("hers"), Severity: "low"})

	// "ushers" contains "she" (overlapping), "he", "hers".
	got := names(s.ScanPayload([]byte("ushers")))
	want := []string{"he", "hers", "she"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("got %v, want %v", got, want)
		}
	}
}

func TestAutomatonMatchesLinearReference(t *testing.T) {
	s := NewScanner()
	pats := []string{"GET", "POST", "jndi:", "/etc/passwd", "admin", "min"}
	for _, p := range pats {
		s.AddSignature(Signature{Name: p, Pattern: []byte(p), Severity: "low"})
	}
	inputs := []string{
		"GET /etc/passwd HTTP/1.1",
		"POST /login admin=1 ${jndi:ldap}",
		"nothing here",
		"adminadminmin",
	}
	for _, in := range inputs {
		ac := names(s.ScanPayload([]byte(in)))
		lin := names(s.scanLinear([]byte(in)))
		// scanLinear reports at most one match per signature; automaton can report
		// repeats. Compare the SET of signature names.
		if !sameSet(ac, lin) {
			t.Errorf("input %q: automaton set %v != linear set %v", in, dedupe(ac), lin)
		}
	}
}

func TestNocase(t *testing.T) {
	s := NewScanner()
	s.AddSignature(Signature{Name: "jndi", Pattern: []byte("${jndi:"), Severity: "critical", Nocase: true})
	if len(s.ScanPayload([]byte("X${JnDi:ldap://x}"))) != 1 {
		t.Error("nocase match failed")
	}
	// Case-sensitive signature should NOT match different case.
	s2 := NewScanner()
	s2.AddSignature(Signature{Name: "jndi", Pattern: []byte("${jndi:"), Severity: "critical"})
	if len(s2.ScanPayload([]byte("X${JnDi:ldap}"))) != 0 {
		t.Error("case-sensitive should not match")
	}
}

func TestOffsetDepth(t *testing.T) {
	s := NewScanner()
	// "PASS" must appear within the first 4 bytes.
	s.AddSignature(Signature{Name: "early", Pattern: []byte("PASS"), Severity: "low", Offset: 0, Depth: 4})
	if len(s.ScanPayload([]byte("PASS word"))) != 1 {
		t.Error("expected match within depth")
	}
	if len(s.ScanPayload([]byte("xxxxPASS"))) != 0 {
		t.Error("match beyond depth should be rejected")
	}
}

func TestLoadRulesYAML(t *testing.T) {
	yaml := []byte(`
- name: Log4Shell
  description: JNDI lookup
  content: "${jndi:"
  nocase: true
  severity: critical
- name: ELF
  hex: "7f454c46"
  severity: high
`)
	s := NewScanner()
	n, err := s.LoadRulesYAML(yaml)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected 2 rules, got %d", n)
	}
	if len(s.ScanPayload([]byte("a ${JNDI:ldap}"))) != 1 {
		t.Error("yaml nocase content rule failed")
	}
	if len(s.ScanPayload([]byte{0x00, 0x7f, 0x45, 0x4c, 0x46})) != 1 {
		t.Error("yaml hex rule failed")
	}
}

func TestSuricataSubset(t *testing.T) {
	rules := []byte(`
# a comment
alert tcp any any -> any any (msg:"ET WEB Log4j JNDI"; content:"|24|{jndi:"; nocase; sid:1000001; priority:1;)
alert tcp any any -> any any (msg:"ELF header"; content:"|7f|ELF"; offset:0; depth:4; sid:1000002;)
drop ip any any -> any any (msg:"no content here"; sid:1000003;)
`)
	s := NewScanner()
	n, err := s.LoadSuricataRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected 2 usable rules, got %d", n)
	}
	findings := s.ScanPayload([]byte("x${jndi:ldap}")) // note: |24| = '$'
	found := false
	for _, f := range findings {
		if f.SignatureName == "ET WEB Log4j JNDI" {
			found = true
			if f.Severity != "critical" {
				t.Errorf("priority:1 should map to critical, got %s", f.Severity)
			}
		}
	}
	if !found {
		t.Errorf("suricata content rule did not match: %+v", findings)
	}
	// ELF with offset/depth
	if len(s.ScanPayload([]byte{0x7f, 'E', 'L', 'F'})) == 0 {
		t.Error("ELF suricata rule failed")
	}
}

func TestClearAndCount(t *testing.T) {
	s := NewScanner()
	s.AddSignature(Signature{Name: "a", Pattern: []byte("a")})
	if s.Count() != 1 {
		t.Fatal("count wrong")
	}
	s.ClearSignatures()
	if s.Count() != 0 {
		t.Fatal("clear failed")
	}
	if len(s.ScanPayload([]byte("aaa"))) != 0 {
		t.Error("scan after clear should find nothing")
	}
}

// helpers
func sameSet(a, b []string) bool {
	return setEq(dedupe(a), dedupe(b))
}
func dedupe(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
func setEq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

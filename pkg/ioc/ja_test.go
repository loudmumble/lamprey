package ioc

import "testing"

func TestJA3AndJA4IOCMatching(t *testing.T) {
	db := New()
	feed := `
# JA3 and JA4 C2 fingerprints
ja3:72a589da586844d7f0818ce684948eea cobalt_strike
t13d1516h2_8daaf6152771_e5627efa2ab1 sliver_c2
`
	if n := db.Load([]byte(feed)); n != 2 {
		t.Fatalf("expected 2 loaded indicators, got %d", n)
	}
	if m, ok := db.MatchJA3("72a589da586844d7f0818ce684948eea"); !ok || m.Type != TypeJA3 || m.Source != "cobalt_strike" {
		t.Errorf("expected JA3 match, got ok=%v m=%+v", ok, m)
	}
	if m, ok := db.MatchJA4("t13d1516h2_8daaf6152771_e5627efa2ab1"); !ok || m.Type != TypeJA4 || m.Source != "sliver_c2" {
		t.Errorf("expected JA4 match, got ok=%v m=%+v", ok, m)
	}
}

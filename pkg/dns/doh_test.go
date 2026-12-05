package dns

import "testing"

func TestCheckDoH(t *testing.T) {
	if f, ok := CheckDoH("142.250.1.1", 443, "dns.google"); !ok || f.Type != FindingDoH {
		t.Errorf("expected DoH detection for dns.google SNI, got ok=%v f=%+v", ok, f)
	}
	if f, ok := CheckDoH("1.1.1.1", 443, ""); !ok || f.Type != FindingDoH {
		t.Errorf("expected DoH detection for 1.1.1.1:443, got ok=%v f=%+v", ok, f)
	}
	if _, ok := CheckDoH("93.184.216.34", 443, "example.com"); ok {
		t.Error("normal HTTPS host falsely flagged as DoH")
	}
}

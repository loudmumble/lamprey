package ioc

import "testing"

func TestLoadAndClassify(t *testing.T) {
	data := []byte(`
# comment line
8.8.8.8,known-resolver
evil.example.com,c2-domain
44d88612fea8a8f36de82e1278abb02f,eicar-md5
plain-no-source.com
`)
	db := New()
	n := db.Load(data)
	if n != 4 {
		t.Fatalf("expected 4 indicators loaded, got %d", n)
	}
	if db.Count() != 4 {
		t.Fatalf("count wrong: %d", db.Count())
	}

	if m, ok := db.MatchIP("8.8.8.8"); !ok || m.Source != "known-resolver" {
		t.Errorf("ip match failed: %+v %v", m, ok)
	}
	if _, ok := db.MatchIP("1.1.1.1"); ok {
		t.Error("unexpected ip match")
	}
	if m, ok := db.MatchHash("44D88612FEA8A8F36DE82E1278ABB02F"); !ok || m.Source != "eicar-md5" {
		t.Errorf("hash match (case-insensitive) failed: %+v", m)
	}
}

func TestDomainParentMatch(t *testing.T) {
	db := New()
	db.Add("evil.example.com", "c2")
	// Subdomain of a listed domain should match.
	if m, ok := db.MatchDomain("a.b.evil.example.com"); !ok || m.Indicator != "evil.example.com" {
		t.Errorf("parent-domain match failed: %+v %v", m, ok)
	}
	if _, ok := db.MatchDomain("example.com"); ok {
		t.Error("parent of indicator should not match (only sub/equal)")
	}
}

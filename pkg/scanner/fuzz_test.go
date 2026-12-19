package scanner

import "testing"

func FuzzParseSuricataRule(f *testing.F) {
	f.Add(`alert http any any -> any any (msg:"x"; content:"GET"; offset:0; depth:3; content:"/admin"; distance:1; within:20; pcre:"/adm[i]n/i"; flowbits:set,a; sid:1;)`)
	f.Add(`alert tcp any any -> any any (msg:"y"; flowbits:isset,a; flowbits:noalert; content:"|de ad be ef|"; nocase; sid:2;)`)
	f.Add(`alert tcp any any -> any any (content:"|zz|"; pcre:"/(a+)+$/"; sid:3;)`)
	f.Fuzz(func(t *testing.T, line string) {
		r, ok, err := ParseSuricataRuleFull(line)
		if err != nil || !ok {
			return
		}
		e := NewRuleEngine()
		e.AddRule(r)
		_ = e.Scan([]byte("GET /admin HTTP/1.1\r\n\xde\xad\xbe\xef"), "k")
	})
}

func FuzzScanPayload(f *testing.F) {
	f.Add([]byte("${jndi:ldap://x}"))
	f.Add([]byte("GET /../../etc/passwd"))
	s := NewScanner().WithDefaults()
	f.Fuzz(func(t *testing.T, data []byte) { _ = s.ScanPayload(data) })
}

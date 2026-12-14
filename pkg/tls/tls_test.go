package tls

import (
	"crypto/md5"
	"encoding/hex"
	"testing"
)

func u16b(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func ext(etype int, data []byte) []byte {
	b := u16b(etype)
	b = append(b, u16b(len(data))...)
	return append(b, data...)
}

func buildClientHello() []byte {
	// --- extensions ---
	grease := ext(0x0a0a, nil)

	name := []byte("example.com")
	sniInner := append(u16b(1+2+len(name)), 0x00) // list len, name type
	sniInner = append(sniInner, u16b(len(name))...)
	sniInner = append(sniInner, name...)
	sni := ext(extServerName, sniInner)

	groups := append(u16b(6), append(append(u16b(0x0a0a), u16b(0x001d)...), u16b(0x0017)...)...)
	supGroups := ext(extSupportedGroups, groups)

	ecpf := ext(extECPointFormats, []byte{0x01, 0x00})

	sigData := append(u16b(4), append(u16b(0x0403), u16b(0x0804)...)...)
	sigAlgs := ext(extSignatureAlgos, sigData)

	alpnInner := []byte{0x00, 0x00} // placeholder list length
	protos := []byte{}
	for _, p := range []string{"h2", "http/1.1"} {
		protos = append(protos, byte(len(p)))
		protos = append(protos, []byte(p)...)
	}
	copy(alpnInner, u16b(len(protos)))
	alpn := ext(extALPN, append(alpnInner, protos...))

	supVer := ext(extSupportedVersions, []byte{0x06, 0x0a, 0x0a, 0x03, 0x04, 0x03, 0x03})

	exts := []byte{}
	for _, e := range [][]byte{grease, sni, supGroups, ecpf, sigAlgs, alpn, supVer} {
		exts = append(exts, e...)
	}

	// --- handshake body ---
	body := u16b(0x0303)                     // legacy version TLS 1.2
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)                // session id len 0
	ciphers := append(append(append(u16b(0x0a0a), u16b(0x1301)...), u16b(0x1302)...), u16b(0xc02b)...)
	body = append(body, u16b(len(ciphers))...)
	body = append(body, ciphers...)
	body = append(body, 0x01, 0x00) // compression methods: len 1, null
	body = append(body, u16b(len(exts))...)
	body = append(body, exts...)

	// --- handshake header ---
	hs := []byte{handshakeClient}
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)

	// --- record header ---
	rec := []byte{recordHandshake, 0x03, 0x01}
	rec = append(rec, u16b(len(hs))...)
	rec = append(rec, hs...)
	return rec
}

func TestParseClientHello(t *testing.T) {
	ch, err := ParseClientHello(buildClientHello())
	if err != nil {
		t.Fatal(err)
	}
	if ch.SNI != "example.com" {
		t.Errorf("SNI wrong: %q", ch.SNI)
	}
	if len(ch.ALPN) != 2 || ch.ALPN[0] != "h2" || ch.ALPN[1] != "http/1.1" {
		t.Errorf("ALPN wrong: %v", ch.ALPN)
	}
	if len(ch.CipherSuites) != 4 { // includes GREASE before filtering
		t.Errorf("expected 4 raw ciphers, got %v", ch.CipherSuites)
	}
}

func TestJA3String(t *testing.T) {
	ch, _ := ParseClientHello(buildClientHello())
	want := "771,4865-4866-49195,0-10-11-13-16-43,29-23,0"
	if got := ch.JA3String(); got != want {
		t.Errorf("JA3 string wrong:\n got %q\nwant %q", got, want)
	}
	// JA3 must be the MD5 of the JA3 string.
	sum := md5.Sum([]byte(want))
	if ch.JA3() != hex.EncodeToString(sum[:]) {
		t.Errorf("JA3 hash mismatch: %s", ch.JA3())
	}
}

func TestJA4Prefix(t *testing.T) {
	ch, _ := ParseClientHello(buildClientHello())
	ja4 := ch.JA4()
	// t=tcp, 13=TLS1.3 (from supported_versions), d=SNI present,
	// 03 ciphers (GREASE removed), 06 extensions (GREASE removed), h2 ALPN (first ALPN value).
	wantPrefix := "t13d0306h2_"
	if len(ja4) < len(wantPrefix) || ja4[:len(wantPrefix)] != wantPrefix {
		t.Errorf("JA4 prefix wrong: %q (want prefix %q)", ja4, wantPrefix)
	}
	// JA4 hash sections must be 12 hex chars each.
	parts := splitN(ja4, '_')
	if len(parts) != 3 || len(parts[1]) != 12 || len(parts[2]) != 12 {
		t.Errorf("JA4 structure wrong: %q parts=%v", ja4, parts)
	}
}

func TestGREASEDetection(t *testing.T) {
	for _, g := range []int{0x0a0a, 0x1a1a, 0xaaaa, 0xfafa, 0xbaba} {
		if !isGREASE(g) {
			t.Errorf("%#x should be GREASE", g)
		}
	}
	for _, n := range []int{0x1301, 0x0000, 0xc02b, 0x001d} {
		if isGREASE(n) {
			t.Errorf("%#x should not be GREASE", n)
		}
	}
}

func TestServerHello(t *testing.T) {
	body := u16b(0x0303)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)            // session id len
	body = append(body, u16b(0x1301)...) // selected cipher
	hs := []byte{handshakeServer}
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	hs = append(hs, body...)
	rec := []byte{recordHandshake, 0x03, 0x03}
	rec = append(rec, u16b(len(hs))...)
	rec = append(rec, hs...)

	sh, err := ParseServerHello(rec)
	if err != nil {
		t.Fatal(err)
	}
	if sh.SelectedCipher != 0x1301 {
		t.Errorf("selected cipher wrong: %#x", sh.SelectedCipher)
	}
}

func TestMalformedNoPanic(t *testing.T) {
	for _, b := range [][]byte{nil, {22}, {22, 3, 1}, {22, 3, 1, 0, 5, 1, 0}} {
		if _, err := ParseClientHello(b); err == nil {
			_ = err // some short inputs may parse partially; the point is no panic
		}
	}
}

func splitN(s string, sep byte) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

// A ClientHello cut short (first TCP segment of a multi-segment hello) must
// not yield a partial fingerprint.
func TestParseClientHelloTruncated(t *testing.T) {
	full := buildClientHello()
	if _, err := ParseClientHello(full); err != nil {
		t.Fatalf("full hello: %v", err)
	}
	if _, err := ParseClientHello(full[:len(full)-3]); err != ErrTruncated {
		t.Fatalf("truncated hello: err=%v, want ErrTruncated", err)
	}
}

// A ClientHello fragmented across two handshake records must be reassembled
// and fingerprint identically to the single-record form.
func TestParseClientHelloMultiRecord(t *testing.T) {
	full := buildClientHello()
	hs := full[5:]
	split := 40
	var multi []byte
	for _, frag := range [][]byte{hs[:split], hs[split:]} {
		multi = append(multi, recordHandshake, 0x03, 0x01)
		multi = append(multi, u16b(len(frag))...)
		multi = append(multi, frag...)
	}
	want, err := ParseClientHello(full)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseClientHello(multi)
	if err != nil {
		t.Fatalf("multi-record hello: %v", err)
	}
	if got.SNI != want.SNI || got.JA3() != want.JA3() || got.JA4() != want.JA4() {
		t.Fatalf("multi-record mismatch: got %+v want %+v", got, want)
	}
	// Missing the second fragment is still truncation.
	if _, err := ParseClientHello(multi[:5+split]); err != ErrTruncated {
		t.Fatalf("first fragment only: err=%v, want ErrTruncated", err)
	}
}

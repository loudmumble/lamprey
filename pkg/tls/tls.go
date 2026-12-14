// Package tls parses TLS handshake records (ClientHello / ServerHello) from
// clear-text handshake bytes — no decryption — and derives visibility metadata
// (SNI, ALPN, versions, cipher suites) plus JA3 and JA4 client fingerprints.
//
// Parsing is defensive: any malformed/truncated input returns an error rather
// than panicking. JA3 follows the original Salesforce definition; JA4 follows
// the FoxIO JA4 (TLS ClientHello) specification.
package tls

import (
	"crypto/ecdsa"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Record / handshake constants.
const (
	recordHandshake      = 22
	handshakeClient      = 1
	handshakeServer      = 2
	handshakeCertificate = 11

	extServerName        = 0x0000
	extSupportedGroups   = 0x000a
	extECPointFormats    = 0x000b
	extSignatureAlgos    = 0x000d
	extALPN              = 0x0010
	extSupportedVersions = 0x002b
)

var errMalformed = errors.New("tls: malformed handshake")

// ClientHello holds parsed ClientHello fields relevant to fingerprinting.
type ClientHello struct {
	LegacyVersion     int      `json:"legacy_version"`
	Random            []byte   `json:"-"`
	SNI               string   `json:"sni,omitempty"`
	ALPN              []string `json:"alpn,omitempty"`
	CipherSuites      []int    `json:"cipher_suites"`
	Extensions        []int    `json:"extensions"`
	SupportedGroups   []int    `json:"supported_groups,omitempty"`
	ECPointFormats    []int    `json:"ec_point_formats,omitempty"`
	SignatureAlgos    []int    `json:"signature_algorithms,omitempty"`
	SupportedVersions []int    `json:"supported_versions,omitempty"`
}

// ServerHello holds parsed ServerHello fields.
type ServerHello struct {
	LegacyVersion   int    `json:"legacy_version"`
	Random          []byte `json:"-"`
	SelectedCipher  int    `json:"selected_cipher"`
	SelectedVersion int    `json:"selected_version,omitempty"` // from supported_versions if present
}

// NegotiatedVersion returns the effective TLS version (supported_versions wins).
func (sh *ServerHello) NegotiatedVersion() int {
	if sh.SelectedVersion != 0 {
		return sh.SelectedVersion
	}
	return sh.LegacyVersion
}

// IsHandshake reports whether b begins with a TLS handshake record.
func IsHandshake(b []byte) bool {
	return len(b) >= 1 && b[0] == recordHandshake
}

// cursor is a bounds-checked byte reader.
type cursor struct {
	b   []byte
	pos int
}

func (c *cursor) need(n int) error {
	if c.pos+n > len(c.b) {
		return errMalformed
	}
	return nil
}
func (c *cursor) u8() (int, error) {
	if err := c.need(1); err != nil {
		return 0, err
	}
	v := int(c.b[c.pos])
	c.pos++
	return v, nil
}
func (c *cursor) u16() (int, error) {
	if err := c.need(2); err != nil {
		return 0, err
	}
	v := int(c.b[c.pos])<<8 | int(c.b[c.pos+1])
	c.pos += 2
	return v, nil
}
func (c *cursor) u24() (int, error) {
	if err := c.need(3); err != nil {
		return 0, err
	}
	v := int(c.b[c.pos])<<16 | int(c.b[c.pos+1])<<8 | int(c.b[c.pos+2])
	c.pos += 3
	return v, nil
}
func (c *cursor) bytes(n int) ([]byte, error) {
	if err := c.need(n); err != nil {
		return nil, err
	}
	v := c.b[c.pos : c.pos+n]
	c.pos += n
	return v, nil
}

// handshakeBody validates the record + handshake headers and returns the
// handshake type and body bytes (after the 4-byte handshake header).
func handshakeBody(data []byte) (htype int, body []byte, err error) {
	htype, body, _, err = handshakeBodyTrunc(data)
	return htype, body, err
}

// handshakeBodyTrunc is handshakeBody that also reports whether the record or
// handshake message was cut short (e.g. a ClientHello spanning several TCP
// segments when only the first segment is available).
func handshakeBodyTrunc(data []byte) (htype int, body []byte, truncated bool, err error) {
	// A handshake message may span several consecutive handshake records
	// (RFC 8446 §5.1), so concatenate record fragments until the declared
	// message length is available or the handshake records run out.
	var msg []byte
	off := 0
	first := true
	need := -1 // total bytes (4-byte header + body) of the first message, once known
	for off < len(data) && (need < 0 || len(msg) < need) {
		c := &cursor{b: data[off:]}
		ct, err := c.u8()
		if err != nil {
			break
		}
		if ct != recordHandshake {
			if first {
				return 0, nil, false, fmt.Errorf("tls: not a handshake record (type %d)", ct)
			}
			break
		}
		if _, err = c.u16(); err != nil { // record version
			if first {
				return 0, nil, false, err
			}
			break
		}
		recLen, err := c.u16()
		if err != nil {
			if first {
				return 0, nil, false, err
			}
			break
		}
		rec, err := c.bytes(recLen)
		if err != nil {
			// Record cut short; use what we have.
			msg = append(msg, data[off+c.pos:]...)
			truncated = true
			break
		}
		msg = append(msg, rec...)
		off += c.pos
		first = false
		if need < 0 && len(msg) >= 4 {
			need = 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
		}
	}
	hc := &cursor{b: msg}
	htype, err = hc.u8()
	if err != nil {
		return 0, nil, truncated, err
	}
	hlen, err := hc.u24()
	if err != nil {
		return 0, nil, truncated, err
	}
	body, err = hc.bytes(hlen)
	if err != nil {
		body = msg[hc.pos:] // truncated; best effort
		truncated = true
	}
	return htype, body, truncated, nil
}

// ErrTruncated is returned when a handshake message is incomplete in the
// supplied bytes. Fingerprints (JA3/JA4) computed from a partial ClientHello
// would be wrong, so callers should retry on the reassembled stream instead.
var ErrTruncated = fmt.Errorf("tls: truncated handshake message")

// ParseClientHello parses a ClientHello from a TLS handshake record.
//
// A ClientHello that is cut short (for example because it spans several TCP
// segments, as large post-quantum key shares do) returns ErrTruncated rather
// than a partial result, because JA3/JA4 computed from a subset of the
// extensions identify a different client.
func ParseClientHello(data []byte) (*ClientHello, error) {
	htype, body, truncated, err := handshakeBodyTrunc(data)
	if err != nil {
		return nil, err
	}
	if htype != handshakeClient {
		return nil, fmt.Errorf("tls: not a ClientHello (handshake type %d)", htype)
	}
	if truncated {
		return nil, ErrTruncated
	}
	c := &cursor{b: body}
	ch := &ClientHello{}
	if ch.LegacyVersion, err = c.u16(); err != nil {
		return nil, err
	}
	rnd, err := c.bytes(32) // random
	if err != nil {
		return nil, err
	}
	ch.Random = append([]byte(nil), rnd...)
	sidLen, err := c.u8()
	if err != nil {
		return nil, err
	}
	if _, err = c.bytes(sidLen); err != nil {
		return nil, err
	}
	csLen, err := c.u16()
	if err != nil {
		return nil, err
	}
	csRaw, err := c.bytes(csLen)
	if err != nil {
		return nil, err
	}
	for i := 0; i+1 < len(csRaw); i += 2 {
		ch.CipherSuites = append(ch.CipherSuites, int(csRaw[i])<<8|int(csRaw[i+1]))
	}
	compLen, err := c.u8()
	if err != nil {
		return nil, err
	}
	if _, err = c.bytes(compLen); err != nil {
		return nil, err
	}
	// Extensions are optional (TLS 1.0).
	if c.pos >= len(c.b) {
		return ch, nil
	}
	extTotal, err := c.u16()
	if err != nil {
		return ch, nil
	}
	extRaw, err := c.bytes(extTotal)
	if err != nil {
		extRaw = c.b[c.pos:]
	}
	parseExtensions(extRaw, ch)
	return ch, nil
}

func parseExtensions(extRaw []byte, ch *ClientHello) {
	ec := &cursor{b: extRaw}
	for ec.pos+4 <= len(ec.b) {
		etype, err := ec.u16()
		if err != nil {
			return
		}
		elen, err := ec.u16()
		if err != nil {
			return
		}
		edata, err := ec.bytes(elen)
		if err != nil {
			return
		}
		ch.Extensions = append(ch.Extensions, etype)
		switch etype {
		case extServerName:
			ch.SNI = parseSNI(edata)
		case extALPN:
			ch.ALPN = parseALPN(edata)
		case extSupportedGroups:
			ch.SupportedGroups = parseU16List(edata)
		case extECPointFormats:
			if len(edata) >= 1 {
				for _, b := range edata[1:] {
					ch.ECPointFormats = append(ch.ECPointFormats, int(b))
				}
			}
		case extSignatureAlgos:
			ch.SignatureAlgos = parseU16List(edata)
		case extSupportedVersions:
			if len(edata) >= 1 {
				for i := 1; i+1 < len(edata); i += 2 {
					ch.SupportedVersions = append(ch.SupportedVersions, int(edata[i])<<8|int(edata[i+1]))
				}
			}
		}
	}
}

func parseSNI(d []byte) string {
	if len(d) < 5 {
		return ""
	}
	// list length (2), name type (1), name length (2), name
	nameLen := int(d[3])<<8 | int(d[4])
	if 5+nameLen > len(d) {
		return ""
	}
	return string(d[5 : 5+nameLen])
}

func parseALPN(d []byte) []string {
	if len(d) < 2 {
		return nil
	}
	var out []string
	i := 2 // skip ALPN list length
	for i < len(d) {
		l := int(d[i])
		i++
		if i+l > len(d) {
			break
		}
		out = append(out, string(d[i:i+l]))
		i += l
	}
	return out
}

func parseU16List(d []byte) []int {
	if len(d) < 2 {
		return nil
	}
	var out []int
	for i := 2; i+1 < len(d); i += 2 {
		out = append(out, int(d[i])<<8|int(d[i+1]))
	}
	return out
}

// CertInfo summarizes the leaf certificate from a TLS Certificate message.
type CertInfo struct {
	Subject       string    `json:"subject"`
	Issuer        string    `json:"issuer"`
	DNSNames      []string  `json:"dns_names,omitempty"`
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	Expired       bool      `json:"expired"`
	SelfSigned    bool      `json:"self_signed"`
	PublicKeyBits int       `json:"public_key_bits"`
	SignatureAlgo string    `json:"signature_algo"`
	Warnings      []string  `json:"warnings,omitempty"`
}

// findHandshakeMessage scans a sequence of TLS handshake records and
// concatenated handshake messages to locate the first message of wantType.
func findHandshakeMessage(data []byte, wantType int) ([]byte, error) {
	var hsStream []byte
	c := &cursor{b: data}
	for len(c.b)-c.pos >= 5 {
		ct, err := c.u8()
		if err != nil {
			break
		}
		if _, err = c.u16(); err != nil {
			break
		}
		recLen, err := c.u16()
		if err != nil {
			break
		}
		rec, err := c.bytes(recLen)
		if err != nil {
			if ct == recordHandshake {
				hsStream = append(hsStream, data[c.pos:]...)
			}
			break
		}
		if ct == recordHandshake {
			hsStream = append(hsStream, rec...)
		} else if len(hsStream) == 0 {
			return nil, fmt.Errorf("tls: not a handshake record (type %d)", ct)
		} else {
			// Stop after handshake records (e.g. ChangeCipherSpec / AppData).
			break
		}
	}
	hc := &cursor{b: hsStream}
	firstType := -1
	for len(hc.b)-hc.pos >= 4 {
		htype, err := hc.u8()
		if err != nil {
			break
		}
		if firstType == -1 {
			firstType = htype
		}
		hlen, err := hc.u24()
		if err != nil {
			break
		}
		body, err := hc.bytes(hlen)
		if err != nil {
			if htype == wantType {
				return hsStream[hc.pos:], nil
			}
			break
		}
		if htype == wantType {
			return body, nil
		}
	}
	if firstType >= 0 {
		return nil, fmt.Errorf("tls: handshake type %d not found (first was %d)", wantType, firstType)
	}
	return nil, fmt.Errorf("tls: no handshake message found")
}

// ParseCertificate parses a TLS Certificate handshake message from a single
// record or a full server handshake stream (e.g., ServerHello + Certificate)
// and returns the leaf certificate's details plus any security warnings.
func ParseCertificate(data []byte) (*CertInfo, error) {
	body, err := findHandshakeMessage(data, handshakeCertificate)
	if err != nil {
		return nil, err
	}
	c := &cursor{b: body}
	// certificate_list length (3 bytes), then for each: cert length (3) + DER.
	if _, err := c.u24(); err != nil {
		return nil, err
	}
	certLen, err := c.u24()
	if err != nil {
		return nil, err
	}
	der, err := c.bytes(certLen)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("tls: parse leaf cert: %w", err)
	}

	info := &CertInfo{
		Subject:       cert.Subject.String(),
		Issuer:        cert.Issuer.String(),
		DNSNames:      cert.DNSNames,
		NotBefore:     cert.NotBefore,
		NotAfter:      cert.NotAfter,
		SelfSigned:    cert.Subject.String() == cert.Issuer.String(),
		SignatureAlgo: cert.SignatureAlgorithm.String(),
	}
	now := time.Now()
	info.Expired = now.After(cert.NotAfter) || now.Before(cert.NotBefore)
	info.PublicKeyBits = publicKeyBits(cert)

	if info.Expired {
		info.Warnings = append(info.Warnings, "certificate expired or not yet valid")
	}
	if info.SelfSigned {
		info.Warnings = append(info.Warnings, "self-signed certificate")
	}
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if info.PublicKeyBits > 0 && info.PublicKeyBits < 2048 {
			info.Warnings = append(info.Warnings, fmt.Sprintf("weak public key (%d bits)", info.PublicKeyBits))
		}
	case *ecdsa.PublicKey:
		if info.PublicKeyBits > 0 && info.PublicKeyBits < 256 {
			info.Warnings = append(info.Warnings, fmt.Sprintf("weak public key (%d bits)", info.PublicKeyBits))
		}
	}
	switch cert.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		info.Warnings = append(info.Warnings, "weak signature algorithm: "+cert.SignatureAlgorithm.String())
	}
	return info, nil
}

func publicKeyBits(cert *x509.Certificate) int {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return pub.N.BitLen()
	case *ecdsa.PublicKey:
		if pub.Curve != nil {
			return pub.Curve.Params().BitSize
		}
	}
	return 0
}

// ParseServerHello parses a ServerHello from a TLS handshake record.
func ParseServerHello(data []byte) (*ServerHello, error) {
	htype, body, err := handshakeBody(data)
	if err != nil {
		return nil, err
	}
	if htype != handshakeServer {
		return nil, fmt.Errorf("tls: not a ServerHello (handshake type %d)", htype)
	}
	c := &cursor{b: body}
	sh := &ServerHello{}
	if sh.LegacyVersion, err = c.u16(); err != nil {
		return nil, err
	}
	rnd, err := c.bytes(32)
	if err != nil {
		return nil, err
	}
	sh.Random = append([]byte(nil), rnd...)
	sidLen, err := c.u8()
	if err != nil {
		return nil, err
	}
	if _, err = c.bytes(sidLen); err != nil {
		return nil, err
	}
	if sh.SelectedCipher, err = c.u16(); err != nil {
		return nil, err
	}
	if _, err = c.u8(); err != nil { // compression method
		return sh, nil
	}
	// Extensions: look for supported_versions (TLS 1.3 negotiation).
	extTotal, err := c.u16()
	if err != nil {
		return sh, nil
	}
	extRaw, err := c.bytes(extTotal)
	if err != nil {
		extRaw = c.b[c.pos:]
	}
	ec := &cursor{b: extRaw}
	for ec.pos+4 <= len(ec.b) {
		etype, e1 := ec.u16()
		elen, e2 := ec.u16()
		if e1 != nil || e2 != nil {
			break
		}
		edata, e3 := ec.bytes(elen)
		if e3 != nil {
			break
		}
		if etype == extSupportedVersions && len(edata) >= 2 {
			sh.SelectedVersion = int(edata[0])<<8 | int(edata[1])
		}
	}
	return sh, nil
}

// isGREASE reports whether a 16-bit value is a GREASE value (RFC 8701).
func isGREASE(v int) bool {
	b0 := v & 0xff
	b1 := (v >> 8) & 0xff
	return b0 == b1 && (b0&0x0f) == 0x0a
}

func filterGREASE(in []int) []int {
	out := make([]int, 0, len(in))
	for _, v := range in {
		if !isGREASE(v) {
			out = append(out, v)
		}
	}
	return out
}

func joinDash(vals []int) string {
	s := make([]string, len(vals))
	for i, v := range vals {
		s[i] = strconv.Itoa(v)
	}
	return strings.Join(s, "-")
}

// JA3String builds the raw JA3 string (Salesforce definition):
// SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats
func (ch *ClientHello) JA3String() string {
	return strings.Join([]string{
		strconv.Itoa(ch.LegacyVersion),
		joinDash(filterGREASE(ch.CipherSuites)),
		joinDash(filterGREASE(ch.Extensions)),
		joinDash(filterGREASE(ch.SupportedGroups)),
		joinDash(ch.ECPointFormats),
	}, ",")
}

// JA3 returns the MD5 hex digest of the JA3 string.
func (ch *ClientHello) JA3() string {
	sum := md5.Sum([]byte(ch.JA3String()))
	return hex.EncodeToString(sum[:])
}

// JA4 returns the JA4 ClientHello fingerprint (TCP transport) per the FoxIO
// specification: ja4_a "_" ja4_b "_" ja4_c.
func (ch *ClientHello) JA4() string {
	a := ch.ja4a("t")
	b := ch.ja4b()
	c := ch.ja4c()
	return a + "_" + b + "_" + c
}

func (ch *ClientHello) ja4a(transport string) string {
	ver := ch.effectiveVersion()
	verStr := ja4Version(ver)
	sniFlag := "i"
	if ch.SNI != "" {
		sniFlag = "d"
	}
	nCiphers := len(filterGREASE(ch.CipherSuites))
	nExts := len(filterGREASE(ch.Extensions))
	alpn := ja4ALPN(ch.ALPN)
	return fmt.Sprintf("%s%s%s%02d%02d%s", transport, verStr, sniFlag, cap2(nCiphers), cap2(nExts), alpn)
}

func (ch *ClientHello) ja4b() string {
	ciphers := filterGREASE(ch.CipherSuites)
	sorted := append([]int(nil), ciphers...)
	sort.Ints(sorted)
	return sha12(hexCSV(sorted))
}

func (ch *ClientHello) ja4c() string {
	// Extensions excluding GREASE, SNI (0x0000) and ALPN (0x0010), sorted.
	var exts []int
	for _, e := range filterGREASE(ch.Extensions) {
		if e == extServerName || e == extALPN {
			continue
		}
		exts = append(exts, e)
	}
	sort.Ints(exts)
	// Signature algorithms in original order (GREASE removed), not sorted.
	sigs := filterGREASE(ch.SignatureAlgos)
	if len(exts) == 0 && len(sigs) == 0 {
		return "000000000000"
	}
	payload := hexCSV(exts)
	if len(sigs) > 0 {
		payload += "_" + hexCSV(sigs)
	}
	return sha12(payload)
}

func (ch *ClientHello) effectiveVersion() int {
	max := 0
	for _, v := range filterGREASE(ch.SupportedVersions) {
		if v > max {
			max = v
		}
	}
	if max != 0 {
		return max
	}
	return ch.LegacyVersion
}

func ja4Version(v int) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	default:
		return "00"
	}
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func ja4ALPN(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}
	first := alpn[0]
	a, b := first[0], first[len(first)-1]
	if isASCIIAlnum(a) && isASCIIAlnum(b) {
		return string([]byte{a, b})
	}
	// FoxIO JA4 spec: if first or last byte is non-alphanumeric, use first/last
	// hex nibble of the first ALPN value.
	hexStr := fmt.Sprintf("%x", first)
	return string([]byte{hexStr[0], hexStr[len(hexStr)-1]})
}

func cap2(n int) int {
	if n > 99 {
		return 99
	}
	return n
}

// hexCSV joins values as 4-hex-digit lowercase, comma-separated.
func hexCSV(vals []int) string {
	s := make([]string, len(vals))
	for i, v := range vals {
		s[i] = fmt.Sprintf("%04x", v)
	}
	return strings.Join(s, ",")
}

func sha12(s string) string {
	if s == "" {
		return "000000000000"
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

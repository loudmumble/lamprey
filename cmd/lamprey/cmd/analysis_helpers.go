package cmd

import (
	"strings"

	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/dns"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/tls"
)

func isDNSPort(p int) bool { return p == 53 }

// collectDNSThreats parses DNS over UDP/53 and TCP/53 and runs tunneling/DGA
// heuristics, returning report items.
func collectDNSThreats(packets []*capture.ParsedPacket) []reporter.SummaryItem {
	det := dns.NewDetector()
	var items []reporter.SummaryItem
	for _, p := range packets {
		src, dst, ok := p.L4Ports()
		if !ok || (!isDNSPort(src) && !isDNSPort(dst)) || len(p.Payload) == 0 {
			continue
		}
		payload := p.Payload
		if p.TCP != nil && len(payload) > 2 {
			payload = payload[2:] // strip TCP/DNS 2-byte length prefix
		}
		msg, err := dns.Parse(payload)
		if err != nil || msg == nil {
			continue
		}
		for _, f := range det.Inspect(msg) {
			items = append(items, f)
		}
	}
	return items
}

// tlsFingerprint is a reportable TLS handshake observation.
type tlsFingerprint struct {
	SrcIP, DstIP string
	SNI          string
	JA3          string
	JA4          string
	Version      string
	ALPN         []string
}

func (f tlsFingerprint) Summary() map[string]interface{} {
	return map[string]interface{}{
		"src_ip":  f.SrcIP,
		"dst_ip":  f.DstIP,
		"sni":     f.SNI,
		"ja3":     f.JA3,
		"ja4":     f.JA4,
		"version": f.Version,
		"alpn":    strings.Join(f.ALPN, ","),
	}
}

func tlsVersionName(v int) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	default:
		return "unknown"
	}
}

func fingerprintFrom(ch *tls.ClientHello, srcIP, dstIP string) tlsFingerprint {
	ver := ch.LegacyVersion
	for _, sv := range ch.SupportedVersions {
		if sv > ver && sv <= 0x0304 {
			ver = sv
		}
	}
	return tlsFingerprint{
		SrcIP: srcIP, DstIP: dstIP, SNI: ch.SNI,
		JA3: ch.JA3(), JA4: ch.JA4(),
		Version: tlsVersionName(ver), ALPN: ch.ALPN,
	}
}

// collectTLS fingerprints TLS ClientHellos. When streams are provided
// (reassembly enabled), they are preferred since handshakes may span segments.
func collectTLS(packets []*capture.ParsedPacket, streams []*reassembly.ReassembledStream) []reporter.SummaryItem {
	var items []reporter.SummaryItem
	seen := map[string]bool{}

	add := func(ch *tls.ClientHello, src, dst string) {
		fp := fingerprintFrom(ch, src, dst)
		key := src + "|" + dst + "|" + fp.JA3
		if seen[key] {
			return
		}
		seen[key] = true
		items = append(items, fp)
	}

	for _, s := range streams {
		if len(s.Data) == 0 || !tls.IsHandshake(s.Data) {
			continue
		}
		if ch, err := tls.ParseClientHello(s.Data); err == nil {
			add(ch, s.SrcIP, s.DstIP)
		}
	}
	for _, p := range packets {
		if len(p.Payload) == 0 || !tls.IsHandshake(p.Payload) {
			continue
		}
		ch, err := tls.ParseClientHello(p.Payload)
		if err != nil {
			continue
		}
		src, dst := "", ""
		if p.IP != nil {
			src, dst = p.IP.SrcIP, p.IP.DstIP
		}
		add(ch, src, dst)
	}
	return items
}

// collectIDS scans payloads (or reassembled streams) for IDS signature matches.
func collectIDS(sc *scanner.Scanner, packets []*capture.ParsedPacket, streams []*reassembly.ReassembledStream) []reporter.SummaryItem {
	var items []reporter.SummaryItem
	if len(streams) > 0 {
		for _, s := range streams {
			for _, f := range sc.ScanPayload(s.Data) {
				f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
				ff := f
				items = append(items, &ff)
			}
		}
	}
	for _, p := range packets {
		if len(p.Payload) == 0 {
			continue
		}
		// When streams cover TCP, only scan non-TCP packets here to avoid dupes.
		if len(streams) > 0 && p.TCP != nil {
			continue
		}
		for _, f := range sc.ScanPayload(p.Payload) {
			if p.IP != nil {
				f.SrcIP, f.DstIP = p.IP.SrcIP, p.IP.DstIP
			}
			ff := f
			items = append(items, &ff)
		}
	}
	return items
}

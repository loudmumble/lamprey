package mcp

import (
	"os"

	"github.com/loudmumble/lamprey/pkg/dns"
	"github.com/loudmumble/lamprey/pkg/flow"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/tls"
)

func pcapArg(arguments map[string]interface{}) (string, bool) {
	p, _ := arguments["pcap_file"].(string)
	return p, p != ""
}

func tlsVersionName(ch *tls.ClientHello) string {
	ver := ch.LegacyVersion
	for _, sv := range ch.SupportedVersions {
		if sv > ver && sv <= 0x0304 {
			ver = sv
		}
	}
	switch ver {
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

func runDNS(arguments map[string]interface{}) (string, error) {
	path, ok := pcapArg(arguments)
	if !ok {
		return toJSON(map[string]interface{}{"error": "pcap_file is required"})
	}
	packets, err := loadPackets(path)
	if err != nil {
		return toJSON(map[string]interface{}{"error": err.Error()})
	}
	det := dns.NewDetector()
	findings := make([]map[string]interface{}, 0)
	seenDoH := map[string]bool{}
	addDoH := func(f *dns.Finding) {
		key := string(f.Type) + "|" + f.Domain
		if !seenDoH[key] {
			seenDoH[key] = true
			findings = append(findings, f.Summary())
		}
	}
	for _, p := range packets {
		src, dst, ok := p.L4Ports()
		if ok && dst == 443 && p.IP != nil {
			if f, matched := dns.CheckDoH(p.IP.DstIP, dst, ""); matched {
				addDoH(f)
			}
		}
		if len(p.Payload) > 0 && tls.IsHandshake(p.Payload) && p.IP != nil {
			if ch, err := tls.ParseClientHello(p.Payload); err == nil {
				if f, matched := dns.CheckDoH(p.IP.DstIP, dst, ch.SNI); matched {
					addDoH(f)
				}
			}
		}
		if !ok || (src != 53 && dst != 53) || len(p.Payload) == 0 {
			continue
		}
		payload := p.Payload
		if p.TCP != nil && len(payload) > 2 {
			payload = payload[2:]
		}
		msg, err := dns.Parse(payload)
		if err != nil {
			continue
		}
		for _, f := range det.Inspect(msg) {
			findings = append(findings, f.Summary())
		}
	}
	// ClientHellos spanning several TCP segments only parse on the reassembled
	// stream; check their SNI for DoH resolvers too.
	re := reassembly.New()
	re.AddMany(packets)
	for _, s := range re.Streams() {
		if !tls.IsHandshake(s.Data) {
			continue
		}
		if ch, err := tls.ParseClientHello(s.Data); err == nil {
			if f, matched := dns.CheckDoH(s.DstIP, s.DstPort, ch.SNI); matched {
				addDoH(f)
			}
		}
	}
	return toJSON(map[string]interface{}{"status": "completed", "findings": findings, "total": len(findings)})
}

func runTLS(arguments map[string]interface{}) (string, error) {
	path, ok := pcapArg(arguments)
	if !ok {
		return toJSON(map[string]interface{}{"error": "pcap_file is required"})
	}
	packets, err := loadPackets(path)
	if err != nil {
		return toJSON(map[string]interface{}{"error": err.Error()})
	}
	re := reassembly.New()
	re.AddMany(packets)
	streams := re.Streams()

	out := make([]map[string]interface{}, 0)
	certs := make([]map[string]interface{}, 0)
	seen := map[string]bool{}
	addCH := func(ch *tls.ClientHello, src, dst string) {
		ja3 := ch.JA3()
		key := src + "|" + dst + "|" + ja3
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, map[string]interface{}{
			"src_ip": src, "dst_ip": dst, "sni": ch.SNI,
			"version": tlsVersionName(ch),
			"alpn": ch.ALPN, "ja3": ja3, "ja4": ch.JA4(),
		})
	}
	for _, s := range streams {
		if tls.IsHandshake(s.Data) {
			if ch, err := tls.ParseClientHello(s.Data); err == nil {
				addCH(ch, s.SrcIP, s.DstIP)
			}
			if ci, err := tls.ParseCertificate(s.Data); err == nil {
				certs = append(certs, map[string]interface{}{
					"src_ip": s.SrcIP, "dst_ip": s.DstIP,
					"subject": ci.Subject, "issuer": ci.Issuer,
					"expired": ci.Expired, "self_signed": ci.SelfSigned,
					"key_bits": ci.PublicKeyBits, "warnings": ci.Warnings,
				})
			}
		}
	}
	for _, p := range packets {
		if len(p.Payload) > 0 && tls.IsHandshake(p.Payload) {
			if ch, err := tls.ParseClientHello(p.Payload); err == nil && p.IP != nil {
				addCH(ch, p.IP.SrcIP, p.IP.DstIP)
			}
		}
	}
	return toJSON(map[string]interface{}{
		"status": "completed", "handshakes": out, "certificates": certs, "total": len(out),
	})
}

func runScan(arguments map[string]interface{}) (string, error) {
	path, ok := pcapArg(arguments)
	if !ok {
		return toJSON(map[string]interface{}{"error": "pcap_file is required"})
	}
	packets, err := loadPackets(path)
	if err != nil {
		return toJSON(map[string]interface{}{"error": err.Error()})
	}
	sc := scanner.NewScanner().WithDefaults()
	if rulesPath, _ := arguments["rules_file"].(string); rulesPath != "" {
		safeRules, err := validateInputPath(rulesPath)
		if err != nil {
			return toJSON(map[string]interface{}{"error": err.Error()})
		}
		data, err := os.ReadFile(safeRules)
		if err != nil {
			return toJSON(map[string]interface{}{"error": err.Error()})
		}
		if _, err := sc.LoadRulesAuto(safeRules, data); err != nil {
			return toJSON(map[string]interface{}{"error": err.Error()})
		}
	}
	re := reassembly.New()
	re.AddMany(packets)

	matches := make([]map[string]interface{}, 0)
	for _, s := range re.Streams() {
		for _, f := range sc.ScanPayload(s.Data) {
			matches = append(matches, map[string]interface{}{
				"signature": f.SignatureName, "severity": f.Severity,
				"offset": f.Offset, "src_ip": s.SrcIP, "dst_ip": s.DstIP,
			})
		}
	}
	for _, p := range packets {
		if p.TCP != nil || len(p.Payload) == 0 {
			continue
		}
		for _, f := range sc.ScanPayload(p.Payload) {
			m := map[string]interface{}{"signature": f.SignatureName, "severity": f.Severity, "offset": f.Offset}
			if p.IP != nil {
				m["src_ip"], m["dst_ip"] = p.IP.SrcIP, p.IP.DstIP
			}
			matches = append(matches, m)
		}
	}
	return toJSON(map[string]interface{}{
		"status": "completed", "signatures": sc.Count(), "matches": matches, "total": len(matches),
	})
}

func runFlows(arguments map[string]interface{}) (string, error) {
	path, ok := pcapArg(arguments)
	if !ok {
		return toJSON(map[string]interface{}{"error": "pcap_file is required"})
	}
	packets, err := loadPackets(path)
	if err != nil {
		return toJSON(map[string]interface{}{"error": err.Error()})
	}
	tr := flow.NewTracker()
	tr.AddMany(packets)
	flows := make([]map[string]interface{}, 0)
	for _, f := range tr.Flows() {
		flows = append(flows, f.Summary())
	}
	return toJSON(map[string]interface{}{"status": "completed", "flows": flows, "total": len(flows)})
}

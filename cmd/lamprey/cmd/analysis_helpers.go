package cmd

import (
	"fmt"
	"strings"

	"sort"

	"github.com/loudmumble/lamprey/pkg/alert"
	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/carve"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/dns"
	"github.com/loudmumble/lamprey/pkg/fingerprint"
	"github.com/loudmumble/lamprey/pkg/flow"
	"github.com/loudmumble/lamprey/pkg/geoip"
	"github.com/loudmumble/lamprey/pkg/httpx"
	"github.com/loudmumble/lamprey/pkg/ioc"
	"github.com/loudmumble/lamprey/pkg/mlanomaly"
	"github.com/loudmumble/lamprey/pkg/oui"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/reporter"
	"github.com/loudmumble/lamprey/pkg/scanner"
	"github.com/loudmumble/lamprey/pkg/target"
	"github.com/loudmumble/lamprey/pkg/tls"
)

func isDNSPort(p int) bool { return p == 53 }

// collectDNSThreats parses DNS over UDP/53 and TCP/53 and runs tunneling/DGA
// heuristics, returning report items.
// collectDoH flags TLS/HTTPS flows targeting known public DNS-over-HTTPS resolvers.
func collectDoH(tlsItems []reporter.SummaryItem, packets []*capture.ParsedPacket) []reporter.SummaryItem {
	var items []reporter.SummaryItem
	seen := map[string]bool{}
	add := func(f *dns.Finding) {
		key := string(f.Type) + "|" + f.Domain
		if !seen[key] {
			seen[key] = true
			items = append(items, f)
		}
	}
	for _, ti := range tlsItems {
		s := ti.Summary()
		dstIP, _ := s["dst_ip"].(string)
		sni, _ := s["sni"].(string)
		if f, ok := dns.CheckDoH(dstIP, 443, sni); ok {
			add(f)
		}
	}
	for _, p := range packets {
		if p.IP == nil {
			continue
		}
		if _, dp, ok := p.L4Ports(); ok && dp == 443 {
			if f, ok := dns.CheckDoH(p.IP.DstIP, dp, ""); ok {
				add(f)
			}
		}
	}
	return items
}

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

// collectFlows builds bidirectional conversation records.
func collectFlows(packets []*capture.ParsedPacket) []reporter.SummaryItem {
	tr := flow.NewTracker()
	tr.AddMany(packets)
	var items []reporter.SummaryItem
	for _, f := range tr.Flows() {
		items = append(items, f)
	}
	return items
}

// collectIOC matches host IPs, DNS query names, passive-DNS IPs, and TLS
// JA3/JA4 fingerprints against an IOC database.
func collectIOC(db *ioc.DB, packets []*capture.ParsedPacket, tlsItems []reporter.SummaryItem) []reporter.SummaryItem {
	var items []reporter.SummaryItem
	seen := map[string]bool{}
	add := func(m ioc.Match) {
		key := string(m.Type) + "|" + m.Indicator
		if !seen[key] {
			seen[key] = true
			items = append(items, m)
		}
	}
	for _, ti := range tlsItems {
		s := ti.Summary()
		if ja3, ok := s["ja3"].(string); ok && ja3 != "" {
			if m, ok := db.MatchJA3(ja3); ok {
				add(m)
			}
		}
		if ja4, ok := s["ja4"].(string); ok && ja4 != "" {
			if m, ok := db.MatchJA4(ja4); ok {
				add(m)
			}
		}
	}
	for _, p := range packets {
		if p.IP != nil {
			if m, ok := db.MatchIP(p.IP.SrcIP); ok {
				add(m)
			}
			if m, ok := db.MatchIP(p.IP.DstIP); ok {
				add(m)
			}
		}
		// DNS query names
		src, dst, ok := p.L4Ports()
		if ok && (src == 53 || dst == 53) && len(p.Payload) > 0 {
			payload := p.Payload
			if p.TCP != nil && len(payload) > 2 {
				payload = payload[2:]
			}
			if msg, err := dns.Parse(payload); err == nil {
				for _, q := range msg.Questions {
					if m, ok := db.MatchDomain(q.Name); ok {
						add(m)
					}
				}
				// Match IPs the query resolved to (passive-DNS IOC).
				for _, ip := range msg.ResolvedIPs() {
					if m, ok := db.MatchIP(ip); ok {
						add(m)
					}
				}
			}
		}
	}
	return items
}

// hostEnrichment is a reportable per-host enrichment row.
type hostEnrichment struct {
	IP           string
	MAC          string
	Vendor       string
	Country      string
	ASN          string
	OS           string
	OSConfidence float64
}

func (h hostEnrichment) Summary() map[string]interface{} {
	return map[string]interface{}{
		"ip":      h.IP,
		"mac":     h.MAC,
		"vendor":  h.Vendor,
		"country": h.Country,
		"asn":     h.ASN,
		"os":      h.OS,
	}
}

// collectEnrichment derives per-host vendor (OUI), geolocation (if a DB is
// loaded), and passive OS fingerprint (from the first SYN seen).
func collectEnrichment(packets []*capture.ParsedPacket, geo *geoip.DB) []reporter.SummaryItem {
	type acc struct {
		mac string
		fp  *fingerprint.Result
	}
	hosts := map[string]*acc{}
	order := []string{}
	for _, p := range packets {
		if p.IP == nil {
			continue
		}
		a := hosts[p.IP.SrcIP]
		if a == nil {
			a = &acc{}
			hosts[p.IP.SrcIP] = a
			order = append(order, p.IP.SrcIP)
		}
		if a.mac == "" && p.Ethernet != nil {
			a.mac = p.Ethernet.SrcMAC
		}
		if a.fp == nil && p.TCP != nil {
			a.fp = fingerprint.FromSYN(p.TCP, p.IP.TTL)
		}
	}

	var items []reporter.SummaryItem
	for _, ip := range order {
		a := hosts[ip]
		e := hostEnrichment{IP: ip, MAC: a.mac}
		if a.mac != "" {
			e.Vendor = oui.Describe(a.mac)
		}
		if a.fp != nil {
			e.OS = a.fp.OS
			e.OSConfidence = a.fp.Confidence
		}
		if geo != nil && geo.Count() > 0 {
			if loc, ok := geo.Lookup(ip); ok {
				e.Country = loc.Country
				e.ASN = loc.ASN
			}
		}
		items = append(items, e)
	}
	return items
}

// alertCategories maps report section titles to alert categories.
var alertCategories = map[string]string{
	"Credential Detections": "credential",
	"Anomalies":             "anomaly",
	"DNS Threats":           "dns",
	"IDS Signature Matches": "ids",
	"IOC Matches":           "ioc",
	"ML Anomalies":          "ml_anomaly",
	"TLS Certificates":      "tls_cert",
}

func asString(v interface{}) string {
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%v", v)
}

// alertsFromReport synthesizes alert events from the finding-bearing sections of
// a built report.
func alertsFromReport(report *reporter.TrafficReport) []alert.Event {
	var events []alert.Event
	for _, s := range report.Sections {
		cat, ok := alertCategories[s.Title]
		if !ok {
			continue
		}
		for _, row := range s.Data {
			ev := alert.Event{
				Category: cat,
				Severity: firstNonEmpty(asString(row["severity"]), "info"),
				Fields:   map[string]string{},
			}
			ev.Name = firstNonEmpty(asString(row["signature"]), asString(row["type"]),
				asString(row["domain"]), asString(row["indicator"]), s.Title)
			ev.Message = firstNonEmpty(asString(row["description"]), asString(row["reason"]), ev.Name)
			ev.Src = firstNonEmpty(asString(row["src_ip"]), asString(row["src"]))
			ev.Dst = firstNonEmpty(asString(row["dst_ip"]), asString(row["dst"]))
			for k, v := range row {
				switch k {
				case "severity", "src_ip", "dst_ip", "src", "dst", "description":
					continue
				}
				ev.Fields[k] = asString(v)
			}
			events = append(events, ev)
		}
	}
	return events
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// carveFromStreams extracts HTTP artifacts from reassembled streams into dir.
func carveFromStreams(streams []*reassembly.ReassembledStream, dir string) ([]string, error) {
	var all []carve.File
	for _, s := range streams {
		all = append(all, carve.CarveHTTP(s.Data, 0)...)
	}
	return carve.WriteFiles(dir, all)
}

// httpTxn is a reportable HTTP transaction.
type httpTxn struct{ m map[string]interface{} }

func (h httpTxn) Summary() map[string]interface{} { return h.m }

// collectHTTP parses HTTP from reassembled streams. It returns transaction rows
// and, for bodies that were de-chunked/decompressed, extra credential and IDS
// findings (recall the raw-stream scan would miss). det/sc may be nil to skip
// the respective scan.
func collectHTTP(streams []*reassembly.ReassembledStream, det *detector.CredentialDetector, sc *scanner.Scanner) (txns, creds, ids []reporter.SummaryItem) {
	for _, s := range streams {
		for _, m := range httpx.Parse(s.Data) {
			txns = append(txns, httpTxn{m.Summary(s.SrcIP, s.DstIP)})
			if !m.Decoded || len(m.Body) == 0 {
				continue // raw-stream scan already covered un-encoded bodies
			}
			if det != nil {
				for _, f := range det.ScanPayload(m.Body) {
					f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
					creds = append(creds, f)
				}
			}
			if sc != nil {
				for _, f := range sc.ScanPayload(m.Body) {
					f.SrcIP, f.DstIP = s.SrcIP, s.DstIP
					ff := f
					ids = append(ids, &ff)
				}
			}
		}
	}
	return txns, creds, ids
}

// tlsCertInfo is a reportable certificate observation.
type tlsCertInfo struct{ m map[string]interface{} }

func (c tlsCertInfo) Summary() map[string]interface{} { return c.m }

// collectTLSCerts parses TLS Certificate messages from streams and reports leaf
// cert details plus any security warnings.
func collectTLSCerts(streams []*reassembly.ReassembledStream) []reporter.SummaryItem {
	var items []reporter.SummaryItem
	for _, s := range streams {
		if !tls.IsHandshake(s.Data) {
			continue
		}
		info, err := tls.ParseCertificate(s.Data)
		if err != nil {
			continue
		}
		items = append(items, tlsCertInfo{map[string]interface{}{
			"src_ip": s.SrcIP, "dst_ip": s.DstIP,
			"subject": info.Subject, "issuer": info.Issuer,
			"expired": info.Expired, "self_signed": info.SelfSigned,
			"key_bits": info.PublicKeyBits, "warnings": strings.Join(info.Warnings, "; "),
		}})
	}
	return items
}

// rollup is a top-N analytic row.
type rollup struct{ m map[string]interface{} }

func (r rollup) Summary() map[string]interface{} { return r.m }

// collectRollups produces top-N summaries: talkers (by bytes), destination
// ports, and protocols.
func collectRollups(packets []*capture.ParsedPacket, dissections []map[string]interface{}) []reporter.SummaryItem {
	bytesByIP := map[string]int{}
	portCount := map[int]int{}
	protoCount := map[string]int{}
	for _, p := range packets {
		if p.IP != nil {
			bytesByIP[p.IP.SrcIP] += len(p.RawData)
		}
		if _, dp, ok := p.L4Ports(); ok {
			portCount[dp]++
		}
	}
	for _, d := range dissections {
		if proto, ok := d["protocol"].(string); ok {
			protoCount[proto]++
		}
	}
	var items []reporter.SummaryItem
	for _, kv := range topIntByString(bytesByIP, 5) {
		items = append(items, rollup{map[string]interface{}{"metric": "top_talker", "key": kv.k, "value": kv.v}})
	}
	for _, kv := range topIntByInt(portCount, 5) {
		items = append(items, rollup{map[string]interface{}{"metric": "top_dst_port", "key": kv.k, "value": kv.v}})
	}
	for _, kv := range topIntByString(protoCount, 5) {
		items = append(items, rollup{map[string]interface{}{"metric": "top_protocol", "key": kv.k, "value": kv.v}})
	}
	return items
}

type skv struct {
	k string
	v int
}
type ikv struct {
	k int
	v int
}

func topIntByString(m map[string]int, n int) []skv {
	s := make([]skv, 0, len(m))
	for k, v := range m {
		s = append(s, skv{k, v})
	}
	sort.Slice(s, func(i, j int) bool {
		if s[i].v != s[j].v {
			return s[i].v > s[j].v
		}
		return s[i].k < s[j].k
	})
	if len(s) > n {
		s = s[:n]
	}
	return s
}

func topIntByInt(m map[int]int, n int) []ikv {
	s := make([]ikv, 0, len(m))
	for k, v := range m {
		s = append(s, ikv{k, v})
	}
	sort.Slice(s, func(i, j int) bool {
		if s[i].v != s[j].v {
			return s[i].v > s[j].v
		}
		return s[i].k < s[j].k
	})
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// mlRow is a reportable ML-anomaly finding.
type mlRow struct{ m map[string]interface{} }

func (r mlRow) Summary() map[string]interface{} { return r.m }

// collectMLAnomalies builds per-flow feature vectors and scores them with an
// Isolation Forest, returning the top-N most anomalous flows.
func collectMLAnomalies(packets []*capture.ParsedPacket, topN int) []reporter.SummaryItem {
	tr := flow.NewTracker()
	tr.AddMany(packets)
	return collectMLAnomaliesFromFlows(tr.Flows(), topN)
}

func collectMLAnomaliesFromFlows(flows []*flow.Flow, topN int) []reporter.SummaryItem {
	if len(flows) < 8 { // too few samples for meaningful unsupervised scoring
		return nil
	}
	data := make([][]float64, len(flows))
	for i, f := range flows {
		data[i] = []float64{
			float64(f.TxBytes), float64(f.RxBytes),
			float64(f.Packets()), f.Duration(), float64(f.DstPort),
		}
	}
	var items []reporter.SummaryItem
	for _, s := range mlanomaly.TopAnomalies(data, topN, 1337) {
		if s.Score < 0.5 {
			continue // only report genuinely anomalous flows
		}
		f := flows[s.Index]
		sev := "low"
		if s.Score >= 0.7 {
			sev = "high"
		} else if s.Score >= 0.6 {
			sev = "medium"
		}
		items = append(items, mlRow{map[string]interface{}{
			"flow":     fmt.Sprintf("%s:%d->%s:%d", f.SrcIP, f.SrcPort, f.DstIP, f.DstPort),
			"proto":    f.Proto,
			"bytes":    f.Bytes(),
			"packets":  f.Packets(),
			"score":    float64(int(s.Score*1000)) / 1000.0,
			"severity": sev,
		}})
	}
	return items
}

func buildSessionPayload(packetCount, findingsCount, sectionsCount int, hosts []*target.HostProfile, tlsItems []reporter.SummaryItem) map[string]interface{} {
	hostSet := map[string]bool{}
	portSet := map[string]bool{}
	for _, h := range hosts {
		hostSet[h.IP] = true
		for p := range h.Services {
			portSet[fmt.Sprintf("%s:%d", h.IP, p)] = true
		}
	}
	ja3Set := map[string]bool{}
	ja4Set := map[string]bool{}
	for _, ti := range tlsItems {
		s := ti.Summary()
		if v, ok := s["ja3"].(string); ok && v != "" {
			ja3Set[v] = true
		}
		if v, ok := s["ja4"].(string); ok && v != "" {
			ja4Set[v] = true
		}
	}
	toSorted := func(m map[string]bool) []string {
		out := make([]string, 0, len(m))
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	return map[string]interface{}{
		"packets":    packetCount,
		"findings":   findingsCount,
		"sections":   sectionsCount,
		"hosts":      toSorted(hostSet),
		"open_ports": toSorted(portSet),
		"ja3":        toSorted(ja3Set),
		"ja4":        toSorted(ja4Set),
	}
}

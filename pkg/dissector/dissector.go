// Package dissector identifies application-layer protocols from TCP/UDP payload
// content, extracts metadata, and produces structured protocol annotations.
package dissector

import (
	"regexp"
	"strings"
	"sync"

	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/pipeline"
	"github.com/loudmumble/lamprey/pkg/quic"
)

// AppProtocol represents a detected application-layer protocol.
type AppProtocol string

const (
	ProtoHTTP     AppProtocol = "http"
	ProtoHTTPS    AppProtocol = "https"
	ProtoDNS      AppProtocol = "dns"
	ProtoSSH      AppProtocol = "ssh"
	ProtoFTP      AppProtocol = "ftp"
	ProtoSMTP     AppProtocol = "smtp"
	ProtoIMAP     AppProtocol = "imap"
	ProtoPOP3     AppProtocol = "pop3"
	ProtoTelnet   AppProtocol = "telnet"
	ProtoMySQL    AppProtocol = "mysql"
	ProtoPostgres AppProtocol = "postgres"
	ProtoRedis    AppProtocol = "redis"
	ProtoDHCP     AppProtocol = "dhcp"
	ProtoNTP      AppProtocol = "ntp"
	ProtoSNMP     AppProtocol = "snmp"
	ProtoSMB      AppProtocol = "smb"
	ProtoRDP      AppProtocol = "rdp"
	ProtoLDAP     AppProtocol = "ldap"
	ProtoMQTT     AppProtocol = "mqtt"
	ProtoSIP      AppProtocol = "sip"
	ProtoHTTP2    AppProtocol = "http2"
	ProtoQUIC     AppProtocol = "quic"
	ProtoUnknown  AppProtocol = "unknown"
)

// PortMap maps well-known ports to protocols.
var PortMap = map[int]AppProtocol{
	80:   ProtoHTTP,
	443:  ProtoHTTPS,
	53:   ProtoDNS,
	22:   ProtoSSH,
	21:   ProtoFTP,
	25:   ProtoSMTP,
	587:  ProtoSMTP,
	143:  ProtoIMAP,
	993:  ProtoIMAP,
	110:  ProtoPOP3,
	995:  ProtoPOP3,
	23:   ProtoTelnet,
	3306: ProtoMySQL,
	5432: ProtoPostgres,
	6379: ProtoRedis,
	67:   ProtoDHCP,
	68:   ProtoDHCP,
	123:  ProtoNTP,
	161:  ProtoSNMP,
	162:  ProtoSNMP,
	139:  ProtoSMB,
	445:  ProtoSMB,
	3389: ProtoRDP,
	389:  ProtoLDAP,
	636:  ProtoLDAP,
	1883: ProtoMQTT,
	8883: ProtoMQTT,
	5060: ProtoSIP,
	5061: ProtoSIP,
}

// Cleartext protocols that typically carry unencrypted traffic.
var cleartextProtocols = map[AppProtocol]bool{
	ProtoHTTP:   true,
	ProtoFTP:    true,
	ProtoTelnet: true,
	ProtoSMTP:   true,
	ProtoPOP3:   true,
	ProtoIMAP:   true,
	ProtoRedis:  true,
	ProtoHTTP2:  true,
	ProtoSIP:    true,
}

// Compiled payload signature patterns.
var (
	httpRequestRe  = regexp.MustCompile(`^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT)\s+\S+\s+HTTP/`)
	httpResponseRe = regexp.MustCompile(`^HTTP/\d\.\d\s+\d{3}`)
	sshBannerRe    = regexp.MustCompile(`^SSH-\d\.\d`)
	ftpBannerRe    = regexp.MustCompile(`^220[\s-]`)
	smtpBannerRe   = regexp.MustCompile(`(?i)^(220|250|354|EHLO|HELO|MAIL FROM|RCPT TO)`)
	redisCmdRe     = regexp.MustCompile(`^\*\d+\r\n\$\d+\r\n`)
	sipRe          = regexp.MustCompile(`^(INVITE|REGISTER|OPTIONS|BYE|ACK|CANCEL|SUBSCRIBE|NOTIFY)\s+sips?:|^SIP/2\.0`)
	http2Preface   = []byte("PRI * HTTP/2.0\r\n")
	smbSig         = []byte("\xffSMB")  // SMB1
	smb2Sig        = []byte("\xfeSMB")  // SMB2/3
)

// DissectionResult is the result of protocol dissection on a single packet.
type DissectionResult struct {
	Protocol   AppProtocol            `json:"protocol"`
	Confidence float64                `json:"confidence"`
	Method     string                 `json:"method"`
	Metadata   map[string]interface{} `json:"metadata,omitempty"`
	RawHint    string                 `json:"raw_hint,omitempty"`
}

// IsCleartext returns true if the protocol typically carries unencrypted traffic.
func (d *DissectionResult) IsCleartext() bool {
	return cleartextProtocols[d.Protocol]
}

// Summary returns a structured summary map.
func (d *DissectionResult) Summary() map[string]interface{} {
	result := map[string]interface{}{
		"protocol":   string(d.Protocol),
		"confidence": d.Confidence,
		"method":     d.Method,
		"cleartext":  d.IsCleartext(),
	}
	for k, v := range d.Metadata {
		result[k] = v
	}
	return result
}

// ProtocolDissector identifies application-layer protocols from packets.
// It is safe for concurrent Dissect calls.
type ProtocolDissector struct {
	PreferSignature bool
	stats           map[string]int
	mu              sync.Mutex
}

// NewProtocolDissector creates a new dissector.
func NewProtocolDissector(preferSignature bool) *ProtocolDissector {
	return &ProtocolDissector{
		PreferSignature: preferSignature,
		stats:           make(map[string]int),
	}
}

// Dissect identifies the application protocol of a single packet.
func (pd *ProtocolDissector) Dissect(packet *capture.ParsedPacket) *DissectionResult {
	var sigResult *DissectionResult
	if len(packet.Payload) > 0 {
		sigResult = pd.checkSignature(packet.Payload)
	}
	portResult := pd.checkPort(packet)

	var result *DissectionResult
	if sigResult != nil && portResult != nil {
		if pd.PreferSignature {
			result = sigResult
		} else {
			result = portResult
		}
	} else if sigResult != nil {
		result = sigResult
	} else if portResult != nil {
		result = portResult
	} else {
		result = &DissectionResult{
			Protocol:   ProtoUnknown,
			Confidence: 0.0,
			Method:     "none",
		}
	}

	pd.mu.Lock()
	pd.stats[string(result.Protocol)]++
	pd.mu.Unlock()
	return result
}

// DissectManyConcurrent dissects a batch using a worker pool, preserving order.
// Pass workers<=0 to use a default based on CPU count.
func (pd *ProtocolDissector) DissectManyConcurrent(packets []*capture.ParsedPacket, workers int) []*DissectionResult {
	return pipeline.OrderedMap(packets, workers, func(p *capture.ParsedPacket) *DissectionResult {
		return pd.Dissect(p)
	})
}

// DissectMany dissects a batch of packets.
func (pd *ProtocolDissector) DissectMany(packets []*capture.ParsedPacket) []*DissectionResult {
	results := make([]*DissectionResult, len(packets))
	for i, p := range packets {
		results[i] = pd.Dissect(p)
	}
	return results
}

// GetStats returns protocol detection statistics.
func (pd *ProtocolDissector) GetStats() map[string]int {
	pd.mu.Lock()
	defer pd.mu.Unlock()
	result := make(map[string]int)
	for k, v := range pd.stats {
		result[k] = v
	}
	return result
}

// ResetStats clears accumulated statistics.
func (pd *ProtocolDissector) ResetStats() {
	pd.mu.Lock()
	defer pd.mu.Unlock()
	pd.stats = make(map[string]int)
}

func (pd *ProtocolDissector) checkPort(packet *capture.ParsedPacket) *DissectionResult {
	srcPort, dstPort, ok := packet.L4Ports()
	if !ok {
		return nil
	}
	for _, port := range []int{dstPort, srcPort} {
		if proto, ok := PortMap[port]; ok {
			return &DissectionResult{
				Protocol:   proto,
				Confidence: 0.6,
				Method:     "port",
				Metadata:   map[string]interface{}{"matched_port": port},
			}
		}
	}
	return nil
}

func (pd *ProtocolDissector) checkSignature(payload []byte) *DissectionResult {
	if len(payload) == 0 {
		return nil
	}

	payloadStr := string(payload)

	if m := httpRequestRe.FindStringSubmatch(payloadStr); m != nil {
		hint := payloadStr
		if len(hint) > 80 {
			hint = hint[:80]
		}
		return &DissectionResult{
			Protocol:   ProtoHTTP,
			Confidence: 0.95,
			Method:     "signature",
			Metadata:   map[string]interface{}{"http_method": m[1]},
			RawHint:    hint,
		}
	}

	if httpResponseRe.MatchString(payloadStr) {
		hint := payloadStr
		if len(hint) > 80 {
			hint = hint[:80]
		}
		return &DissectionResult{
			Protocol:   ProtoHTTP,
			Confidence: 0.95,
			Method:     "signature",
			Metadata:   map[string]interface{}{"http_direction": "response"},
			RawHint:    hint,
		}
	}

	if sshBannerRe.MatchString(payloadStr) {
		banner := payloadStr
		if idx := strings.Index(banner, "\r\n"); idx >= 0 {
			banner = banner[:idx]
		}
		if len(banner) > 256 {
			banner = banner[:256]
		}
		return &DissectionResult{
			Protocol:   ProtoSSH,
			Confidence: 0.99,
			Method:     "signature",
			Metadata:   map[string]interface{}{"ssh_banner": banner},
		}
	}

	// Check SMTP-specific greetings/commands before generic 220 FTP banners so
	// "220 mail.example.com ESMTP" is not misclassified as FTP.
	if strings.HasPrefix(payloadStr, "220") && strings.Contains(strings.ToUpper(payloadStr), "SMTP") {
		return &DissectionResult{
			Protocol:   ProtoSMTP,
			Confidence: 0.90,
			Method:     "signature",
		}
	}

	if ftpBannerRe.MatchString(payloadStr) {
		return &DissectionResult{
			Protocol:   ProtoFTP,
			Confidence: 0.85,
			Method:     "signature",
		}
	}

	if smtpBannerRe.MatchString(payloadStr) {
		return &DissectionResult{
			Protocol:   ProtoSMTP,
			Confidence: 0.80,
			Method:     "signature",
		}
	}

	if redisCmdRe.MatchString(payloadStr) {
		return &DissectionResult{
			Protocol:   ProtoRedis,
			Confidence: 0.90,
			Method:     "signature",
		}
	}

	if len(payload) >= 7 {
		if qh, ok := quic.ParseLongHeader(payload); ok {
			return &DissectionResult{
				Protocol:   ProtoQUIC,
				Confidence: 0.95,
				Method:     "signature",
				Metadata: map[string]interface{}{
					"quic_version": qh.VersionName(),
					"quic_type":    qh.PacketType,
					"quic_dcid":    qh.DCID,
				},
			}
		}
	}

	if len(payload) >= len(http2Preface) && string(payload[:len(http2Preface)]) == string(http2Preface) {
		return &DissectionResult{Protocol: ProtoHTTP2, Confidence: 0.99, Method: "signature"}
	}

	if sipRe.MatchString(payloadStr) {
		return &DissectionResult{Protocol: ProtoSIP, Confidence: 0.9, Method: "signature"}
	}

	if len(payload) >= 8 {
		// SMB headers: 4-byte server component at offset 4 (NetBIOS framing) or 0.
		for _, off := range []int{0, 4} {
			if len(payload) >= off+4 {
				if string(payload[off:off+4]) == string(smbSig) || string(payload[off:off+4]) == string(smb2Sig) {
					return &DissectionResult{Protocol: ProtoSMB, Confidence: 0.95, Method: "signature"}
				}
			}
		}
	}

	return nil
}

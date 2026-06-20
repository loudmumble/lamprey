package dissector

import (
	"testing"

	"github.com/loudmumble/lamprey/pkg/capture"
)

func udpPkt(srcPort, dstPort int, payload []byte) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		IP:      &capture.IPHeader{Version: 4, SrcIP: "1.1.1.1", DstIP: "2.2.2.2", Protocol: capture.ProtoUDP},
		UDP:     &capture.UDPHeader{SrcPort: srcPort, DstPort: dstPort},
		Payload: payload,
	}
}

func tcpPkt(srcPort, dstPort int, payload []byte) *capture.ParsedPacket {
	return &capture.ParsedPacket{
		IP:      &capture.IPHeader{Version: 4, SrcIP: "1.1.1.1", DstIP: "2.2.2.2", Protocol: capture.ProtoTCP},
		TCP:     &capture.TCPHeader{SrcPort: srcPort, DstPort: dstPort, DataOffset: 5},
		Payload: payload,
	}
}

func TestNewPortMappings(t *testing.T) {
	pd := NewProtocolDissector(false) // prefer port
	cases := []struct {
		port int
		want AppProtocol
	}{
		{67, ProtoDHCP}, {123, ProtoNTP}, {161, ProtoSNMP},
		{445, ProtoSMB}, {3389, ProtoRDP}, {389, ProtoLDAP},
		{1883, ProtoMQTT}, {5060, ProtoSIP},
	}
	for _, c := range cases {
		r := pd.Dissect(udpPkt(40000, c.port, []byte{0x01, 0x02}))
		if r.Protocol != c.want {
			t.Errorf("port %d: got %s want %s", c.port, r.Protocol, c.want)
		}
	}
}

func TestSIPSignature(t *testing.T) {
	pd := NewProtocolDissector(true)
	r := pd.Dissect(tcpPkt(40000, 12345, []byte("INVITE sip:bob@example.com SIP/2.0\r\n")))
	if r.Protocol != ProtoSIP {
		t.Errorf("expected SIP, got %s", r.Protocol)
	}
}

func TestHTTP2Preface(t *testing.T) {
	pd := NewProtocolDissector(true)
	r := pd.Dissect(tcpPkt(40000, 12345, []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")))
	if r.Protocol != ProtoHTTP2 {
		t.Errorf("expected http2, got %s", r.Protocol)
	}
}

func TestSMBSignature(t *testing.T) {
	pd := NewProtocolDissector(true)
	// SMB2 header at offset 0.
	r := pd.Dissect(tcpPkt(40000, 12345, []byte("\xfeSMB\x00\x00\x00\x00")))
	if r.Protocol != ProtoSMB {
		t.Errorf("expected smb, got %s", r.Protocol)
	}
}

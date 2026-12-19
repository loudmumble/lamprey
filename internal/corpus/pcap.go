// Package corpus builds Lamprey's labelled detection corpus: small,
// deterministic captures, each either an attack scenario with the findings it
// must produce or a benign scenario that must produce none at severity low or
// above. The captures are generated in code (not checked-in binaries) so every
// byte is reviewable and the corpus can grow without bloating the repository.
package corpus

import (
	"bytes"
	"encoding/binary"
	"net"
)

// TCP flag bits.
const (
	FIN = 0x01
	SYN = 0x02
	RST = 0x04
	PSH = 0x08
	ACK = 0x10
)

type record struct {
	ts    float64
	frame []byte
}

// Capture accumulates frames and renders them as a classic pcap file.
type Capture struct {
	recs []record
}

// Bytes renders the capture as a little-endian, microsecond pcap.
func (c *Capture) Bytes() []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint32(0xa1b2c3d4))
	_ = binary.Write(&b, binary.LittleEndian, []uint16{2, 4})
	_ = binary.Write(&b, binary.LittleEndian, []uint32{0, 0, 65535, 1})
	for _, r := range c.recs {
		sec := uint32(r.ts)
		usec := uint32((r.ts - float64(sec)) * 1e6)
		_ = binary.Write(&b, binary.LittleEndian, []uint32{sec, usec, uint32(len(r.frame)), uint32(len(r.frame))})
		b.Write(r.frame)
	}
	return b.Bytes()
}

// Len reports the number of frames.
func (c *Capture) Len() int { return len(c.recs) }

// macFor derives a stable locally-administered MAC from an IPv4 address.
func macFor(ip string) []byte {
	v4 := net.ParseIP(ip).To4()
	return []byte{0x02, 0x00, v4[0], v4[1], v4[2], v4[3]}
}

func ether(src, dst []byte, etherType uint16) []byte {
	e := make([]byte, 14)
	copy(e[0:6], dst)
	copy(e[6:12], src)
	binary.BigEndian.PutUint16(e[12:14], etherType)
	return e
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = (s & 0xffff) + (s >> 16)
	}
	return ^uint16(s)
}

func ipv4(src, dst string, proto byte, ttl byte, payload []byte) []byte {
	h := make([]byte, 20)
	h[0] = 0x45
	binary.BigEndian.PutUint16(h[2:4], uint16(20+len(payload)))
	h[8] = ttl
	h[9] = proto
	copy(h[12:16], net.ParseIP(src).To4())
	copy(h[16:20], net.ParseIP(dst).To4())
	binary.BigEndian.PutUint16(h[10:12], checksum(h))
	return append(h, payload...)
}

func (c *Capture) add(ts float64, frame []byte) {
	c.recs = append(c.recs, record{ts, frame})
}

// TCP appends one TCP segment.
func (c *Capture) TCP(ts float64, src, dst string, sport, dport int, seq, ack uint32, flags byte, payload []byte) {
	t := make([]byte, 20)
	binary.BigEndian.PutUint16(t[0:2], uint16(sport))
	binary.BigEndian.PutUint16(t[2:4], uint16(dport))
	binary.BigEndian.PutUint32(t[4:8], seq)
	binary.BigEndian.PutUint32(t[8:12], ack)
	t[12] = 0x50
	t[13] = flags
	binary.BigEndian.PutUint16(t[14:16], 64240)
	ttl := byte(64)
	c.add(ts, append(ether(macFor(src), macFor(dst), 0x0800), ipv4(src, dst, 6, ttl, append(t, payload...))...))
}

// UDP appends one UDP datagram.
func (c *Capture) UDP(ts float64, src, dst string, sport, dport int, payload []byte) {
	u := make([]byte, 8)
	binary.BigEndian.PutUint16(u[0:2], uint16(sport))
	binary.BigEndian.PutUint16(u[2:4], uint16(dport))
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(payload)))
	c.add(ts, append(ether(macFor(src), macFor(dst), 0x0800), ipv4(src, dst, 17, 64, append(u, payload...))...))
}

// ICMPEcho appends an echo request (reply=false) or reply.
func (c *Capture) ICMPEcho(ts float64, src, dst string, reply bool, id, seq uint16) {
	m := make([]byte, 8+16)
	if !reply {
		m[0] = 8
	}
	binary.BigEndian.PutUint16(m[4:6], id)
	binary.BigEndian.PutUint16(m[6:8], seq)
	binary.BigEndian.PutUint16(m[2:4], checksum(m))
	c.add(ts, append(ether(macFor(src), macFor(dst), 0x0800), ipv4(src, dst, 1, 64, m)...))
}

// ARP appends an ARP packet claiming senderIP is at senderMAC.
func (c *Capture) ARP(ts float64, reply bool, senderMAC []byte, senderIP string, targetMAC []byte, targetIP string) {
	a := make([]byte, 28)
	binary.BigEndian.PutUint16(a[0:2], 1)
	binary.BigEndian.PutUint16(a[2:4], 0x0800)
	a[4], a[5] = 6, 4
	op := uint16(1)
	if reply {
		op = 2
	}
	binary.BigEndian.PutUint16(a[6:8], op)
	copy(a[8:14], senderMAC)
	copy(a[14:18], net.ParseIP(senderIP).To4())
	copy(a[18:24], targetMAC)
	copy(a[24:28], net.ParseIP(targetIP).To4())
	dst := targetMAC
	if !reply {
		dst = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	}
	c.add(ts, append(ether(senderMAC, dst, 0x0806), a...))
}

// Session appends a complete TCP conversation: handshake, alternating
// client/server messages (each split into at most mss-byte segments, each
// acknowledged), and a FIN exchange. It returns the time after the last frame.
func (c *Capture) Session(ts float64, client, server string, cport, sport int, msgs ...Msg) float64 {
	const mss = 1400
	cseq, sseq := uint32(1000+cport), uint32(500000+sport)
	step := 0.002
	c.TCP(ts, client, server, cport, sport, cseq, 0, SYN, nil)
	ts += step
	c.TCP(ts, server, client, sport, cport, sseq, cseq+1, SYN|ACK, nil)
	ts += step
	cseq++
	sseq++
	c.TCP(ts, client, server, cport, sport, cseq, sseq, ACK, nil)
	for _, m := range msgs {
		data := m.Data
		for len(data) > 0 {
			n := len(data)
			if m.SplitAt > 0 && n > m.SplitAt && len(data) == len(m.Data) {
				n = m.SplitAt
			} else if n > mss {
				n = mss
			}
			chunk := data[:n]
			data = data[n:]
			ts += step
			if m.FromServer {
				c.TCP(ts, server, client, sport, cport, sseq, cseq, PSH|ACK, chunk)
				sseq += uint32(len(chunk))
				ts += step
				c.TCP(ts, client, server, cport, sport, cseq, sseq, ACK, nil)
			} else {
				c.TCP(ts, client, server, cport, sport, cseq, sseq, PSH|ACK, chunk)
				cseq += uint32(len(chunk))
				ts += step
				c.TCP(ts, server, client, sport, cport, sseq, cseq, ACK, nil)
			}
		}
	}
	ts += step
	c.TCP(ts, client, server, cport, sport, cseq, sseq, FIN|ACK, nil)
	ts += step
	c.TCP(ts, server, client, sport, cport, sseq, cseq+1, FIN|ACK, nil)
	ts += step
	c.TCP(ts, client, server, cport, sport, cseq+1, sseq+1, ACK, nil)
	return ts
}

// Msg is one application message in a Session.
type Msg struct {
	FromServer bool
	Data       []byte
	// SplitAt, if set, sends the first SplitAt bytes in their own segment,
	// to model secrets split across packets.
	SplitAt int
}

// C is a client-to-server message; S is server-to-client.
func C(s string) Msg { return Msg{Data: []byte(s)} }
func S(s string) Msg { return Msg{FromServer: true, Data: []byte(s)} }

// DNSQuery builds a DNS query for name with the given qtype.
func DNSQuery(id uint16, name string, qtype uint16) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, []uint16{id, 0x0100, 1, 0, 0, 0})
	writeName(&b, name)
	_ = binary.Write(&b, binary.BigEndian, []uint16{qtype, 1})
	return b.Bytes()
}

// DNSAnswerA builds a response to an A query with one answer.
func DNSAnswerA(id uint16, name string, ip string) []byte {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.BigEndian, []uint16{id, 0x8180, 1, 1, 0, 0})
	writeName(&b, name)
	_ = binary.Write(&b, binary.BigEndian, []uint16{1, 1})
	_ = binary.Write(&b, binary.BigEndian, []uint16{0xc00c, 1, 1})
	_ = binary.Write(&b, binary.BigEndian, uint32(300))
	_ = binary.Write(&b, binary.BigEndian, uint16(4))
	b.Write(net.ParseIP(ip).To4())
	return b.Bytes()
}

func writeName(b *bytes.Buffer, name string) {
	for _, label := range bytes.Split([]byte(name), []byte(".")) {
		if len(label) == 0 {
			continue
		}
		b.WriteByte(byte(len(label)))
		b.Write(label)
	}
	b.WriteByte(0)
}

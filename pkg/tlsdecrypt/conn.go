package tlsdecrypt

import (
	"encoding/binary"
	"fmt"
)

// TLS record content types.
const (
	recCCS       = 0x14
	recAlert     = 0x15
	recHandshake = 0x16
	recAppData   = 0x17
)

// TLS versions.
const (
	VersionTLS12 = 0x0303
	VersionTLS13 = 0x0304
)

// Record is one TLS record split from a stream.
type Record struct {
	Type     byte
	Version  uint16
	Header   []byte // the 5-byte record header
	Fragment []byte // the record payload (may be encrypted)
}

// IterRecords splits a (reassembled, one-directional) TLS byte stream into
// records. Truncated trailing data is ignored.
func IterRecords(stream []byte) []Record {
	var recs []Record
	for off := 0; off+5 <= len(stream); {
		length := int(binary.BigEndian.Uint16(stream[off+3 : off+5]))
		end := off + 5 + length
		if end > len(stream) {
			break
		}
		recs = append(recs, Record{
			Type:     stream[off],
			Version:  binary.BigEndian.Uint16(stream[off+1 : off+3]),
			Header:   stream[off : off+5],
			Fragment: stream[off+5 : end],
		})
		off = end
	}
	return recs
}

// Conn decrypts application data for one TLS connection using key-log secrets.
type Conn struct {
	version int

	// TLS 1.3 per-direction application streams.
	cliApp, srvApp *Stream13

	// TLS 1.2 per-direction streams + record counters.
	cli12, srv12   *Stream12
	cliActive      bool
	srvActive      bool
	cliSeq, srvSeq uint64
}

// NewConn builds a decryptor. version is VersionTLS12 or VersionTLS13; suite is
// the negotiated cipher suite; clientRandom/serverRandom come from the Hellos.
func NewConn(kl *KeyLog, clientRandom, serverRandom []byte, suite, version int) (*Conn, error) {
	c := &Conn{version: version}
	switch version {
	case VersionTLS13:
		cs, ok1 := kl.Secret(clientRandom, LabelClientTraffic0)
		ss, ok2 := kl.Secret(clientRandom, LabelServerTraffic0)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("tlsdecrypt: no TLS 1.3 traffic secrets for this connection")
		}
		var err error
		if c.cliApp, err = NewStream13(suite, cs); err != nil {
			return nil, err
		}
		if c.srvApp, err = NewStream13(suite, ss); err != nil {
			return nil, err
		}
	case VersionTLS12:
		ms, ok := kl.Secret(clientRandom, LabelMasterSecret)
		if !ok {
			return nil, fmt.Errorf("tlsdecrypt: no TLS 1.2 master secret for this connection")
		}
		var err error
		if c.cli12, err = newStream12(suite, ms, clientRandom, serverRandom, false); err != nil {
			return nil, err
		}
		if c.srv12, err = newStream12(suite, ms, clientRandom, serverRandom, true); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("tlsdecrypt: unsupported version %#x", version)
	}
	return c, nil
}

// DecryptStream decrypts one direction's records and returns the recovered
// application-data plaintexts in order. Non-application records (handshake,
// session tickets, alerts) are consumed for sequencing but not returned.
func (c *Conn) DecryptStream(fromClient bool, recs []Record) [][]byte {
	if c.version == VersionTLS13 {
		return c.decrypt13(fromClient, recs)
	}
	return c.decrypt12(fromClient, recs)
}

func (c *Conn) decrypt13(fromClient bool, recs []Record) [][]byte {
	stream := c.srvApp
	if fromClient {
		stream = c.cliApp
	}
	var out [][]byte
	for _, r := range recs {
		if r.Type != recAppData {
			continue // ServerHello/CCS/cleartext are not under the app secret
		}
		pt, innerType, err := stream.Decrypt(r.Header, r.Fragment)
		if err != nil {
			continue // encrypted under the handshake secret, not app — skip
		}
		if innerType == recAppData {
			out = append(out, pt)
		}
	}
	return out
}

func (c *Conn) decrypt12(fromClient bool, recs []Record) [][]byte {
	stream := c.srv12
	active := &c.srvActive
	seq := &c.srvSeq
	if fromClient {
		stream, active, seq = c.cli12, &c.cliActive, &c.cliSeq
	}
	var out [][]byte
	for _, r := range recs {
		if r.Type == recCCS {
			*active = true
			*seq = 0
			continue
		}
		if !*active {
			continue // cleartext handshake before ChangeCipherSpec
		}
		if r.Type == recAppData {
			if pt, err := stream.Decrypt(*seq, r.Header, r.Fragment); err == nil {
				out = append(out, pt)
			}
		}
		*seq++ // every record under the active cipher advances the sequence
	}
	return out
}

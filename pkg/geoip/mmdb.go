package geoip

// Minimal, pure-Go MaxMind DB (MMDB) reader. It implements just enough of the
// MaxMind DB binary format (https://maxmind.github.io/MaxMind-DB/) to resolve an
// IP to country and ASN from GeoLite2 Country / ASN style databases — no cgo and
// no external dependency. Unsupported data shapes degrade to "not found" rather
// than erroring.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

var metadataMarker = []byte("\xab\xcd\xefMaxMind.com")

// MMDB is a parsed MaxMind database.
type MMDB struct {
	data       []byte
	nodeCount  uint32
	recordSize uint32
	ipVersion  uint32
	treeSize   uint32 // bytes
	dataStart  uint32 // offset where the data section begins (after the 16-byte separator)
}

// OpenMMDB parses an MMDB image from raw bytes.
func OpenMMDB(raw []byte) (*MMDB, error) {
	idx := bytes.LastIndex(raw, metadataMarker)
	if idx < 0 {
		return nil, errors.New("geoip: not an MMDB (metadata marker missing)")
	}
	metaStart := idx + len(metadataMarker)
	dec := &decoder{data: raw, offset: uint32(metaStart), base: uint32(metaStart)}
	metaVal, err := dec.decode()
	if err != nil {
		return nil, fmt.Errorf("geoip: read metadata: %w", err)
	}
	meta, ok := metaVal.(map[string]interface{})
	if !ok {
		return nil, errors.New("geoip: metadata not a map")
	}
	db := &MMDB{data: raw}
	db.nodeCount = toU32(meta["node_count"])
	db.recordSize = toU32(meta["record_size"])
	db.ipVersion = toU32(meta["ip_version"])
	if db.nodeCount == 0 || (db.recordSize != 24 && db.recordSize != 28 && db.recordSize != 32) {
		return nil, errors.New("geoip: invalid metadata")
	}
	treeSize := uint64(db.nodeCount) * uint64(db.recordSize*2/8)
	dataStart := treeSize + 16 // 16-byte zero separator follows the tree
	if dataStart > uint64(len(raw)) || dataStart > 0xFFFFFFFF {
		return nil, errors.New("geoip: tree size exceeds database length")
	}
	db.treeSize = uint32(treeSize)
	db.dataStart = uint32(dataStart)
	return db, nil
}

// Lookup resolves an IP to a Location.
func (db *MMDB) Lookup(ipStr string) (Location, bool) {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return Location{}, false
	}
	// Per the MaxMind DB spec, IPv4 addresses in an ip_version == 6 tree are
	// stored in the ::/96 subnet (12 zero bytes followed by the 4 IPv4 bytes),
	// NOT as IPv4-mapped IPv6 (::ffff:a.b.c.d) which net.IP.To16() returns.
	var addr []byte
	if db.ipVersion == 4 {
		v4 := ip.To4()
		if v4 == nil {
			return Location{}, false
		}
		addr = v4
	} else if v4 := ip.To4(); v4 != nil {
		var mapped [16]byte
		copy(mapped[12:], v4)
		addr = mapped[:]
	} else {
		addr = ip.To16()
		if addr == nil {
			return Location{}, false
		}
	}

	offset, ok := db.find(addr)
	if !ok {
		return Location{}, false
	}
	absOff := uint64(db.dataStart) + uint64(offset)
	if absOff >= uint64(len(db.data)) {
		return Location{}, false
	}
	dec := &decoder{data: db.data, base: db.dataStart}
	val, err := dec.decodeAt(uint32(absOff))
	if err != nil {
		return Location{}, false
	}
	rec, ok := val.(map[string]interface{})
	if !ok {
		return Location{}, false
	}
	return extractLocation(rec), true
}

// find walks the binary search tree for addr and returns the data-section
// relative offset of the matching record.
func (db *MMDB) find(addr []byte) (uint32, bool) {
	bitCount := len(addr) * 8
	node := uint32(0)
	for i := 0; i < bitCount; i++ {
		if node >= db.nodeCount {
			break
		}
		bit := (addr[i/8] >> uint(7-(i%8))) & 1
		node = db.readNode(node, int(bit))
	}
	if node == db.nodeCount {
		return 0, false // no data
	}
	if node > db.nodeCount {
		// Pointer into the data section: value = node - nodeCount - 16.
		if node-db.nodeCount < 16 {
			return 0, false // invalid pointer into 16-byte zero separator
		}
		return node - db.nodeCount - 16, true
	}
	return 0, false
}

func (db *MMDB) readNode(node uint32, index int) uint32 {
	recBytes := uint64(db.recordSize * 2 / 8)
	base := uint64(node) * recBytes
	dataLen := uint64(len(db.data))
	switch db.recordSize {
	case 24:
		off := base + uint64(index)*3
		if off+3 > dataLen {
			return db.nodeCount
		}
		return uint32(db.data[off])<<16 | uint32(db.data[off+1])<<8 | uint32(db.data[off+2])
	case 28:
		if base+7 > dataLen {
			return db.nodeCount
		}
		if index == 0 {
			middle := uint32(db.data[base+3]>>4) << 24
			return middle | uint32(db.data[base])<<16 | uint32(db.data[base+1])<<8 | uint32(db.data[base+2])
		}
		middle := uint32(db.data[base+3]&0x0f) << 24
		return middle | uint32(db.data[base+4])<<16 | uint32(db.data[base+5])<<8 | uint32(db.data[base+6])
	case 32:
		off := base + uint64(index)*4
		if off+4 > dataLen {
			return db.nodeCount
		}
		return binary.BigEndian.Uint32(db.data[off : off+4])
	}
	return db.nodeCount
}

func extractLocation(rec map[string]interface{}) Location {
	var loc Location
	// GeoLite2-Country: { country: { iso_code: "US" } }
	if c, ok := rec["country"].(map[string]interface{}); ok {
		if iso, ok := c["iso_code"].(string); ok {
			loc.Country = iso
		}
	}
	if loc.Country == "" {
		if c, ok := rec["registered_country"].(map[string]interface{}); ok {
			if iso, ok := c["iso_code"].(string); ok {
				loc.Country = iso
			}
		}
	}
	// GeoLite2-ASN: { autonomous_system_number: 15169 }
	if asn, ok := rec["autonomous_system_number"]; ok {
		loc.ASN = fmt.Sprintf("AS%d", toU32(asn))
	}
	return loc
}

func toU32(v interface{}) uint32 {
	switch n := v.(type) {
	case uint32:
		return n
	case uint64:
		return uint32(n)
	case uint16:
		return uint32(n)
	case int:
		return uint32(n)
	}
	return 0
}

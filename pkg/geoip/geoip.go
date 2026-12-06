// Package geoip provides optional IP geolocation/ASN enrichment from a local CSV
// database — pure Go, no external dependency. Two CSV shapes are accepted:
//
//	CIDR,country[,asn]                e.g.  8.8.8.0/24,US,AS15169
//	startIP,endIP,country[,asn]       e.g.  1.0.0.0,1.0.0.255,AU,AS13335
//
// When no database is loaded, Lookup simply reports not-found, so the feature is
// inert unless an operator supplies data.
package geoip

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"net"
	"sort"
)

// Location is the enrichment result for an IP.
type Location struct {
	Country string `json:"country,omitempty"`
	ASN     string `json:"asn,omitempty"`
}

type rng struct {
	start [16]byte
	end   [16]byte
	loc   Location
}

// DB holds geolocation ranges sorted by start address, or wraps a MaxMind DB.
type DB struct {
	ranges       []rng
	prefixMaxEnd [][16]byte
	mmdb         *MMDB
}

// New creates an empty DB.
func New() *DB { return &DB{} }

// Count returns the number of loaded entries (MMDB nodes or CSV ranges).
func (db *DB) Count() int {
	if db.mmdb != nil {
		return int(db.mmdb.nodeCount)
	}
	return len(db.ranges)
}

// LoadMMDB parses a MaxMind DB image and uses it for lookups.
func (db *DB) LoadMMDB(raw []byte) error {
	m, err := OpenMMDB(raw)
	if err != nil {
		return err
	}
	db.mmdb = m
	return nil
}

// Load auto-detects the database format (MaxMind .mmdb vs CSV) and loads it.
func (db *DB) Load(raw []byte) error {
	if bytes.Contains(raw, metadataMarker) {
		return db.LoadMMDB(raw)
	}
	_, err := db.LoadCSV(raw)
	return err
}

func to16(ip net.IP) ([16]byte, bool) {
	var a [16]byte
	v := ip.To16()
	if v == nil {
		return a, false
	}
	copy(a[:], v)
	return a, true
}

// LoadCSV parses CSV data and adds ranges. Returns the number of ranges loaded.
func (db *DB) LoadCSV(data []byte) (int, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.Comment = '#'
	records, err := r.ReadAll()
	if err != nil {
		return 0, fmt.Errorf("parse geoip csv: %w", err)
	}
	n := 0
	for _, rec := range records {
		if len(rec) < 2 {
			continue
		}
		first := rec[0]
		if _, ipnet, e := net.ParseCIDR(first); e == nil {
			start, end := cidrBounds(ipnet)
			loc := Location{Country: rec[1]}
			if len(rec) >= 3 {
				loc.ASN = rec[2]
			}
			db.ranges = append(db.ranges, rng{start: start, end: end, loc: loc})
			n++
			continue
		}
		// start,end,country[,asn]
		if len(rec) < 3 {
			continue
		}
		startIP := net.ParseIP(rec[0])
		endIP := net.ParseIP(rec[1])
		if startIP == nil || endIP == nil {
			continue
		}
		s, ok1 := to16(startIP)
		e, ok2 := to16(endIP)
		if !ok1 || !ok2 {
			continue
		}
		loc := Location{Country: rec[2]}
		if len(rec) >= 4 {
			loc.ASN = rec[3]
		}
		db.ranges = append(db.ranges, rng{start: s, end: e, loc: loc})
		n++
	}
	db.rebuildIndex()
	return n, nil
}

func (db *DB) rebuildIndex() {
	sort.Slice(db.ranges, func(i, j int) bool {
		if c := bytes.Compare(db.ranges[i].start[:], db.ranges[j].start[:]); c != 0 {
			return c < 0
		}
		// Wider range first so narrower (more specific) nested CIDRs appear later.
		return bytes.Compare(db.ranges[i].end[:], db.ranges[j].end[:]) > 0
	})
	db.prefixMaxEnd = make([][16]byte, len(db.ranges))
	var maxEnd [16]byte
	for i, r := range db.ranges {
		if i == 0 || bytes.Compare(r.end[:], maxEnd[:]) > 0 {
			maxEnd = r.end
		}
		db.prefixMaxEnd[i] = maxEnd
	}
}

func rangeWidthLess(a, b rng) bool {
	// Compare (a.end - a.start) < (b.end - b.start) on 16-byte big-endian unsigned ints.
	var da, db16 [16]byte
	var borrowA, borrowB int
	for i := 15; i >= 0; i-- {
		va := int(a.end[i]) - int(a.start[i]) - borrowA
		if va < 0 {
			va += 256
			borrowA = 1
		} else {
			borrowA = 0
		}
		da[i] = byte(va)

		vb := int(b.end[i]) - int(b.start[i]) - borrowB
		if vb < 0 {
			vb += 256
			borrowB = 1
		} else {
			borrowB = 0
		}
		db16[i] = byte(vb)
	}
	return bytes.Compare(da[:], db16[:]) < 0
}

func cidrBounds(ipnet *net.IPNet) ([16]byte, [16]byte) {
	ip := ipnet.IP.To16()
	mask := ipnet.Mask
	// Expand a 4-byte mask to its position in the 16-byte address.
	var start, end [16]byte
	copy(start[:], ip)
	copy(end[:], ip)
	off := 16 - len(mask)
	for i := 0; i < len(mask); i++ {
		start[off+i] = ip[off+i] & mask[i]
		end[off+i] = ip[off+i] | ^mask[i]
	}
	return start, end
}

// Lookup returns the location for an IP address string.
func (db *DB) Lookup(ipStr string) (Location, bool) {
	if db.mmdb != nil {
		return db.mmdb.Lookup(ipStr)
	}
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return Location{}, false
	}
	key, ok := to16(ip)
	if !ok {
		return Location{}, false
	}
	// Find the last range whose start <= key, then scan backwards while
	// prefixMaxEnd[j] >= key so overlapping/nested CIDRs are matched (picking
	// the narrowest / most-specific range).
	i := sort.Search(len(db.ranges), func(i int) bool {
		return bytes.Compare(db.ranges[i].start[:], key[:]) > 0
	})
	var best rng
	found := false
	for j := i - 1; j >= 0; j-- {
		if j < len(db.prefixMaxEnd) && bytes.Compare(db.prefixMaxEnd[j][:], key[:]) < 0 {
			break
		}
		r := db.ranges[j]
		if bytes.Compare(key[:], r.start[:]) >= 0 && bytes.Compare(key[:], r.end[:]) <= 0 {
			if !found || rangeWidthLess(r, best) {
				best = r
				found = true
			}
		}
	}
	if found {
		return best.loc, true
	}
	return Location{}, false
}

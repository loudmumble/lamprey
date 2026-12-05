// Package oui resolves the vendor (organizationally unique identifier) from a
// MAC address using a small embedded prefix table. It also flags locally
// administered / multicast addresses, which never map to a real vendor.
package oui

import (
	"bytes"
	"encoding/csv"
	"strings"
	"sync"
)

var tableMu sync.RWMutex

// table maps the 24-bit OUI (6 uppercase hex chars, no separators) to a vendor.
// A representative built-in set; extend as needed.
var table = map[string]string{
	"000569": "VMware",
	"000C29": "VMware",
	"005056": "VMware",
	"001C14": "VMware",
	"080027": "VirtualBox",
	"0003FF": "Microsoft (Hyper-V)",
	"00155D": "Microsoft (Hyper-V)",
	"525400": "QEMU/KVM",
	"001A11": "Google",
	"3C5AB4": "Google",
	"F4F5E8": "Google",
	"0017AB": "Nintendo",
	"001B63": "Apple",
	"0023DF": "Apple",
	"3C0754": "Apple",
	"A4C361": "Apple",
	"F0189E": "Apple",
	"0000AA": "Xerox",
	"00000C": "Cisco",
	"001A2F": "Cisco",
	"00D0BC": "Cisco",
	"0050BA": "D-Link",
	"001346": "D-Link",
	"00179A": "D-Link",
	"001E58": "WistronNeweb",
	"0021CC": "Foxconn",
	"001E68": "Dell",
	"00188B": "Dell",
	"B8AC6F": "Dell",
	"001517": "Intel",
	"001B21": "Intel",
	"3C9709": "Intel",
	"001E8C": "ASUSTek",
	"0026B9": "Dell",
	"00E04C": "Realtek",
	"52540A": "QEMU/KVM",
	"FCFBFB": "Cisco",
}

// Lookup returns the vendor for a MAC address, or "" if unknown.
func Lookup(mac string) string {
	key := normalize(mac)
	if len(key) < 6 {
		return ""
	}
	tableMu.RLock()
	v := table[key[:6]]
	tableMu.RUnlock()
	return v
}

// LoadCSV loads additional OUI,Vendor rows (such as an IEEE OUI export) into
// the in-memory table, returning the count of entries added/updated.
func LoadCSV(data []byte) int {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return 0
	}
	n := 0
	tableMu.Lock()
	defer tableMu.Unlock()
	for _, row := range rows {
		if len(row) < 2 {
			continue
		}
		prefix := normalize(strings.TrimSpace(row[0]))
		vendor := strings.TrimSpace(row[1])
		if len(prefix) == 6 && vendor != "" {
			table[prefix] = vendor
			n++
		}
	}
	return n
}

// IsLocallyAdministered reports whether the MAC is locally administered (the
// second-least-significant bit of the first octet is set).
func IsLocallyAdministered(mac string) bool {
	b, ok := firstOctet(mac)
	return ok && b&0x02 != 0
}

// IsMulticast reports whether the MAC is a multicast/broadcast address (the
// least-significant bit of the first octet is set).
func IsMulticast(mac string) bool {
	b, ok := firstOctet(mac)
	return ok && b&0x01 != 0
}

// Describe returns the vendor, or a category for special addresses, or "unknown".
func Describe(mac string) string {
	if v := Lookup(mac); v != "" {
		return v
	}
	if IsMulticast(mac) {
		return "multicast/broadcast"
	}
	if IsLocallyAdministered(mac) {
		return "locally-administered"
	}
	return "unknown"
}

func normalize(mac string) string {
	mac = strings.ToUpper(mac)
	mac = strings.NewReplacer(":", "", "-", "", ".", "").Replace(mac)
	return mac
}

func firstOctet(mac string) (byte, bool) {
	key := normalize(mac)
	if len(key) < 2 {
		return 0, false
	}
	hi := hexNibble(key[0])
	lo := hexNibble(key[1])
	if hi < 0 || lo < 0 {
		return 0, false
	}
	return byte(hi<<4 | lo), true
}

func hexNibble(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'A' && c <= 'F':
		return int(c - 'A' + 10)
	}
	return -1
}

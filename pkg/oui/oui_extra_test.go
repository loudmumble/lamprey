package oui

import "testing"

func TestExpandedOUIAndLoadCSV(t *testing.T) {
	cases := map[string]string{
		"b8:27:eb:11:22:33": "Raspberry Pi",
		"18:e8:29:aa:bb:cc": "Ubiquiti",
		"00:02:c9:01:02:03": "Mellanox/NVIDIA",
		"bc:24:11:aa:bb:cc": "Proxmox",
	}
	for mac, want := range cases {
		if got := Lookup(mac); got != want {
			t.Errorf("Lookup(%s) = %q, want %q", mac, got, want)
		}
	}

	n := LoadCSV([]byte("DE:AD:BE,TestVendorCorp\n"))
	if n != 1 || Lookup("de:ad:be:01:02:03") != "TestVendorCorp" {
		t.Errorf("LoadCSV failed: n=%d got=%q", n, Lookup("de:ad:be:01:02:03"))
	}
}

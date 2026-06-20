package oui

import "testing"

func TestLookup(t *testing.T) {
	if v := Lookup("00:0c:29:ab:cd:ef"); v != "VMware" {
		t.Errorf("expected VMware, got %q", v)
	}
	if v := Lookup("08-00-27-11-22-33"); v != "VirtualBox" {
		t.Errorf("expected VirtualBox, got %q", v)
	}
	if v := Lookup("ff:ff:ff:00:00:00"); v != "" {
		t.Errorf("expected unknown, got %q", v)
	}
}

func TestLocallyAdministeredAndMulticast(t *testing.T) {
	if !IsLocallyAdministered("02:00:00:00:00:00") {
		t.Error("02:.. should be locally administered")
	}
	if IsLocallyAdministered("00:0c:29:00:00:00") {
		t.Error("vendor MAC should not be locally administered")
	}
	if !IsMulticast("01:00:5e:00:00:01") {
		t.Error("01:.. should be multicast")
	}
}

func TestDescribe(t *testing.T) {
	if Describe("00:0c:29:00:00:00") != "VMware" {
		t.Error("vendor describe failed")
	}
	if Describe("ff:ff:ff:ff:ff:ff") != "multicast/broadcast" {
		t.Error("broadcast describe failed")
	}
	if Describe("02:11:22:33:44:55") != "locally-administered" {
		t.Error("LAA describe failed")
	}
	// 0xA8 is a globally-administered unicast first octet not in the table.
	if Describe("a8:bb:cc:dd:ee:ff") != "unknown" {
		t.Errorf("unknown describe failed: %q", Describe("a8:bb:cc:dd:ee:ff"))
	}
}

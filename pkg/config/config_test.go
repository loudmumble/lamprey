package config

import (
	"testing"
)

func TestDefaultConfigValues(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Interface != "eth0" {
		t.Errorf("expected Interface=eth0, got %s", cfg.Interface)
	}
	if cfg.BPFFilter != "" {
		t.Errorf("expected empty BPFFilter, got %s", cfg.BPFFilter)
	}
	if cfg.OutputFormat != FormatJSON {
		t.Errorf("expected OutputFormat=json, got %s", cfg.OutputFormat)
	}
	if cfg.PcapPath != "" {
		t.Errorf("expected empty PcapPath, got %s", cfg.PcapPath)
	}
	if cfg.MaxPackets != 10000 {
		t.Errorf("expected MaxPackets=10000, got %d", cfg.MaxPackets)
	}
	if cfg.AnomalyThreshold != 2.0 {
		t.Errorf("expected AnomalyThreshold=2.0, got %f", cfg.AnomalyThreshold)
	}
	if !cfg.CredentialScan {
		t.Error("expected CredentialScan=true")
	}
	if cfg.WSHost != "127.0.0.1" {
		t.Errorf("expected WSHost=127.0.0.1, got %s", cfg.WSHost)
	}
	if cfg.WSPort != 8765 {
		t.Errorf("expected WSPort=8765, got %d", cfg.WSPort)
	}
}

func TestIsLiveWithDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if !cfg.IsLive() {
		t.Error("default config should be live (no pcap path)")
	}
}

func TestIsLiveWithPcapPath(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PcapPath = "/tmp/test.pcap"
	if cfg.IsLive() {
		t.Error("config with pcap path should NOT be live")
	}
}

func TestToBPFEmpty(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.ToBPF() != "" {
		t.Errorf("expected empty BPF, got %q", cfg.ToBPF())
	}
}

func TestToBPFWithFilter(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BPFFilter = "  tcp port 80  "
	got := cfg.ToBPF()
	if got != "tcp port 80" {
		t.Errorf("expected trimmed BPF, got %q", got)
	}
}

func TestToBPFWhitespaceOnly(t *testing.T) {
	cfg := DefaultConfig()
	cfg.BPFFilter = "   "
	if cfg.ToBPF() != "" {
		t.Errorf("expected empty BPF for whitespace-only, got %q", cfg.ToBPF())
	}
}

func TestSummaryLiveMode(t *testing.T) {
	cfg := DefaultConfig()
	s := cfg.Summary()
	if s["mode"] != "live" {
		t.Errorf("expected mode=live, got %v", s["mode"])
	}
	if s["interface"] != "eth0" {
		t.Errorf("expected interface=eth0, got %v", s["interface"])
	}
	if s["bpf_filter"] != "(none)" {
		t.Errorf("expected bpf_filter=(none), got %v", s["bpf_filter"])
	}
	if s["output_format"] != "json" {
		t.Errorf("expected output_format=json, got %v", s["output_format"])
	}
}

func TestSummaryOfflineMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.PcapPath = "/tmp/capture.pcap"
	cfg.BPFFilter = "tcp"
	s := cfg.Summary()
	if s["mode"] != "offline" {
		t.Errorf("expected mode=offline, got %v", s["mode"])
	}
	if s["bpf_filter"] != "tcp" {
		t.Errorf("expected bpf_filter=tcp, got %v", s["bpf_filter"])
	}
}

func TestOutputFormatIsValid(t *testing.T) {
	tests := []struct {
		format OutputFormat
		valid  bool
	}{
		{FormatJSON, true},
		{FormatTable, true},
		{FormatCSV, true},
		{FormatYAML, true},
		{OutputFormat("xml"), false},
		{OutputFormat(""), false},
	}
	for _, tc := range tests {
		got := tc.format.IsValid()
		if got != tc.valid {
			t.Errorf("OutputFormat(%q).IsValid() = %v, want %v", tc.format, got, tc.valid)
		}
	}
}

func TestValidFormats(t *testing.T) {
	formats := ValidFormats()
	if len(formats) != 6 {
		t.Errorf("expected 6 valid formats, got %d", len(formats))
	}
	expected := map[string]bool{"json": true, "table": true, "csv": true, "yaml": true, "sarif": true, "html": true}
	for _, f := range formats {
		if !expected[f] {
			t.Errorf("unexpected format: %s", f)
		}
	}
}

func TestCustomConfigValues(t *testing.T) {
	cfg := &LampreyConfig{
		Interface:        "wlan0",
		BPFFilter:        "udp",
		OutputFormat:     FormatCSV,
		PcapPath:         "",
		MaxPackets:       500,
		AnomalyThreshold: 3.5,
		CredentialScan:   false,
		WSHost:           "0.0.0.0",
		WSPort:           9999,
	}
	if cfg.Interface != "wlan0" {
		t.Errorf("expected wlan0, got %s", cfg.Interface)
	}
	if cfg.MaxPackets != 500 {
		t.Errorf("expected 500, got %d", cfg.MaxPackets)
	}
	if cfg.AnomalyThreshold != 3.5 {
		t.Errorf("expected 3.5, got %f", cfg.AnomalyThreshold)
	}
	if cfg.CredentialScan {
		t.Error("expected CredentialScan=false")
	}
}

// Package config provides configuration models for Lamprey analysis sessions.
package config

import (
	"path/filepath"
	"strings"
)

// OutputFormat represents supported output formats.
type OutputFormat string

const (
	FormatJSON  OutputFormat = "json"
	FormatTable OutputFormat = "table"
	FormatCSV   OutputFormat = "csv"
	FormatYAML  OutputFormat = "yaml"
)

// ValidFormats returns all valid output format strings.
func ValidFormats() []string {
	return []string{string(FormatJSON), string(FormatTable), string(FormatCSV), string(FormatYAML)}
}

// IsValid checks if the format string is a recognized output format.
func (f OutputFormat) IsValid() bool {
	switch f {
	case FormatJSON, FormatTable, FormatCSV, FormatYAML:
		return true
	}
	return false
}

// LampreyConfig is the central configuration for Lamprey analysis sessions.
type LampreyConfig struct {
	Interface        string       `yaml:"interface" json:"interface"`
	BPFFilter        string       `yaml:"bpf_filter" json:"bpf_filter"`
	OutputFormat     OutputFormat `yaml:"output_format" json:"output_format"`
	PcapPath         string       `yaml:"pcap_path" json:"pcap_path"`
	MaxPackets       int          `yaml:"max_packets" json:"max_packets"`
	AnomalyThreshold float64      `yaml:"anomaly_threshold" json:"anomaly_threshold"`
	CredentialScan   bool         `yaml:"credential_scan" json:"credential_scan"`
	WSHost           string       `yaml:"ws_host" json:"ws_host"`
	WSPort           int          `yaml:"ws_port" json:"ws_port"`
}

// DefaultConfig returns a LampreyConfig with sensible defaults.
func DefaultConfig() *LampreyConfig {
	return &LampreyConfig{
		Interface:        "eth0",
		BPFFilter:        "",
		OutputFormat:     FormatJSON,
		PcapPath:         "",
		MaxPackets:       10000,
		AnomalyThreshold: 2.0,
		CredentialScan:   true,
		WSHost:           "127.0.0.1",
		WSPort:           8765,
	}
}

// ToBPF returns the effective BPF filter string, trimmed of whitespace.
func (c *LampreyConfig) ToBPF() string {
	return strings.TrimSpace(c.BPFFilter)
}

// IsLive checks if this config targets live capture vs PCAP file.
func (c *LampreyConfig) IsLive() bool {
	return c.PcapPath == ""
}

// Summary returns a summary map of active configuration.
func (c *LampreyConfig) Summary() map[string]interface{} {
	mode := "live"
	iface := c.Interface
	if !c.IsLive() {
		mode = "offline"
		iface = filepath.Clean(c.PcapPath)
	}
	bpf := c.BPFFilter
	if bpf == "" {
		bpf = "(none)"
	}
	return map[string]interface{}{
		"mode":              mode,
		"interface":         iface,
		"bpf_filter":        bpf,
		"output_format":     string(c.OutputFormat),
		"max_packets":       c.MaxPackets,
		"anomaly_threshold": c.AnomalyThreshold,
		"credential_scan":   c.CredentialScan,
	}
}

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lamprey.yaml")
	os.WriteFile(path, []byte("output_format: table\nanomaly_threshold: 3.5\nws_port: 9999\n"), 0o644)

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.OutputFormat != FormatTable {
		t.Errorf("format wrong: %q", cfg.OutputFormat)
	}
	if cfg.AnomalyThreshold != 3.5 {
		t.Errorf("threshold wrong: %f", cfg.AnomalyThreshold)
	}
	if cfg.WSPort != 9999 {
		t.Errorf("ws_port wrong: %d", cfg.WSPort)
	}
	// Unspecified fields keep defaults.
	if cfg.WSHost != "127.0.0.1" {
		t.Errorf("default ws_host not preserved: %q", cfg.WSHost)
	}
}

func TestLoadConfigInvalidFormat(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bad.yaml")
	os.WriteFile(path, []byte("output_format: bogus\n"), 0o644)
	if _, err := LoadConfig(path); err == nil {
		t.Error("expected error for invalid format")
	}
}

func TestNewFormatsValid(t *testing.T) {
	for _, f := range []OutputFormat{FormatSARIF, FormatHTML} {
		if !f.IsValid() {
			t.Errorf("%q should be valid", f)
		}
	}
}

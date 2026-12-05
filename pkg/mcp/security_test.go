package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPPathConfinementAndNonRegularRejected(t *testing.T) {
	allowed := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.pcap")
	if err := os.WriteFile(outsideFile, []byte("not a pcap"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("LAMPREY_ALLOWED_DIR", allowed)
	res, err := CallTool("lamprey_hosts", map[string]interface{}{"pcap_file": outsideFile})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(res, "outside allowed directory") {
		t.Errorf("expected path confinement rejection, got: %s", res)
	}

	// Non-regular file (/dev/null) must be rejected even without LAMPREY_ALLOWED_DIR
	t.Setenv("LAMPREY_ALLOWED_DIR", "")
	res2, err := CallTool("lamprey_hosts", map[string]interface{}{"pcap_file": "/dev/null"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(res2, "not a regular file") {
		t.Errorf("expected non-regular file rejection, got: %s", res2)
	}

	// All tools must expose non-empty InputSchema
	for _, tool := range ListTools() {
		if tool.InputSchema == nil {
			t.Errorf("tool %s missing InputSchema", tool.Name)
		}
	}
}

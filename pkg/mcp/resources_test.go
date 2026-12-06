package mcp

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestResourcesListAndRead(t *testing.T) {
	resources := ListResources()
	if len(resources) < 2 {
		t.Fatalf("expected at least 2 resources, got %d", len(resources))
	}
	for _, r := range resources {
		text, mime, err := ReadResource(r.URI)
		if err != nil {
			t.Fatalf("ReadResource(%s) error: %v", r.URI, err)
		}
		if mime != "application/json" {
			t.Errorf("expected application/json for %s, got %q", r.URI, mime)
		}
		var parsed map[string]interface{}
		if err := json.Unmarshal([]byte(text), &parsed); err != nil {
			t.Errorf("resource %s is not valid JSON: %v", r.URI, err)
		}
	}
	if _, _, err := ReadResource("lamprey://does/not/exist"); err == nil {
		t.Error("expected error for unknown resource URI")
	}
}

func TestPromptsListAndGet(t *testing.T) {
	prompts := ListPrompts()
	if len(prompts) < 3 {
		t.Fatalf("expected at least 3 prompts, got %d", len(prompts))
	}
	for _, p := range prompts {
		res, err := GetPrompt(p.Name, map[string]interface{}{"pcap_file": "/tmp/sample.pcap"})
		if err != nil {
			t.Fatalf("GetPrompt(%s) error: %v", p.Name, err)
		}
		b, _ := json.Marshal(res)
		if !strings.Contains(string(b), "/tmp/sample.pcap") {
			t.Errorf("prompt %s did not include pcap_file argument: %s", p.Name, string(b))
		}
	}
	if _, err := GetPrompt("nonexistent_prompt", nil); err == nil {
		t.Error("expected error for unknown prompt")
	}
}

func TestAnalyzeRejectsInvalidFormat(t *testing.T) {
	out, err := CallTool("lamprey_analyze", map[string]interface{}{
		"pcap_file": "/tmp/nonexistent.pcap",
		"format":    "xml",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "invalid format") {
		t.Errorf("expected invalid format error in output, got: %s", out)
	}
}

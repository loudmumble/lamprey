package mcp

import (
	"encoding/hex"
	"encoding/json"
	"fmt"

	"github.com/loudmumble/lamprey/pkg/config"
	"github.com/loudmumble/lamprey/pkg/scanner"
)

// ResourceDef describes an MCP resource exposed by Lamprey.
type ResourceDef struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

// PromptArg describes an argument to an MCP prompt template.
type PromptArg struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
}

// PromptDef describes an MCP prompt template exposed by Lamprey.
type PromptDef struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Arguments   []PromptArg `json:"arguments,omitempty"`
}

// ListResources returns Lamprey's read-only MCP resources.
func ListResources() []ResourceDef {
	return []ResourceDef{
		{
			URI:         "lamprey://rules/default",
			Name:        "Built-in IDS Signatures",
			Description: "All default IDS signature rules compiled into Lamprey (name, severity, description, hex pattern).",
			MimeType:    "application/json",
		},
		{
			URI:         "lamprey://config/defaults",
			Name:        "Default Lamprey Configuration",
			Description: "Default LampreyConfig settings for offline and live traffic analysis.",
			MimeType:    "application/json",
		},
	}
}

// ReadResource resolves a Lamprey MCP resource URI to its JSON text and MIME type.
func ReadResource(uri string) (string, string, error) {
	switch uri {
	case "lamprey://rules/default":
		sigs := scanner.DefaultSignatures()
		out := make([]map[string]interface{}, 0, len(sigs))
		for _, sig := range sigs {
			out = append(out, map[string]interface{}{
				"name":        sig.Name,
				"description": sig.Description,
				"severity":    sig.Severity,
				"nocase":      sig.Nocase,
				"pattern_hex": hex.EncodeToString(sig.Pattern),
			})
		}
		b, err := json.MarshalIndent(map[string]interface{}{
			"count":      len(out),
			"signatures": out,
		}, "", "  ")
		if err != nil {
			return "", "", err
		}
		return string(b), "application/json", nil
	case "lamprey://config/defaults":
		b, err := json.MarshalIndent(config.DefaultConfig(), "", "  ")
		if err != nil {
			return "", "", err
		}
		return string(b), "application/json", nil
	default:
		return "", "", fmt.Errorf("unknown resource URI: %s", uri)
	}
}

// ListPrompts returns Lamprey's curated security investigation MCP prompts.
func ListPrompts() []PromptDef {
	return []PromptDef{
		{
			Name:        "triage_pcap",
			Description: "Run a complete incident-response triage workflow on a PCAP file.",
			Arguments: []PromptArg{
				{Name: "pcap_file", Description: "Path to the PCAP/PCAPNG file to triage", Required: true},
			},
		},
		{
			Name:        "hunt_c2_beacons",
			Description: "Hunt for command-and-control beaconing, DNS tunneling/DGA/DoH, and suspicious TLS JA3/JA4 fingerprints.",
			Arguments: []PromptArg{
				{Name: "pcap_file", Description: "Path to the PCAP/PCAPNG file to hunt", Required: true},
			},
		},
		{
			Name:        "audit_credentials",
			Description: "Audit a PCAP for cleartext credentials, API tokens, and HTTP body secret leaks.",
			Arguments: []PromptArg{
				{Name: "pcap_file", Description: "Path to the PCAP/PCAPNG file to audit", Required: true},
			},
		},
	}
}

// GetPrompt builds an MCP prompts/get result payload for the named prompt.
func GetPrompt(name string, args map[string]interface{}) (map[string]interface{}, error) {
	pcapFile, _ := args["pcap_file"].(string)
	if pcapFile == "" {
		pcapFile = "<pcap_file>"
	}
	switch name {
	case "triage_pcap":
		return map[string]interface{}{
			"description": "Complete incident-response triage of a PCAP capture",
			"messages": []map[string]interface{}{
				{
					"role": "user",
					"content": map[string]interface{}{
						"type": "text",
						"text": fmt.Sprintf(
							"Perform a full security triage of %q using Lamprey MCP tools:\n"+
								"1. Run lamprey_analyze (format=json) for an overview of protocols, credentials, anomalies, DNS, TLS, IDS, HTTP, and flows.\n"+
								"2. Run lamprey_hosts to inventory active hosts, OS hints, and open ports.\n"+
								"3. Summarize critical and high-severity findings first, cite source/destination IPs and ports, and recommend concrete containment actions.",
							pcapFile,
						),
					},
				},
			},
		}, nil
	case "hunt_c2_beacons":
		return map[string]interface{}{
			"description": "Hunt for C2 beaconing, covert DNS channels, and anomalous TLS clients",
			"messages": []map[string]interface{}{
				{
					"role": "user",
					"content": map[string]interface{}{
						"type": "text",
						"text": fmt.Sprintf(
							"Hunt for command-and-control indicators in %q:\n"+
								"1. Run lamprey_dns to check for DNS tunneling, DGA domains, and DNS-over-HTTPS bypasses.\n"+
								"2. Run lamprey_tls to inspect SNI, TLS versions, JA3/JA4 fingerprints, and certificate warnings.\n"+
								"3. Run lamprey_flows and lamprey_analyze to correlate periodic beacon flows and suspicious destinations.",
							pcapFile,
						),
					},
				},
			},
		}, nil
	case "audit_credentials":
		return map[string]interface{}{
			"description": "Audit capture for cleartext credentials and secret exposure",
			"messages": []map[string]interface{}{
				{
					"role": "user",
					"content": map[string]interface{}{
						"type": "text",
						"text": fmt.Sprintf(
							"Audit %q for credential exposure:\n"+
								"1. Run lamprey_credentials (redact=true) to enumerate leaked passwords, API keys, and tokens.\n"+
								"2. Run lamprey_analyze to check HTTP transactions and reassembled streams for cleartext authentication.\n"+
								"3. Group exposures by protocol and source host, and list remediation steps.",
							pcapFile,
						),
					},
				},
			},
		}, nil
	default:
		return nil, fmt.Errorf("unknown prompt: %s", name)
	}
}

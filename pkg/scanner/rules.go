package scanner

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// ruleFile is the on-disk representation of a signature. Either `content`
// (literal string) or `hex` (hex-encoded bytes) supplies the pattern.
type ruleFile struct {
	Name        string `json:"name" yaml:"name"`
	Description string `json:"description" yaml:"description"`
	Content     string `json:"content" yaml:"content"`
	Hex         string `json:"hex" yaml:"hex"`
	Severity    string `json:"severity" yaml:"severity"`
	Nocase      bool   `json:"nocase" yaml:"nocase"`
	Offset      int    `json:"offset" yaml:"offset"`
	Depth       int    `json:"depth" yaml:"depth"`
}

func (r ruleFile) toSignature() (Signature, error) {
	var pat []byte
	switch {
	case r.Hex != "":
		b, err := hex.DecodeString(strings.ReplaceAll(r.Hex, " ", ""))
		if err != nil {
			return Signature{}, fmt.Errorf("rule %q: bad hex: %w", r.Name, err)
		}
		pat = b
	case r.Content != "":
		pat = []byte(r.Content)
	default:
		return Signature{}, fmt.Errorf("rule %q: needs content or hex", r.Name)
	}
	sev := r.Severity
	if sev == "" {
		sev = "medium"
	}
	return Signature{
		Name: r.Name, Description: r.Description, Pattern: pat,
		PatternHex: hex.EncodeToString(pat), Severity: sev,
		Nocase: r.Nocase, Offset: r.Offset, Depth: r.Depth,
	}, nil
}

// LoadRulesYAML parses a YAML list of rules and registers them.
func (s *Scanner) LoadRulesYAML(data []byte) (int, error) {
	var rules []ruleFile
	if err := yaml.Unmarshal(data, &rules); err != nil {
		return 0, fmt.Errorf("parse YAML rules: %w", err)
	}
	return s.loadRuleFiles(rules)
}

// LoadRulesJSON parses a JSON array of rules and registers them.
func (s *Scanner) LoadRulesJSON(data []byte) (int, error) {
	var rules []ruleFile
	if err := json.Unmarshal(data, &rules); err != nil {
		return 0, fmt.Errorf("parse JSON rules: %w", err)
	}
	return s.loadRuleFiles(rules)
}

// LoadRulesAuto detects the rule file format by extension (.json, .rules,
// .suricata, or YAML) and registers all parsed signatures.
func (s *Scanner) LoadRulesAuto(path string, data []byte) (int, error) {
	lower := strings.ToLower(path)
	switch {
	case strings.HasSuffix(lower, ".json"):
		return s.LoadRulesJSON(data)
	case strings.HasSuffix(lower, ".rules"), strings.HasSuffix(lower, ".suricata"):
		return s.LoadSuricataRules(data)
	default:
		return s.LoadRulesYAML(data)
	}
}

func (s *Scanner) loadRuleFiles(rules []ruleFile) (int, error) {
	n := 0
	for _, r := range rules {
		sig, err := r.toSignature()
		if err != nil {
			return n, err
		}
		s.AddSignature(sig)
		n++
	}
	return n, nil
}

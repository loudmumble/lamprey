package scanner

// DefaultSignatures returns a small, high-confidence built-in ruleset so the
// engine detects common exploit/abuse payloads without an external rule file.
// Operators can extend or replace these via LoadRulesYAML/JSON/Suricata.
func DefaultSignatures() []Signature {
	return []Signature{
		{Name: "Log4Shell JNDI", Description: "Log4j JNDI lookup (CVE-2021-44228)", Pattern: []byte("${jndi:"), Severity: "critical", Nocase: true},
		{Name: "Shellshock", Description: "Bash function-definition injection (CVE-2014-6271)", Pattern: []byte("() {"), Severity: "critical"},
		{Name: "Path Traversal", Description: "Directory traversal sequence", Pattern: []byte("../../"), Severity: "high"},
		{Name: "Etc Passwd Access", Description: "Access to /etc/passwd", Pattern: []byte("/etc/passwd"), Severity: "high"},
		{Name: "SQL UNION SELECT", Description: "SQL injection union select", Pattern: []byte("union select"), Severity: "high", Nocase: true},
		{Name: "Reverse Shell bash", Description: "bash -i reverse shell", Pattern: []byte("bash -i"), Severity: "critical", Nocase: true},
		{Name: "PowerShell EncodedCommand", Description: "PowerShell encoded command", Pattern: []byte("-enc "), Severity: "high", Nocase: true},
		{Name: "ELF Executable", Description: "ELF binary header in payload", Pattern: []byte{0x7f, 0x45, 0x4c, 0x46}, Severity: "medium"},
		{Name: "EICAR Test", Description: "EICAR antivirus test string", Pattern: []byte("EICAR-STANDARD-ANTIVIRUS-TEST-FILE"), Severity: "low"},
		{Name: "WannaCry Marker", Description: "WannaCry kill-switch domain marker", Pattern: []byte("iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea"), Severity: "critical", Nocase: true},
	}
}

// WithDefaults registers the built-in signatures on the scanner and returns it.
func (s *Scanner) WithDefaults() *Scanner {
	for _, sig := range DefaultSignatures() {
		s.AddSignature(sig)
	}
	return s
}

package cmd

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func buildRawPacket(srcPort, dstPort int, payload []byte) []byte {
	eth := make([]byte, 14)
	copy(eth[0:6], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(eth[6:12], []byte{0x00, 0x11, 0x22, 0x33, 0x44, 0x55})
	eth[12], eth[13] = 0x08, 0x00

	ipPayloadLen := 20 + len(payload)
	ip := make([]byte, 20)
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+ipPayloadLen))
	ip[8] = 64
	ip[9] = 6
	copy(ip[12:16], net.ParseIP("192.168.1.10").To4())
	copy(ip[16:20], net.ParseIP("10.0.0.1").To4())

	tcp := make([]byte, 20)
	binary.BigEndian.PutUint16(tcp[0:2], uint16(srcPort))
	binary.BigEndian.PutUint16(tcp[2:4], uint16(dstPort))
	tcp[12] = 0x50
	tcp[13] = 0x18

	pkt := append(eth, ip...)
	pkt = append(pkt, tcp...)
	pkt = append(pkt, payload...)
	return pkt
}

func buildPcap(packets ...[]byte) []byte {
	header := make([]byte, 24)
	binary.LittleEndian.PutUint32(header[0:4], 0xA1B2C3D4)
	binary.LittleEndian.PutUint16(header[4:6], 2)
	binary.LittleEndian.PutUint16(header[6:8], 4)
	binary.LittleEndian.PutUint32(header[16:20], 65535)
	binary.LittleEndian.PutUint32(header[20:24], 1)

	var result []byte
	result = append(result, header...)
	for i, pkt := range packets {
		pktHeader := make([]byte, 16)
		binary.LittleEndian.PutUint32(pktHeader[0:4], uint32(1000+i))
		binary.LittleEndian.PutUint32(pktHeader[8:12], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(pktHeader[12:16], uint32(len(pkt)))
		result = append(result, pktHeader...)
		result = append(result, pkt...)
	}
	return result
}

func writeTempPcap(t *testing.T, packets ...[]byte) string {
	t.Helper()
	pcapData := buildPcap(packets...)
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "test.pcap")
	if err := os.WriteFile(path, pcapData, 0644); err != nil {
		t.Fatalf("write temp pcap: %v", err)
	}
	return path
}

func resetFlagSet(fs *pflag.FlagSet) {
	fs.VisitAll(func(f *pflag.Flag) {
		_ = f.Value.Set(f.DefValue)
		f.Changed = false
	})
}

func resetCmdTree(c *cobra.Command) {
	resetFlagSet(c.Flags())
	resetFlagSet(c.PersistentFlags())
	for _, sub := range c.Commands() {
		resetCmdTree(sub)
	}
}

func resetCmdFlags() {
	resetCmdTree(rootCmd)
	rootCmd.Flags().Set("help", "false")
	rootCmd.Flags().Set("version", "false")
	for _, cmd := range rootCmd.Commands() {
		cmd.Flags().Set("help", "false")
	}
}

func executeCmd(args ...string) (string, string, error) {
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}

	resetCmdFlags()

	rootCmd.SetOut(stdout)
	rootCmd.SetErr(stderr)
	rootCmd.SetArgs(args)
	err := rootCmd.Execute()
	rootCmd.SetOut(os.Stdout)
	rootCmd.SetErr(os.Stderr)
	return stdout.String(), stderr.String(), err
}

func TestVersion(t *testing.T) {
	stdout, _, err := executeCmd("--version")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "lamprey version") {
		t.Errorf("expected version output, got: %s", stdout)
	}
}

func TestHelp(t *testing.T) {
	stdout, _, err := executeCmd("--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "lamprey") {
		t.Errorf("expected help output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "Available Commands") {
		t.Errorf("expected 'Available Commands' in help, got: %s", stdout)
	}
}

func TestAnalyzeHelp(t *testing.T) {
	stdout, _, err := executeCmd("analyze", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "analyze") {
		t.Errorf("expected analyze in help, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--format") {
		t.Errorf("expected --format flag, got: %s", stdout)
	}
}

func TestDetectHelp(t *testing.T) {
	stdout, _, err := executeCmd("detect", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "detect") {
		t.Errorf("expected detect in help, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--redact") {
		t.Errorf("expected --redact flag, got: %s", stdout)
	}
}

func TestHostsHelp(t *testing.T) {
	stdout, _, err := executeCmd("hosts", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "hosts") {
		t.Errorf("expected hosts in help, got: %s", stdout)
	}
}

func TestStreamHelp(t *testing.T) {
	stdout, _, err := executeCmd("stream", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "stream") {
		t.Errorf("expected stream in help, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--host") {
		t.Errorf("expected --host flag, got: %s", stdout)
	}
	if !strings.Contains(stdout, "--port") {
		t.Errorf("expected --port flag, got: %s", stdout)
	}
}

func TestServeHelp(t *testing.T) {
	stdout, _, err := executeCmd("serve", "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "serve") {
		t.Errorf("expected serve in help, got: %s", stdout)
	}
}

func TestAnalyzePcap(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("GET / HTTP/1.1\r\nHost: example.com\r\n"))
	path := writeTempPcap(t, pkt)

	stdout, stderr, err := executeCmd("analyze", path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stderr, "Loaded 1 packets") {
		t.Errorf("expected 'Loaded 1 packets' on stderr, got: %s", stderr)
	}
	if !strings.Contains(stdout, "Lamprey Traffic Analysis Report") {
		t.Errorf("expected report on stdout, got: %s", stdout)
	}
}

func TestAnalyzePcapTableFormat(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("GET / HTTP/1.1\r\n"))
	path := writeTempPcap(t, pkt)

	stdout, _, err := executeCmd("analyze", path, "--format", "table")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "Lamprey Traffic Analysis Report") {
		t.Errorf("expected markdown heading, got: %s", stdout)
	}
}

func TestAnalyzePcapYAMLFormat(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("GET / HTTP/1.1\r\n"))
	path := writeTempPcap(t, pkt)

	stdout, _, err := executeCmd("analyze", path, "--format", "yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "packet_count") {
		t.Errorf("expected yaml output, got: %s", stdout)
	}
}

func TestAnalyzePcapCSVFormat(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("GET / HTTP/1.1\r\n"))
	path := writeTempPcap(t, pkt)

	stdout, _, err := executeCmd("analyze", path, "--format", "csv")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "Protocol Analysis") {
		t.Errorf("expected CSV output with Protocol Analysis, got: %s", stdout)
	}
}

func TestAnalyzeMissingFile(t *testing.T) {
	_, _, err := executeCmd("analyze", "/nonexistent/file.pcap")
	if err == nil {
		t.Error("expected error for missing file")
	}
}

func TestDetectPcap(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("password=supersecretvalue"))
	path := writeTempPcap(t, pkt)

	stdout, _, err := executeCmd("detect", path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "credential") {
		t.Errorf("expected credential output, got: %s", stdout)
	}
}

func TestDetectPcapClean(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("Hello World"))
	path := writeTempPcap(t, pkt)

	stdout, _, err := executeCmd("detect", path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "No credentials detected") {
		t.Errorf("expected clean output, got: %s", stdout)
	}
}

func TestHostsPcap(t *testing.T) {
	pkt := buildRawPacket(54321, 80, []byte("data"))
	path := writeTempPcap(t, pkt)

	stdout, _, err := executeCmd("hosts", path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stdout, "Discovered") {
		t.Errorf("expected host discovery output, got: %s", stdout)
	}
	if !strings.Contains(stdout, "192.168.1.10") {
		t.Errorf("expected src IP in output, got: %s", stdout)
	}
}

func TestAnalyzeNoArgs(t *testing.T) {
	_, _, err := executeCmd("analyze")
	if err == nil {
		t.Error("expected error for no args")
	}
}

func TestDetectNoArgs(t *testing.T) {
	_, _, err := executeCmd("detect")
	if err == nil {
		t.Error("expected error for no args")
	}
}

func TestHostsNoArgs(t *testing.T) {
	_, _, err := executeCmd("hosts")
	if err == nil {
		t.Error("expected error for no args")
	}
}

func TestAnalyzeMultiplePackets(t *testing.T) {
	pkt1 := buildRawPacket(54321, 80, []byte("GET / HTTP/1.1\r\n"))
	pkt2 := buildRawPacket(54322, 443, []byte("data"))
	path := writeTempPcap(t, pkt1, pkt2)

	stdout, stderr, err := executeCmd("analyze", path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(stderr, "Loaded 2 packets") {
		t.Errorf("expected 'Loaded 2 packets' on stderr, got: %s", stderr)
	}
	_ = stdout
}

func TestSubcommandExists(t *testing.T) {
	expected := map[string]bool{"analyze": false, "detect": false, "hosts": false, "stream": false, "serve": false}
	for _, cmd := range rootCmd.Commands() {
		if _, ok := expected[cmd.Name()]; ok {
			expected[cmd.Name()] = true
		}
	}
	for name, found := range expected {
		if !found {
			t.Errorf("subcommand %q not registered", name)
		}
	}
}

func TestRulesValidate(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/r.yaml"
	os.WriteFile(path, []byte("- name: t\n  content: evil\n  severity: high\n"), 0o644)
	stdout, _, err := executeCmd("rules", "validate", path)
	if err != nil {
		t.Fatalf("validate errored: %v", err)
	}
	if !strings.Contains(stdout, "1 signature") {
		t.Errorf("expected 1 signature, got: %s", stdout)
	}
}

func TestRulesValidateBad(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/r.yaml"
	os.WriteFile(path, []byte("- name: t\n  hex: \"zzzz\"\n"), 0o644)
	if _, _, err := executeCmd("rules", "validate", path); err == nil {
		t.Error("expected error for invalid hex rule")
	}
}

func TestAnalyzeFailOn(t *testing.T) {
	// Synthetic PCAP containing a critical basic_auth credential.
	pkt := buildRawPacket(54321, 80, []byte("GET /admin HTTP/1.1\r\nHost: example.com\r\nAuthorization: Basic YWRtaW46c2VjcmV0cGFzcw==\r\n\r\n"))
	path := writeTempPcap(t, pkt)

	_, _, err := executeCmd("analyze", path, "--fail-on", "critical")
	if err == nil {
		t.Error("expected non-zero gate error for critical finding")
	}
	// With detectors disabled, there should be no critical finding and it should pass.
	if _, _, err := executeCmd("analyze", path, "--credentials=false", "--ids=false", "--anomalies=false", "--dns=false", "--fail-on", "critical"); err != nil {
		t.Errorf("expected clean pass, got: %v", err)
	}
}

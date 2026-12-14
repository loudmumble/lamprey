package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"

	"github.com/loudmumble/lamprey/pkg/capture"
	"github.com/loudmumble/lamprey/pkg/detector"
	"github.com/loudmumble/lamprey/pkg/httpx"
	"github.com/loudmumble/lamprey/pkg/reassembly"
	"github.com/loudmumble/lamprey/pkg/tls"
	"github.com/loudmumble/lamprey/pkg/tlsdecrypt"
	"github.com/spf13/cobra"
)

var (
	tlsdKeylog string
	tlsdScan   bool
)

var tlsDecryptCmd = &cobra.Command{
	Use:   "tls-decrypt PCAP_FILE",
	Short: "Decrypt TLS application data using an NSS key-log (SSLKEYLOGFILE)",
	Long: "Reassembles TLS connections from a PCAP and decrypts their application " +
		"data using secrets from a key-log file (set SSLKEYLOGFILE when capturing). " +
		"Pure Go (TLS 1.3 and TLS 1.2 AES-GCM). Lawful inspection of your own traffic.",
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		w := cmd.OutOrStdout()
		ew := cmd.ErrOrStderr()
		if tlsdKeylog == "" {
			return fmt.Errorf("--keylog is required")
		}

		klData, err := os.ReadFile(tlsdKeylog)
		if err != nil {
			return fmt.Errorf("read keylog: %w", err)
		}
		keylog, err := tlsdecrypt.ParseKeyLog(bytes.NewReader(klData))
		if err != nil {
			return err
		}

		cap := capture.NewPacketCapture()
		packets, err := cap.LoadPcap(args[0])
		if err != nil {
			return fmt.Errorf("read/parse PCAP: %w", err)
		}

		re := reassembly.New()
		re.AddMany(packets)
		streams := re.Streams()

		// Index streams by directional key for pairing.
		byKey := map[string]*reassembly.ReassembledStream{}
		for _, s := range streams {
			byKey[dirKey(s.SrcIP, s.SrcPort, s.DstIP, s.DstPort)] = s
		}

		det := detector.NewCredentialDetector(true)
		type connResult struct {
			Client     string                   `json:"client"`
			Server     string                   `json:"server"`
			Version    string                   `json:"version"`
			SNI        string                   `json:"sni,omitempty"`
			AppRecords int                      `json:"app_records"`
			HTTP       []map[string]interface{} `json:"http,omitempty"`
			Creds      []map[string]interface{} `json:"credentials,omitempty"`
		}
		results := make([]connResult, 0)
		decrypted := 0

		for _, cs := range streams {
			// A client->server stream begins with a ClientHello.
			if len(cs.Data) == 0 || !tls.IsHandshake(cs.Data) {
				continue
			}
			ch, err := tls.ParseClientHello(cs.Data)
			if err != nil || len(ch.Random) != 32 {
				continue
			}
			sc := byKey[dirKey(cs.DstIP, cs.DstPort, cs.SrcIP, cs.SrcPort)]
			if sc == nil || !tls.IsHandshake(sc.Data) {
				continue
			}
			sh, err := tls.ParseServerHello(sc.Data)
			if err != nil || len(sh.Random) != 32 {
				continue
			}
			version := sh.NegotiatedVersion()
			conn, err := tlsdecrypt.NewConn(keylog, ch.Random, sh.Random, sh.SelectedCipher, version)
			if err != nil {
				continue // no secrets for this connection
			}

			cliPT := conn.DecryptStream(true, tlsdecrypt.IterRecords(cs.Data))
			srvPT := conn.DecryptStream(false, tlsdecrypt.IterRecords(sc.Data))
			if len(cliPT)+len(srvPT) == 0 {
				continue
			}
			decrypted++

			r := connResult{
				Client:     net.JoinHostPort(cs.SrcIP, strconv.Itoa(cs.SrcPort)),
				Server:     net.JoinHostPort(cs.DstIP, strconv.Itoa(cs.DstPort)),
				Version:    versionName(version),
				SNI:        ch.SNI,
				AppRecords: len(cliPT) + len(srvPT),
			}
			// Reassemble decrypted plaintext per direction so HTTP messages and
			// credentials split across TLS records are parsed accurately with
			// proper direction attribution.
			cliFull := bytes.Join(cliPT, nil)
			srvFull := bytes.Join(srvPT, nil)
			scanDir := func(data []byte, srcIP string, srcPort int, dstIP string, dstPort int) {
				if len(data) == 0 {
					return
				}
				if tlsdScan {
					for _, f := range det.ScanPayload(data) {
						f.SrcIP, f.DstIP = srcIP, dstIP
						f.SrcPort, f.DstPort = srcPort, dstPort
						r.Creds = append(r.Creds, f.Summary())
					}
				}
				for _, m := range httpx.Parse(data) {
					r.HTTP = append(r.HTTP, m.Summary(srcIP, dstIP))
					if tlsdScan && m.Decoded && len(m.Body) > 0 {
						for _, f := range det.ScanPayload(m.Body) {
							f.SrcIP, f.DstIP = srcIP, dstIP
							f.SrcPort, f.DstPort = srcPort, dstPort
							r.Creds = append(r.Creds, f.Summary())
						}
					}
				}
			}
			scanDir(cliFull, cs.SrcIP, cs.SrcPort, cs.DstIP, cs.DstPort)
			scanDir(srvFull, cs.DstIP, cs.DstPort, cs.SrcIP, cs.SrcPort)
			results = append(results, r)
		}

		fmt.Fprintf(ew, "Decrypted %d TLS connection(s) from %d stream(s).\n", decrypted, len(streams))
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]interface{}{"connections": results, "total": len(results)})
	},
}

func dirKey(sIP string, sPort int, dIP string, dPort int) string {
	return fmt.Sprintf("%s:%d>%s:%d", sIP, sPort, dIP, dPort)
}

func versionName(v int) string {
	switch v {
	case tlsdecrypt.VersionTLS13:
		return "TLS 1.3"
	case tlsdecrypt.VersionTLS12:
		return "TLS 1.2"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func init() {
	tlsDecryptCmd.Flags().StringVar(&tlsdKeylog, "keylog", "", "NSS key-log file (SSLKEYLOGFILE) [required]")
	tlsDecryptCmd.Flags().BoolVar(&tlsdScan, "scan", true, "Scan decrypted data for credentials")
	tlsDecryptCmd.SilenceUsage = true
	rootCmd.AddCommand(tlsDecryptCmd)
}
